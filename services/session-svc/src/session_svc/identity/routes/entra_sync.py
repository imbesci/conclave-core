from __future__ import annotations

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.identity.entitlements import _normalize_barriers
from session_svc.identity.entra_group_cache import _upsert_entra_group_cache_in_tx
from session_svc.identity.routes.entra_people import (
    _find_prior_person,
    _keep_groups_for_old_token,
    _keep_groups_for_stale_token,
    _record_changes,
    _save_person,
    _split_known_groups,
)
from session_svc.identity.schemas import EntraSyncIn
from session_svc.spaces.membership.lookups import _advisory_lock_key
from session_svc.spaces.membership.rescoping import _rescope_principal_spaces, group_add_is_revocation


def add_entra_sync_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/auth/entra-sync")
    def entra_sync(body: EntraSyncIn, _=EdgeOrCoreCaller) -> dict:
        """Atomically synchronize an Entra ID user's ACG group claims (and optional barrier/app roles) into core.

        Security & concurrency invariants:
        - C1: Strictly binds ``external_oid``; refuses 403 if a matched ``principal_id`` belongs to a different ``oid``.
        - H1: Refuses stale tokens (``token_iat < last_entra_iat`` or older than ``entitlements_updated_at``) from
          widening groups, changing barriers, or granting roles after a newer JWT or SCIM revocation.
        - H2: Never clears an existing non-null information barrier to NULL via Entra token sync.
        - Refuses service principals (``svc:*``) and NEVER reactivates SCIM-deactivated accounts (403).
        - Serializes per-user sync via advisory locks and locks spaces BEFORE updating principal (zero deadlocks,
          zero first-sign-in races, and zero audit noise on unchanged syncs).
        """
        from datetime import UTC, datetime

        pid = body.principal_id.strip()
        ext_oid = body.external_oid.strip()
        norm_upn = (body.upn or "").strip().lower() or None
        if not pid or pid.startswith("svc:"):
            raise HTTPException(403, "service principals cannot authenticate via Entra ID")
        if not ext_oid:
            raise HTTPException(401, "external_oid is required for Entra ID sign-in")
        synced_barriers = _normalize_barriers(body.barrier, body.barriers) if body.sync_barrier else []

        raw_tags = {f"entra_oid:{ext_oid}", f"entra_pid:{pid}"}
        if norm_upn:
            raw_tags.add(f"entra_upn:{norm_upn}")
        lock_tags = sorted(raw_tags)

        raise_stale_after_commit = False

        with db.tx() as conn:
            for tag in lock_tags:
                conn.execute("select pg_advisory_xact_lock(%s)", (_advisory_lock_key(tag),))

            pid, prior, prior_barriers, prior_groups, new_barriers = _find_prior_person(
                body, pid, ext_oid, norm_upn, synced_barriers, conn
            )

            requested_groups, valid_groups = _split_known_groups(body, conn)

            ignored_groups = sorted(requested_groups - valid_groups)
            removed = sorted(prior_groups - valid_groups)
            added = sorted(valid_groups - prior_groups)
            barrier_changed = bool(
                prior is not None and body.sync_barrier and prior_barriers != set(new_barriers)
            )

            desired_roles: set[tuple[str, str]] = set()
            if body.sync_roles:
                for rs in body.roles:
                    scope = "*" if rs.role != "division_admin" else rs.scope_id
                    if (
                        rs.role == "division_admin"
                        and not conn.execute(
                            "select 1 from division where division_id = %s", (scope,)
                        ).fetchone()
                    ):
                        continue
                    desired_roles.add((rs.role, scope))
            prior_entra_roles = (
                {
                    (r["role"], r["scope_id"])
                    for r in conn.execute(
                        "select role, scope_id from principal_role where principal_id = %s and granted_by = 'entra'",
                        (pid,),
                    ).fetchall()
                }
                if (prior is not None and body.sync_roles)
                else set()
            )
            roles_changed = bool(body.sync_roles and desired_roles != prior_entra_roles)
            roles_added = bool(body.sync_roles and (desired_roles - prior_entra_roles))
            roles_removed = bool(body.sync_roles and (prior_entra_roles - desired_roles))

            if prior is not None and body.token_iat > 0:
                last_iat = int(prior.get("last_entra_iat") or 0)
                ent_ts = prior.get("entitlements_updated_at")
                token_dt = datetime.fromtimestamp(body.token_iat, tz=UTC)
                stale_vs_token = last_iat > 0 and body.token_iat < last_iat
                stale_vs_ent = ent_ts is not None and token_dt < ent_ts
                already_seen_or_older = last_iat > 0 and body.token_iat <= last_iat
                strictly_newer = last_iat == 0 or body.token_iat > last_iat
                widening = bool(added or barrier_changed or roles_added)

                if stale_vs_token or (stale_vs_ent and already_seen_or_older):
                    return _keep_groups_for_old_token(
                        body, pid, ext_oid, norm_upn, conn, prior, prior_groups, ignored_groups, widening
                    )

                if stale_vs_ent and strictly_newer:
                    if widening and not removed and not roles_removed:
                        raise HTTPException(
                            401,
                            "sign-in token predates a recent entitlement change; please re-authenticate",
                        )
                    if widening and (removed or roles_removed):
                        next_iat = max(last_iat, body.token_iat)
                        conn.execute(
                            "update principal set external_oid = coalesce(external_oid, %s), upn = coalesce(upn, %s), last_entra_iat = %s where principal_id = %s",
                            (ext_oid, norm_upn, next_iat, pid),
                        )
                        if removed:
                            for gid in removed:
                                conn.execute(
                                    "delete from principal_group where principal_id = %s and group_id = %s",
                                    (pid, gid),
                                )
                                conn.execute(
                                    "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'remove')",
                                    (pid, gid),
                                )
                        if roles_removed:
                            for role, scope in sorted(prior_entra_roles - desired_roles):
                                conn.execute(
                                    "delete from principal_role where principal_id = %s and role = %s and scope_id = %s and granted_by = 'entra'",
                                    (pid, role, scope),
                                )
                        if removed:
                            _rescope_principal_spaces(conn, pid, "revocation", stamp_entitlement_ts=False)
                        raise_stale_after_commit = True
                    elif not removed and not roles_removed:
                        return _keep_groups_for_stale_token(
                            body, pid, ext_oid, norm_upn, conn, prior, prior_groups, ignored_groups, last_iat
                        )

            if not raise_stale_after_commit:
                needs_rescope = bool(prior is not None and (removed or added or barrier_changed))

                _save_person(body, pid, ext_oid, norm_upn, synced_barriers, conn, prior)

                _record_changes(pid, conn, prior, valid_groups, removed, added, desired_roles, roles_changed)

                rescoped: list[dict] = []
                if needs_rescope:
                    added_is_rev = group_add_is_revocation(conn, added)
                    if removed or barrier_changed or added_is_rev:
                        rescoped = _rescope_principal_spaces(
                            conn,
                            pid,
                            "revocation",
                            barrier_changed=barrier_changed,
                            stamp_entitlement_ts=False,
                        )
                    elif added:
                        rescoped = _rescope_principal_spaces(
                            conn, pid, "entitlement_added", stamp_entitlement_ts=False
                        )

                _upsert_entra_group_cache_in_tx(
                    conn,
                    ext_oid=ext_oid,
                    pid=pid,
                    raw_groups=body.raw_groups,
                    ttl_seconds=body.group_cache_ttl_seconds,
                    group_source=body.group_source,
                    lease_token=body.lease_token,
                )

        if raise_stale_after_commit:
            raise HTTPException(
                401,
                "sign-in token predates a recent entitlement change; revocations were applied, please re-authenticate",
            )

        return {
            "principal_id": pid,
            "groups": sorted(valid_groups),
            "ignored_groups": ignored_groups,
            "added_groups": added,
            "removed_groups": removed,
            "rescoped": rescoped,
        }
