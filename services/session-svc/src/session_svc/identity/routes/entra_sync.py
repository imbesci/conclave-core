from __future__ import annotations

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.identity.entitlements import _normalize_barriers
from session_svc.identity.entra_group_cache import _upsert_entra_group_cache_in_tx
from session_svc.identity.schemas import EntraSyncIn
from session_svc.spaces.membership.acting_for import act_as
from session_svc.spaces.membership.barriers import (
    assert_no_self_conflicting_barriers,
    seed_legacy_scalar_barrier,
    sync_principal_barriers,
    table_barriers_of,
)
from session_svc.spaces.membership.lookups import _advisory_lock_key, _ensure_personal_space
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

            found = conn.execute(
                "select principal_id, external_oid, upn from principal where external_oid = %s", (ext_oid,)
            ).fetchone()
            if found:
                pid = found["principal_id"]
            else:
                if norm_upn:
                    found = conn.execute(
                        "select principal_id, external_oid, upn from principal where lower(upn) = %s",
                        (norm_upn,),
                    ).fetchone()
                    if found:
                        if found.get("external_oid") and found["external_oid"] != ext_oid:
                            raise HTTPException(
                                403, "principal is already bound to a different Entra ID object"
                            )
                        pid = found["principal_id"]
                if found is None:
                    found = conn.execute(
                        "select principal_id, external_oid, upn from principal where principal_id = %s",
                        (pid,),
                    ).fetchone()
                    if found:
                        if found.get("external_oid") and found["external_oid"] != ext_oid:
                            raise HTTPException(
                                403, "principal is already bound to a different Entra ID object"
                            )
                        if found.get("upn") and norm_upn and found["upn"].lower() != norm_upn:
                            raise HTTPException(
                                403, "principal is already bound to a different user principal name"
                            )

            if found is not None:
                conn.execute(
                    """select s.space_id from space s join space_member m using (space_id)
                       where m.principal_id = %s order by s.space_id for update of s""",
                    (pid,),
                ).fetchall()
                prior = conn.execute(
                    "select * from principal where principal_id = %s for no key update", (pid,)
                ).fetchone()
                if prior and prior.get("external_oid") and prior["external_oid"] != ext_oid:
                    raise HTTPException(403, "principal is already bound to a different Entra ID object")
            else:
                prior = None

            if prior:
                if prior.get("is_service"):
                    raise HTTPException(403, "service principals cannot authenticate via Entra ID")
                if not prior.get("active", True):
                    raise HTTPException(403, "account is inactive")
                seed_legacy_scalar_barrier(conn, pid)
                prior_barriers = table_barriers_of(conn, pid)
                if body.sync_barrier and prior_barriers and not synced_barriers:
                    raise HTTPException(
                        403, "cannot clear an existing information barrier via Entra token sync"
                    )
                prior_groups = {
                    r["group_id"]
                    for r in conn.execute(
                        "select group_id from principal_group where principal_id = %s", (pid,)
                    ).fetchall()
                }
                from session_svc.spaces.membership.barriers import effective_barriers_after_directory_sync

                if body.sync_barrier:
                    preserved_barriers, _d_dir, _d_man = effective_barriers_after_directory_sync(
                        conn,
                        pid,
                        set(synced_barriers),
                        replace_sources=("entra", "legacy"),
                        displace_sources=("scim",),
                    )
                    new_barriers = sorted(preserved_barriers | set(synced_barriers))
                    assert_no_self_conflicting_barriers(
                        conn, set(new_barriers), prior_barriers=prior_barriers
                    )
                else:
                    new_barriers = sorted(prior_barriers)
            else:
                prior_barriers = set()
                prior_groups = set()
                new_barriers = synced_barriers if body.sync_barrier else []
                if body.sync_barrier:
                    assert_no_self_conflicting_barriers(conn, set(new_barriers))
            act_as(conn, "entra")

            requested_groups = {g.strip() for g in body.acg_groups if g and g.strip()}
            if requested_groups:
                if body.allow_unknown_groups:
                    for g in sorted(requested_groups):
                        conn.execute(
                            "insert into acg_group (group_id, display_name) values (%s, %s) on conflict do nothing",
                            (g, g),
                        )
                    valid_groups = set(requested_groups)
                else:
                    rows = conn.execute(
                        "select group_id from acg_group where group_id = any(%s)", (sorted(requested_groups),)
                    ).fetchall()
                    valid_groups = {r["group_id"] for r in rows}
            else:
                valid_groups = set()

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
                    if widening:
                        raise HTTPException(
                            401,
                            "sign-in token predates a recent entitlement change; please re-authenticate",
                        )
                    if (
                        prior.get("external_oid") is None
                        or (norm_upn and prior.get("upn") is None)
                        or prior.get("entry_denied")
                    ):
                        conn.execute(
                            "update principal set external_oid = coalesce(external_oid, %s), upn = coalesce(upn, %s), entry_denied = false where principal_id = %s",
                            (ext_oid, norm_upn, pid),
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
                    return {
                        "principal_id": pid,
                        "groups": sorted(prior_groups),
                        "ignored_groups": ignored_groups,
                        "added_groups": [],
                        "removed_groups": [],
                        "rescoped": [],
                    }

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
                        next_iat = max(last_iat, body.token_iat)
                        if (
                            prior.get("external_oid") is None
                            or (norm_upn and prior.get("upn") is None)
                            or next_iat != last_iat
                            or prior.get("entry_denied")
                        ):
                            conn.execute(
                                "update principal set external_oid = coalesce(external_oid, %s), upn = coalesce(upn, %s), last_entra_iat = %s, entry_denied = false where principal_id = %s",
                                (ext_oid, norm_upn, next_iat, pid),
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
                        return {
                            "principal_id": pid,
                            "groups": sorted(prior_groups),
                            "ignored_groups": ignored_groups,
                            "added_groups": [],
                            "removed_groups": [],
                            "rescoped": [],
                        }

            if not raise_stale_after_commit:
                needs_rescope = bool(prior is not None and (removed or added or barrier_changed))

                clean_name = body.display_name.strip()
                if prior is None:
                    conn.execute(
                        """
                        insert into principal (principal_id, display_name, can_act, active, external_oid, upn, last_entra_iat)
                        values (%s, %s, true, true, %s, %s, %s)
                        """,
                        (pid, clean_name, ext_oid, norm_upn, body.token_iat),
                    )
                    if body.sync_barrier and synced_barriers:
                        sync_principal_barriers(
                            conn,
                            pid,
                            synced_barriers,
                            source="entra",
                            replace_sources=("entra", "legacy"),
                            displace_sources=("scim",),
                        )
                else:
                    last_iat = int(prior.get("last_entra_iat") or 0)
                    next_iat = max(last_iat, body.token_iat)
                    next_upn = norm_upn or prior.get("upn")
                    if next_upn and next_upn != prior.get("upn"):
                        other_upn = conn.execute(
                            "select principal_id from principal where lower(upn) = %s and principal_id <> %s",
                            (next_upn.lower(), pid),
                        ).fetchone()
                        if other_upn:
                            raise HTTPException(
                                409, "user principal name is already bound to a different principal"
                            )
                    if (
                        prior["display_name"] != clean_name
                        or prior.get("external_oid") != ext_oid
                        or prior.get("upn") != next_upn
                        or next_iat != last_iat
                        or prior.get("entry_denied")
                    ):
                        conn.execute(
                            """
                            update principal
                               set display_name = %s,
                                   external_oid = %s,
                                   upn = %s,
                                   last_entra_iat = %s,
                                   entry_denied = false
                             where principal_id = %s
                            """,
                            (clean_name, ext_oid, next_upn, next_iat, pid),
                        )
                    if body.sync_barrier:
                        sync_principal_barriers(
                            conn,
                            pid,
                            synced_barriers,
                            source="entra",
                            replace_sources=("entra", "legacy"),
                            displace_sources=("scim",),
                        )

                if removed or added or (prior is None and valid_groups):
                    conn.execute("delete from principal_group where principal_id = %s", (pid,))
                    for g in sorted(valid_groups):
                        conn.execute("insert into principal_group values (%s, %s)", (pid, g))
                    for gid in removed:
                        conn.execute(
                            "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'remove')",
                            (pid, gid),
                        )
                    for gid in added:
                        conn.execute(
                            "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'add')",
                            (pid, gid),
                        )

                if roles_changed:
                    conn.execute(
                        "delete from principal_role where principal_id = %s and granted_by = 'entra'", (pid,)
                    )
                    for role, scope in sorted(desired_roles):
                        conn.execute(
                            """insert into principal_role (principal_id, role, scope_id, granted_by)
                               values (%s, %s, %s, 'entra')
                               on conflict (principal_id, role, scope_id) do nothing""",
                            (pid, role, scope),
                        )

                if prior is None:
                    _ensure_personal_space(conn, pid)
                else:
                    has_personal = conn.execute(
                        """select 1 from space s join space_member m using (space_id)
                           where m.principal_id = %s and s.kind = 'personal' and s.archived_at is null limit 1""",
                        (pid,),
                    ).fetchone()
                    if not has_personal:
                        _ensure_personal_space(conn, pid)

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
