"""Principals, groups, Entra ID atomic sync, and IdP/SCIM entitlement events."""

from __future__ import annotations

from typing import Literal

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, ServiceCaller
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .config_api import principal_roles
from .config_common import is_valid_barrier
from .helpers import _advisory_lock_key, _ensure_personal_space, _rescope_principal_spaces
from .permissions import permissions_of


class GroupIn(BaseModel):
    group_id: str
    display_name: str
    allow_release: bool = False  # fail-closed: only explicitly marked non-barrier groups may be released


class PrincipalIn(BaseModel):
    principal_id: str
    display_name: str
    barrier: str | None = None
    can_act: bool = True
    is_compliance: bool = False
    groups: list[str] = Field(default_factory=list)


class EntraRoleSpec(BaseModel):
    role: Literal["super_admin", "platform_admin", "compliance_admin", "division_admin"]
    scope_id: str = "*"


class EntraSyncIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=120)
    display_name: str = Field(min_length=1, max_length=160)
    external_oid: str = Field(min_length=1, max_length=120)
    upn: str | None = Field(default=None, max_length=240)
    acg_groups: list[str] = Field(default_factory=list, max_length=2000)
    barrier: str | None = None
    sync_barrier: bool = False
    roles: list[EntraRoleSpec] = Field(default_factory=list, max_length=50)
    sync_roles: bool = False
    allow_unknown_groups: bool = False
    token_iat: int = Field(default=0, ge=0)


class EntitlementEvent(BaseModel):
    principal_id: str
    group_id: str
    op: Literal["add", "remove"]


def build_principals_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/groups")
    def upsert_group(body: GroupIn, _=EdgeOrCoreCaller) -> dict:
        db.execute(
            """insert into acg_group (group_id, display_name, allow_release) values (%s, %s, %s)
               on conflict (group_id) do update
                 set display_name = excluded.display_name, allow_release = excluded.allow_release""",
            body.group_id,
            body.display_name,
            body.allow_release,
        )
        return {"ok": True}


    @router.post("/v1/principals")
    def upsert_principal(body: PrincipalIn, _=EdgeOrCoreCaller) -> dict:
        if body.principal_id.startswith("svc:"):
            raise HTTPException(403, "service principals cannot be modified via /v1/principals")
        if body.barrier is not None and not is_valid_barrier(body.barrier):
            raise HTTPException(400, f"invalid barrier class {body.barrier!r}")
        with db.tx() as conn:
            # Global lock order (M3): lock spaces in ascending space_id order FIRST, then principal FOR NO KEY UPDATE!
            conn.execute(
                """select s.space_id from space s join space_member m using (space_id)
                   where m.principal_id = %s order by s.space_id for update of s""",
                (body.principal_id,),
            ).fetchall()
            prior = conn.execute(
                "select barrier, is_service from principal where principal_id = %s for no key update",
                (body.principal_id,),
            ).fetchone()
            if prior and prior.get("is_service"):
                raise HTTPException(403, "service principals cannot be modified via /v1/principals")
            prior_groups = (
                {
                    r["group_id"]
                    for r in conn.execute(
                        "select group_id from principal_group where principal_id = %s", (body.principal_id,)
                    ).fetchall()
                }
                if prior
                else set()
            )
            conn.execute(
                """
                insert into principal (principal_id, display_name, barrier, can_act, is_compliance) values (%s, %s, %s, %s, %s)
                on conflict (principal_id) do update
                  set display_name = excluded.display_name, barrier = excluded.barrier,
                      can_act = excluded.can_act, is_compliance = excluded.is_compliance
                """,
                (body.principal_id, body.display_name, body.barrier, body.can_act, body.is_compliance),
            )
            if body.is_compliance:
                conn.execute(
                    """insert into principal_role (principal_id, role, scope_id, granted_by)
                       values (%s, 'compliance_admin', '*', 'system')
                       on conflict (principal_id, role, scope_id) do nothing""",
                    (body.principal_id,),
                )
            else:
                conn.execute(
                    "delete from principal_role where principal_id = %s and role = 'compliance_admin'",
                    (body.principal_id,),
                )
            conn.execute("delete from principal_group where principal_id = %s", (body.principal_id,))
            new_groups = set(body.groups)
            for g in sorted(new_groups):
                conn.execute("insert into principal_group values (%s, %s)", (body.principal_id, g))
            _ensure_personal_space(conn, body.principal_id)
            if prior is not None:
                removed = sorted(prior_groups - new_groups)
                added = sorted(new_groups - prior_groups)
                for gid in removed:
                    conn.execute(
                        "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'remove')",
                        (body.principal_id, gid),
                    )
                for gid in added:
                    conn.execute(
                        "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'add')",
                        (body.principal_id, gid),
                    )
                barrier_changed = prior["barrier"] != body.barrier
                if removed or barrier_changed:
                    _rescope_principal_spaces(
                        conn, body.principal_id, "revocation", barrier_changed=barrier_changed
                    )
                elif added:
                    _rescope_principal_spaces(conn, body.principal_id, "entitlement_added")
        return {"ok": True}


    @router.get("/v1/principals")
    def list_principals(
        q: str = "", ids: str = "", limit: int = 50, viewer: str | None = None, _=EdgeOrCoreCaller
    ) -> list[dict]:
        """The people directory: names only. Groups are never listed, and non-human service principals are excluded."""
        if viewer is not None:
            from .viewer_access import require_active_principal

            with db.tx() as conn:
                require_active_principal(conn, viewer)
        if ids.strip():
            wanted = [i.strip() for i in ids.split(",") if i.strip()][:500]
            return db.all(
                "select principal_id, display_name from principal where principal_id = any(%s) order by display_name",
                wanted,
            )
        return db.all(
            """
            select principal_id, display_name from principal
            where not is_service and (%s = '' or principal_id ilike %s or display_name ilike %s)
            order by display_name limit %s
            """,
            q,
            f"%{q}%",
            f"%{q}%",
            max(1, min(limit, 200)),
        )


    @router.get("/v1/principals/{principal_id}")
    def get_principal(principal_id: str, _=ServiceCaller) -> dict:
        with db.tx() as conn:
            row = conn.execute(
                "select principal_id, display_name, barrier, can_act, is_compliance, active from principal where principal_id = %s",
                (principal_id,),
            ).fetchone()
            if not row:
                raise HTTPException(404, "unknown principal")
            row["roles"] = principal_roles(conn, principal_id)
            if row.get("is_compliance") and not any(r["role"] == "compliance_admin" for r in row["roles"]):
                row["roles"].append({"role": "compliance_admin", "scope_id": "*"})
            row["permissions"] = permissions_of(conn, principal_id)
            return row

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
        if body.sync_barrier and not is_valid_barrier(body.barrier):
            raise HTTPException(400, f"invalid barrier class {body.barrier!r}")

        # Deterministic advisory locks prevent first-sign-in unique collisions and concurrent sync races without
        # taking `FOR UPDATE` on `principal` (which would deadlock against `task` FK `FOR KEY SHARE` locks).
        raw_tags = {f"entra_oid:{ext_oid}", f"entra_pid:{pid}"}
        if norm_upn:
            raw_tags.add(f"entra_upn:{norm_upn}")
        lock_tags = sorted(raw_tags)

        raise_stale_after_commit = False

        with db.tx() as conn:
            for tag in lock_tags:
                conn.execute("select pg_advisory_xact_lock(%s)", (_advisory_lock_key(tag),))

            # Lookup order: 1) external_oid, 2) exact lower(upn) (B5 SCIM-provision-first correlation), 3) principal_id.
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
                        "select principal_id, external_oid, upn from principal where principal_id = %s", (pid,)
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

            # Global deadlock-free lock order across ALL core paths (H1 race + M3 deadlock fix):
            # 1) Lock all spaces for this principal in ascending space_id order (FOR UPDATE).
            # 2) Lock the principal row with FOR NO KEY UPDATE (compatible with task FK FOR KEY SHARE,
            #    mutually exclusive with concurrent SCIM / entitlement_event / revoke_role / upsert_principal writes).
            # 3) Re-read principal, groups, and Entra roles AFTER holding locks so concurrent SCIM revocations
            #    can never commit in the gap and get overwritten.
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
                    raise HTTPException(
                        403, "principal is already bound to a different Entra ID object"
                    )
            else:
                prior = None

            if prior:
                if prior.get("is_service"):
                    raise HTTPException(403, "service principals cannot authenticate via Entra ID")
                if not prior.get("active", True):
                    raise HTTPException(403, "account is inactive")
                # H2: Never allow Entra token sync to clear an existing non-null barrier to NULL.
                if body.sync_barrier and prior.get("barrier") and body.barrier is None:
                    raise HTTPException(403, "cannot clear an existing information barrier via Entra token sync")
                prior_groups = {
                    r["group_id"]
                    for r in conn.execute(
                        "select group_id from principal_group where principal_id = %s", (pid,)
                    ).fetchall()
                }
                new_barrier = body.barrier if body.sync_barrier else prior.get("barrier")
            else:
                prior_groups = set()
                new_barrier = body.barrier if body.sync_barrier else None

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
            barrier_changed = bool(prior is not None and body.sync_barrier and prior.get("barrier") != new_barrier)

            desired_roles: set[tuple[str, str]] = set()
            if body.sync_roles:
                for rs in body.roles:
                    scope = "*" if rs.role != "division_admin" else rs.scope_id
                    if rs.role == "division_admin" and not conn.execute(
                        "select 1 from division where division_id = %s", (scope,)
                    ).fetchone():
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

            # H1 + M1 + M2: Stale-token defense vs SCIM/admin mutations:
            # - Already-applied or older token (`token_iat <= last_entra_iat`): if predating `entitlements_updated_at`
            #   (or strictly older than `last_entra_iat`), refuse 401 on any widening, and NEVER undo later SCIM grants (M1).
            # - Strictly newer token (`token_iat > last_entra_iat`) predating `entitlements_updated_at`:
            #   * If it BOTH drops AND adds (M2): commit the removals + advance `last_entra_iat` FIRST (never restoring
            #     the widened items), then return 401 after commit so revocations are NEVER lost!
            #   * If it ONLY widens: refuse 401.
            #   * If it ONLY drops: apply the removals normally and advance `last_entra_iat`.
            # - C1: Always bind `external_oid` and `upn` on unbound principals before any early return.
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
                    if prior.get("external_oid") is None or (norm_upn and prior.get("upn") is None):
                        conn.execute(
                            "update principal set external_oid = coalesce(external_oid, %s), upn = coalesce(upn, %s) where principal_id = %s",
                            (ext_oid, norm_upn, pid),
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
                        # M2: Commit removals + watermark advancement cleanly BEFORE returning 401!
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
                            still_comp = bool(
                                conn.execute(
                                    "select 1 from principal_role where principal_id = %s and role = 'compliance_admin' limit 1",
                                    (pid,),
                                ).fetchone()
                            )
                            if bool(prior.get("is_compliance")) != still_comp:
                                conn.execute(
                                    "update principal set is_compliance = %s where principal_id = %s",
                                    (still_comp, pid),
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
                        ):
                            conn.execute(
                                "update principal set external_oid = coalesce(external_oid, %s), upn = coalesce(upn, %s), last_entra_iat = %s where principal_id = %s",
                                (ext_oid, norm_upn, next_iat, pid),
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
                        insert into principal (principal_id, display_name, barrier, can_act, is_compliance, active, external_oid, upn, last_entra_iat)
                        values (%s, %s, %s, true, false, true, %s, %s, %s)
                        """,
                        (pid, clean_name, new_barrier, ext_oid, norm_upn, body.token_iat),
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
                    # Zero audit noise: only UPDATE principal when at least one column actually changes.
                    if (
                        prior["display_name"] != clean_name
                        or prior.get("barrier") != new_barrier
                        or prior.get("external_oid") != ext_oid
                        or prior.get("upn") != next_upn
                        or next_iat != last_iat
                    ):
                        conn.execute(
                            """
                            update principal
                               set display_name = %s,
                                   barrier = %s,
                                   external_oid = %s,
                                   upn = %s,
                                   last_entra_iat = %s
                             where principal_id = %s
                            """,
                            (clean_name, new_barrier, ext_oid, next_upn, next_iat, pid),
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
                    conn.execute("delete from principal_role where principal_id = %s and granted_by = 'entra'", (pid,))
                    for role, scope in sorted(desired_roles):
                        conn.execute(
                            """insert into principal_role (principal_id, role, scope_id, granted_by)
                               values (%s, %s, %s, 'entra')
                               on conflict (principal_id, role, scope_id) do nothing""",
                            (pid, role, scope),
                        )
                    still_comp = bool(
                        conn.execute(
                            "select 1 from principal_role where principal_id = %s and role = 'compliance_admin' limit 1",
                            (pid,),
                        ).fetchone()
                    )
                    if bool(prior.get("is_compliance") if prior else False) != still_comp:
                        conn.execute("update principal set is_compliance = %s where principal_id = %s", (still_comp, pid))

                if prior is None:
                    _ensure_personal_space(conn, pid)
                else:
                    # Avoid unnecessary writes on existing users who already have at least one active personal space.
                    has_personal = conn.execute(
                        """select 1 from space s join space_member m using (space_id)
                           where m.principal_id = %s and s.kind = 'personal' and s.archived_at is null limit 1""",
                        (pid,),
                    ).fetchone()
                    if not has_personal:
                        _ensure_personal_space(conn, pid)

                rescoped: list[dict] = []
                if needs_rescope:
                    if removed or barrier_changed:
                        rescoped = _rescope_principal_spaces(
                            conn, pid, "revocation", barrier_changed=barrier_changed, stamp_entitlement_ts=False
                        )
                    elif added:
                        rescoped = _rescope_principal_spaces(
                            conn, pid, "entitlement_added", stamp_entitlement_ts=False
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

    @router.post("/v1/entitlements/events")
    def entitlement_event(body: EntitlementEvent, _=EdgeOrCoreCaller) -> dict:
        """Apply a group change and re-scope every space the person is in. Revocations cancel pinned work."""
        if body.principal_id.startswith("svc:"):
            raise HTTPException(403, "service principals cannot hold IdP groups")
        with db.tx() as conn:
            # Global lock order: lock spaces FIRST (sorted space_id), then lock principal FOR NO KEY UPDATE.
            conn.execute(
                """select s.space_id from space s join space_member m using (space_id)
                   where m.principal_id = %s order by s.space_id for update of s""",
                (body.principal_id,),
            ).fetchall()
            p = conn.execute(
                "select is_service from principal where principal_id = %s for no key update",
                (body.principal_id,),
            ).fetchone()
            if p and p.get("is_service"):
                raise HTTPException(403, "service principals cannot hold IdP groups")
            conn.execute(
                "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, %s)",
                (body.principal_id, body.group_id, body.op),
            )
            if body.op == "add":
                conn.execute(
                    "insert into principal_group values (%s, %s) on conflict do nothing",
                    (body.principal_id, body.group_id),
                )
            else:
                conn.execute(
                    "delete from principal_group where principal_id = %s and group_id = %s",
                    (body.principal_id, body.group_id),
                )
            reason = "revocation" if body.op == "remove" else "entitlement_added"
            changed = _rescope_principal_spaces(conn, body.principal_id, reason)
        return {"changed": changed}

    return router
