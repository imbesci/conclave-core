from __future__ import annotations

from conclave_db import Database
from conclave_policy import barriers_of
from conclave_service import EdgeOrCoreCaller, ServiceCaller, ServiceIdentity
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import permissions_of
from session_svc.config.roles import IS_COMPLIANCE_SQL, principal_roles
from session_svc.config.safe_regex import _validate_regex, compile_safe_regex
from session_svc.identity.entitlements import _normalize_barriers
from session_svc.identity.schemas import GroupIn, PrincipalIn
from session_svc.spaces.membership.acting_for import act_as
from session_svc.spaces.membership.barriers import sync_principal_barriers
from session_svc.spaces.membership.lookups import _ensure_personal_space
from session_svc.spaces.membership.rescoping import _rescope_principal_spaces, group_add_is_revocation


def add_principals_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/groups")
    def list_groups(_=EdgeOrCoreCaller) -> list[dict]:
        return db.all(
            "select group_id, display_name, allow_release, dlp_patterns, sensitivity_labels from acg_group order by group_id"
        )

    @router.post("/v1/groups")
    def upsert_group(body: GroupIn, caller: ServiceIdentity = EdgeOrCoreCaller) -> dict:
        clean_patterns: list[str] | None = None
        if body.dlp_patterns is not None:
            from session_svc.governance.content_guard.patterns import _fold_dlp_pattern, _nfkc_preserve_regex

            clean_patterns = []
            for pat in body.dlp_patterns:
                p = pat.strip()
                if not p:
                    continue
                _validate_regex(p, "dlp_patterns", max_len=300)
                _validate_regex(_nfkc_preserve_regex(p), "dlp_patterns", max_len=600)
                _validate_regex(_fold_dlp_pattern(p), "dlp_patterns", max_len=600)
                if compile_safe_regex(p, case_sensitive=False).search(""):
                    raise HTTPException(400, "dlp_patterns entries must not match empty text")
                clean_patterns.append(p)
        clean_labels: list[str] | None = None
        if body.sensitivity_labels is not None:
            clean_labels = sorted({s.strip() for s in body.sensitivity_labels if s and s.strip()})
        with db.tx() as conn:
            if body.actor:
                from session_svc.access.permissions import require_permission

                require_permission(conn, body.actor, "barriers.manage")
                act_as(conn, body.actor)
            elif caller.name in ("edge", "conclave-edge-api"):
                raise HTTPException(403, "actor is required to modify group rules")
            else:
                act_as(conn, "system")
            conn.execute(
                """insert into acg_group (group_id, display_name, allow_release, dlp_patterns, sensitivity_labels)
                   values (%s, %s, %s, coalesce(%s::text[], '{}'::text[]), coalesce(%s::text[], '{}'::text[]))
                   on conflict (group_id) do update
                     set display_name = excluded.display_name,
                         allow_release = excluded.allow_release,
                         dlp_patterns = case when %s then excluded.dlp_patterns else acg_group.dlp_patterns end,
                         sensitivity_labels = case when %s then excluded.sensitivity_labels else acg_group.sensitivity_labels end""",
                (
                    body.group_id,
                    body.display_name,
                    body.allow_release,
                    clean_patterns,
                    clean_labels,
                    clean_patterns is not None,
                    clean_labels is not None,
                ),
            )
        return {"ok": True}

    @router.post("/v1/principals")
    def upsert_principal(body: PrincipalIn, _=EdgeOrCoreCaller) -> dict:
        if body.principal_id.startswith("svc:"):
            raise HTTPException(403, "service principals cannot be modified via /v1/principals")
        desired_barriers = _normalize_barriers(body.barrier, body.barriers)
        with db.tx() as conn:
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
                insert into principal (principal_id, display_name, can_act) values (%s, %s, %s)
                on conflict (principal_id) do update
                  set display_name = excluded.display_name, can_act = excluded.can_act
                """,
                (body.principal_id, body.display_name, body.can_act),
            )
            _prior_barriers, barrier_changed = sync_principal_barriers(
                conn,
                body.principal_id,
                desired_barriers,
                source="manual",
                replace_sources=("manual", "legacy"),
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
                added_is_rev = group_add_is_revocation(conn, added)
                if removed or barrier_changed or added_is_rev:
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
            from session_svc.access.viewer_access.rooms import require_active_principal

            with db.tx() as conn:
                require_active_principal(conn, viewer)
        if ids.strip():
            wanted = [i.strip() for i in ids.split(",") if i.strip()][:500]
            return db.all(
                """select principal_id, display_name from principal
                   where principal_id = any(%s) and (%s or not is_service) order by display_name""",
                wanted,
                viewer is None,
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
                f"""select principal_id, display_name, barrier, can_act, {IS_COMPLIANCE_SQL} as is_compliance, active
                    from principal where principal_id = %s""",
                (principal_id,),
            ).fetchone()
            if not row:
                raise HTTPException(404, "unknown principal")
            row["barriers"] = sorted(barriers_of(conn, principal_id))
            row["roles"] = principal_roles(conn, principal_id)
            row["permissions"] = permissions_of(conn, principal_id)
            return row
