from __future__ import annotations

import json

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, ServiceIdentity, new_id
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import can, can_any, permission_scopes, require_permission
from session_svc.approvals.policy_schemas import ApprovalPolicyIn, ApprovalPolicyToggleIn
from session_svc.config.identifiers import _TOOL_PATTERN_RE
from session_svc.config.roles import _is_internal_system_caller, _require_active
from session_svc.config.safe_regex import _validate_arg_rules


def add_policies_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/approval-policies")
    def list_approval_policies(viewer: str | None = None, _=EdgeOrCoreCaller) -> list[dict]:
        with db.tx() as conn:
            rows = conn.execute("select * from approval_policy order by owner_tier, name").fetchall()
            if not viewer:
                return rows
            p = conn.execute("select active from principal where principal_id = %s", (viewer,)).fetchone()
            if not p or not p.get("active", True):
                return []
            is_comp = can(conn, viewer, "policies.compliance")
            is_plat = can(conn, viewer, "policies.platform")
            if is_comp:
                return rows
            if is_plat:
                return [{**r, "label_groups": []} if r["owner_tier"] == "compliance" else r for r in rows]
            my_divs = permission_scopes(conn, viewer, "policies.division")
            if not my_divs:
                return []
            everywhere = "*" in my_divs
            my_div_spaces = {
                r["space_id"]
                for r in conn.execute(
                    "select space_id from space where division_id = any(%s) or (%s and division_id is not null)",
                    (sorted(my_divs), everywhere),
                ).fetchall()
            }
            visible = []
            for r in rows:
                if r["owner_tier"] == "division":
                    if everywhere or r["division_id"] in my_divs:
                        visible.append(r)
                else:
                    if not everywhere and r["division_id"] and r["division_id"] not in my_divs:
                        continue
                    if r["space_id"] and r["space_id"] not in my_div_spaces:
                        continue
                    visible.append({**r, "label_groups": []} if r["owner_tier"] == "compliance" else r)
            return visible

    @router.get("/v1/approval-policies/roles")
    def roles_to_choose_from(viewer: str, _=EdgeOrCoreCaller) -> list[dict]:
        """The roles a rule can name, and how many people hold each: for the firm ('*') and in each division."""
        with db.tx() as conn:
            _require_active(conn, viewer)
            allowed = can_any(conn, viewer, "policies.platform", "policies.compliance")
            if not allowed and not permission_scopes(conn, viewer, "policies.division"):
                raise HTTPException(403, "you need permission to set approval rules")
            return conn.execute(
                """select r.role_id, r.name, coalesce(h.holders, '{}'::jsonb) as holders
                   from access_role r left join (
                     select role_id, jsonb_object_agg(scope_id, n) as holders
                     from (select role_id, scope_id, count(*) as n from role_holder group by 1, 2) c group by 1) h using (role_id)
                   order by r.built_in, lower(r.name)"""
            ).fetchall()

    @router.post("/v1/approval-policies")
    def upsert_approval_policy(body: ApprovalPolicyIn, caller: ServiceIdentity = EdgeOrCoreCaller) -> dict:
        if not _TOOL_PATTERN_RE.fullmatch(body.tool_pattern):
            raise HTTPException(400, "tool_pattern must be '<server>.<tool>' or '<server>.*'")
        _validate_arg_rules(body.arg_rules)
        with db.tx() as conn:
            internal = _is_internal_system_caller(caller, body.actor)
            if not internal:
                _require_active(conn, body.actor)
                if body.owner_tier == "compliance":
                    require_permission(conn, body.actor, "policies.compliance")
                elif body.owner_tier == "platform":
                    require_permission(conn, body.actor, "policies.platform")
                else:
                    if not body.division_id:
                        raise HTTPException(400, "division-tier approval policy requires division_id")
                    require_permission(conn, body.actor, "policies.division", division_id=body.division_id)

            if (
                body.division_id
                and not conn.execute(
                    "select 1 from division where division_id = %s", (body.division_id,)
                ).fetchone()
            ):
                raise HTTPException(404, f"unknown division {body.division_id!r}")
            if body.space_id:
                sp = conn.execute(
                    "select space_id, kind, division_id from space where space_id = %s", (body.space_id,)
                ).fetchone()
                if not sp:
                    raise HTTPException(404, "unknown space")
                if body.owner_tier == "division" and (
                    sp["kind"] != "division" or sp.get("division_id") != body.division_id
                ):
                    raise HTTPException(404, "unknown space")
                if body.owner_tier == "platform" and sp["kind"] != "division":
                    raise HTTPException(404, "unknown space")
            for st in body.stages:
                if st.role == "access_role":
                    if not st.role_id:
                        raise HTTPException(400, "choose which role has to approve")
                    if not conn.execute(
                        "select 1 from access_role where role_id = %s for key share", (st.role_id,)
                    ).fetchone():
                        raise HTTPException(404, "this role no longer exists")
                else:
                    st.role_id = None
                if st.role in ("division_admin", "access_role"):
                    if (
                        st.role == "division_admin"
                        and st.division_id is None
                        and not body.division_id
                        and body.space_kind != "division"
                    ):
                        raise HTTPException(
                            400,
                            "division_admin approval stage requires division_id or space_kind='division'",
                        )
                    if body.owner_tier == "division" and st.division_id not in (None, body.division_id):
                        raise HTTPException(
                            403, "division policy stage cannot assign another division's admin"
                        )
                    if (
                        st.division_id
                        and st.division_id != "*"
                        and not conn.execute(
                            "select 1 from division where division_id = %s", (st.division_id,)
                        ).fetchone()
                    ):
                        raise HTTPException(404, f"unknown stage division {st.division_id!r}")

            pid = body.policy_id or new_id("apol")
            existing = conn.execute(
                "select * from approval_policy where policy_id = %s for update", (pid,)
            ).fetchone()
            if existing and not internal:
                if existing["owner_tier"] != body.owner_tier or existing["division_id"] != body.division_id:
                    raise HTTPException(
                        403, "cannot overwrite an approval policy owned by another tier or division"
                    )
                require_permission(
                    conn,
                    body.actor,
                    f"policies.{existing['owner_tier']}",
                    division_id=existing["division_id"],
                )

            stages_json = json.dumps([s.model_dump(exclude_none=True) for s in body.stages])
            row = conn.execute(
                """
                insert into approval_policy (
                  policy_id, name, description, owner_tier, division_id, space_kind, space_id,
                  tool_pattern, require_when_untrusted_only, label_groups, arg_rules, stages, ttl_minutes, enabled, created_by
                )
                values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                on conflict (policy_id) do update
                  set name = excluded.name, description = excluded.description, space_kind = excluded.space_kind,
                      space_id = excluded.space_id, tool_pattern = excluded.tool_pattern,
                      require_when_untrusted_only = excluded.require_when_untrusted_only,
                      label_groups = excluded.label_groups, arg_rules = excluded.arg_rules,
                      stages = excluded.stages, ttl_minutes = excluded.ttl_minutes, enabled = excluded.enabled,
                      version = approval_policy.version + 1, updated_at = now()
                returning *
                """,
                (
                    pid,
                    body.name,
                    body.description,
                    body.owner_tier,
                    body.division_id,
                    body.space_kind,
                    body.space_id,
                    body.tool_pattern,
                    body.require_when_untrusted_only,
                    body.label_groups,
                    json.dumps(body.arg_rules),
                    stages_json,
                    body.ttl_minutes,
                    body.enabled,
                    body.actor,
                ),
            ).fetchone()
        return row

    @router.patch("/v1/approval-policies/{policy_id}")
    def toggle_approval_policy(policy_id: str, body: ApprovalPolicyToggleIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            _require_active(conn, body.actor)
            pol = conn.execute(
                "select * from approval_policy where policy_id = %s for update", (policy_id,)
            ).fetchone()
            if not pol:
                raise HTTPException(404, "unknown approval policy")
            if pol["owner_tier"] == "compliance":
                require_permission(conn, body.actor, "policies.compliance")
            elif pol["owner_tier"] == "platform":
                require_permission(conn, body.actor, "policies.platform")
            else:
                require_permission(
                    conn,
                    body.actor,
                    "policies.division",
                    "policies.compliance",
                    division_id=pol["division_id"],
                )
            return conn.execute(
                "update approval_policy set enabled = %s, version = version + 1, updated_at = now() where policy_id = %s returning *",
                (body.enabled, policy_id),
            ).fetchone()

    @router.delete("/v1/approval-policies/{policy_id}")
    def delete_approval_policy(policy_id: str, actor: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            _require_active(conn, actor)
            pol = conn.execute(
                "select * from approval_policy where policy_id = %s for update", (policy_id,)
            ).fetchone()
            if not pol:
                raise HTTPException(404, "unknown approval policy")
            if pol["owner_tier"] == "compliance":
                require_permission(conn, actor, "policies.compliance")
            elif pol["owner_tier"] == "platform":
                require_permission(conn, actor, "policies.platform")
            else:
                require_permission(
                    conn, actor, "policies.division", "policies.compliance", division_id=pol["division_id"]
                )
            conn.execute("delete from approval_policy where policy_id = %s", (policy_id,))
        return {"deleted": True, "policy_id": policy_id}
