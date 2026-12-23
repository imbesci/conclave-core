"""Native SCIM 2.0 (RFC 7644) provisioning endpoints for Okta / Microsoft Entra + IdP drift reconciliation.

Every group membership change, barrier change, or user deactivation flows through the same atomic re-scoping
engine as ``/v1/entitlements/events``, so revocations cancel running tasks, remove access from private and
division spaces, and rotate epochs immediately (<1s).
"""

from __future__ import annotations

import hmac
import os
from collections.abc import Callable
from typing import Any

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, require_caller_roles
from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field

from .epochs import start_new_epoch

SCIM_USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
SCIM_GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group"
SCIM_LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
SCIM_PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
CONCLAVE_EXT_SCHEMA = "urn:conclave:params:scim:schemas:extension:1.0:User"

_edge_or_core = require_caller_roles("edge:conclave-edge-api", "core:conclave-core")


def require_scim_or_core(
    authorization: str | None = Header(default=None),
    x_conclave_service: str | None = Header(default=None),
) -> Any:
    """Accept either a dedicated SCIM bearer token (CONCLAVE_SCIM_TOKEN) or edge/core service identity ONLY (never data/sandbox/agents)."""
    scim_token = os.environ.get("CONCLAVE_SCIM_TOKEN", "").strip()
    if scim_token and authorization and authorization.lower().startswith("bearer "):
        tok = authorization.split(" ", 1)[1].strip()
        if hmac.compare_digest(tok, scim_token):
            return {"name": "scim"}
    from conclave_service import _auth, require_service

    identity = require_service(authorization, x_conclave_service)
    if _auth.mode == "k8s":
        full = f"{identity.namespace}:{identity.name}"
        if full not in {"edge:conclave-edge-api", "core:conclave-core"}:
            raise HTTPException(403, f"service {full} is not authorized for SCIM routes")
    return identity


ScimCaller = Depends(require_scim_or_core)


def _scim_user_resource(p: dict, groups: list[str]) -> dict:
    return {
        "schemas": [SCIM_USER_SCHEMA, CONCLAVE_EXT_SCHEMA],
        "id": p["principal_id"],
        "userName": p["principal_id"],
        "displayName": p["display_name"],
        "active": bool(p.get("active", True)),
        "groups": [{"value": g} for g in groups],
        CONCLAVE_EXT_SCHEMA: {
            "barrier": p.get("barrier"),
            "canAct": bool(p.get("can_act", True)),
            "isCompliance": bool(p.get("is_compliance", False)),
        },
    }


def _scim_group_resource(g: dict, member_ids: list[str]) -> dict:
    return {
        "schemas": [SCIM_GROUP_SCHEMA],
        "id": g["group_id"],
        "displayName": g["display_name"],
        "members": [{"value": m} for m in member_ids],
    }


class ReconcilePrincipal(BaseModel):
    principal_id: str
    display_name: str
    barrier: str | None = None
    can_act: bool = True
    is_compliance: bool = False
    active: bool = True
    groups: list[str] = Field(default_factory=list)


class ReconcileIn(BaseModel):
    principals: list[ReconcilePrincipal]


def _sync_compliance_role(conn, pid: str, is_compliance: bool) -> None:
    if is_compliance:
        conn.execute(
            """insert into principal_role (principal_id, role, scope_id, granted_by)
               values (%s, 'compliance_admin', '*', 'scim')
               on conflict (principal_id, role, scope_id) do nothing""",
            (pid,),
        )
    else:
        conn.execute(
            "delete from principal_role where principal_id = %s and role = 'compliance_admin'",
            (pid,),
        )


def _parse_scim_bool(val: Any, field_name: str = "value") -> bool:
    """Parse RFC 7644 / Entra ID boolean values (accepting bool or case-insensitive 'true'/'false')."""
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        low = val.strip().lower()
        if low == "true":
            return True
        if low == "false":
            return False
    raise HTTPException(400, f"invalid boolean for SCIM field '{field_name}'")


def _deactivate_user(conn, pid: str) -> list[dict]:
    """Deactivating a user in Okta/Entra strips all groups, admin roles & compliance authority, removes them from every
    shared space, cancels all tasks & pending approvals, and rotates affected private room epochs with revocation."""
    removed = conn.execute(
        "delete from principal_group where principal_id = %s returning group_id", (pid,)
    ).fetchall()
    for r in removed:
        conn.execute(
            "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'remove')",
            (pid, r["group_id"]),
        )
    conn.execute("delete from principal_role where principal_id = %s", (pid,))
    conn.execute(
        "update principal set active = false, can_act = false, is_compliance = false where principal_id = %s",
        (pid,),
    )
    cancelled = conn.execute(
        "update task set status = 'cancelled', ended_at = now() where requested_by = %s and status = 'running' returning task_id",
        (pid,),
    ).fetchall()
    if cancelled:
        conn.execute(
            "update approval set status = 'cancelled', decided_at = now() where task_id = any(%s) and status = 'pending'",
            ([r["task_id"] for r in cancelled],),
        )
    spaces = conn.execute(
        """select s.* from space s join space_member m using (space_id)
           where m.principal_id = %s and s.kind <> 'personal'
           order by s.space_id for update of s""",
        (pid,),
    ).fetchall()
    changed: list[dict] = []
    for sp in spaces:
        conn.execute(
            "delete from space_member where space_id = %s and principal_id = %s", (sp["space_id"], pid)
        )
        from .bridge import disable_bindings_for_removed_member

        disable_bindings_for_removed_member(conn, sp["space_id"], pid)
        if sp["kind"] == "private":
            info = start_new_epoch(conn, sp, "revocation")
            changed.append({"space_id": sp["space_id"], "removed": True, "epoch": info["epoch"]})
        else:
            changed.append({"space_id": sp["space_id"], "removed": True})
    return changed


def _reject_service_principal(conn, pid: str) -> None:
    if pid.startswith("svc:"):
        raise HTTPException(403, "service principals cannot be modified via SCIM or entitlement sync")
    row = conn.execute("select is_service from principal where principal_id = %s", (pid,)).fetchone()
    if row and row.get("is_service"):
        raise HTTPException(403, "service principals cannot be modified via SCIM or entitlement sync")


def build_scim_router(
    db: Database,
    ensure_personal_space: Callable,
    rescope_principal: Callable,
) -> APIRouter:
    router = APIRouter()

    @router.get("/scim/v2/ServiceProviderConfig")
    def sp_config(_=ScimCaller) -> dict:
        return {
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
            "patch": {"supported": True},
            "bulk": {"supported": False},
            "filter": {"supported": False},
            "changePassword": {"supported": False},
            "sort": {"supported": False},
            "etag": {"supported": False},
            "authenticationSchemes": [{"type": "oauthbearertoken", "name": "Bearer Token"}],
        }

    @router.get("/scim/v2/Users")
    def list_users(_=ScimCaller) -> dict:
        with db.tx() as conn:
            people = conn.execute("select * from principal where not is_service order by principal_id").fetchall()
            resources = []
            for p in people:
                gs = [
                    r["group_id"]
                    for r in conn.execute(
                        "select group_id from principal_group where principal_id = %s order by group_id",
                        (p["principal_id"],),
                    ).fetchall()
                ]
                resources.append(_scim_user_resource(p, gs))
        return {"schemas": [SCIM_LIST_SCHEMA], "totalResults": len(resources), "Resources": resources}

    @router.post("/scim/v2/Users", status_code=201)
    def create_user(body: dict, _=ScimCaller) -> dict:
        pid = str(body.get("id") or body.get("userName") or "").strip()
        if not pid:
            raise HTTPException(400, "userName is required")
        display_name = str(body.get("displayName") or pid)
        active = _parse_scim_bool(body["active"], "active") if "active" in body else True
        raw_ext = body.get(CONCLAVE_EXT_SCHEMA)
        ext: dict[str, Any] = raw_ext if isinstance(raw_ext, dict) else {}
        with db.tx() as conn:
            _reject_service_principal(conn, pid)
            prior = conn.execute(
                "select barrier, can_act, is_compliance, active from principal where principal_id = %s",
                (pid,),
            ).fetchone()
            # Preserve existing barrier/can_act/is_compliance when SCIM PUT omits the Conclave extension (never lift a wall).
            barrier = ext["barrier"] if "barrier" in ext else (prior["barrier"] if prior else None)
            can_act = (
                _parse_scim_bool(ext["canAct"], "canAct")
                if "canAct" in ext
                else (bool(prior["can_act"]) if prior else True)
            )
            is_compliance = (
                _parse_scim_bool(ext["isCompliance"], "isCompliance")
                if "isCompliance" in ext
                else (bool(prior["is_compliance"]) if prior else False)
            )
            conn.execute(
                """insert into principal (principal_id, display_name, barrier, can_act, is_compliance, active)
                   values (%s, %s, %s, %s, %s, %s)
                   on conflict (principal_id) do update
                     set display_name = excluded.display_name, barrier = excluded.barrier,
                         can_act = excluded.can_act, is_compliance = excluded.is_compliance, active = excluded.active""",
                (pid, display_name, barrier, can_act, is_compliance, active),
            )
            ensure_personal_space(conn, pid)
            if not active:
                _deactivate_user(conn, pid)
            else:
                _sync_compliance_role(conn, pid, is_compliance)
                if prior is not None and prior["barrier"] != barrier:
                    rescope_principal(conn, pid, "revocation", barrier_changed=True)
            p = conn.execute("select * from principal where principal_id = %s", (pid,)).fetchone()
            gs = [
                r["group_id"]
                for r in conn.execute(
                    "select group_id from principal_group where principal_id = %s order by group_id", (pid,)
                ).fetchall()
            ]
        return _scim_user_resource(p, gs)

    def _prelock_spaces_for(conn, pids: list[str]) -> None:
        """Lock every space touched by a batch of principals in a single global sorted order to prevent deadlocks (M11)."""
        if not pids:
            return
        conn.execute(
            """select s.space_id from space s
               where exists (select 1 from space_member m where m.space_id = s.space_id and m.principal_id = any(%s))
               order by s.space_id for update""",
            (sorted(set(pids)),),
        ).fetchall()

    @router.get("/scim/v2/Users/{principal_id}")
    def get_user(principal_id: str, _=ScimCaller) -> dict:
        with db.tx() as conn:
            _reject_service_principal(conn, principal_id)
            p = conn.execute(
                "select * from principal where principal_id = %s and not is_service", (principal_id,)
            ).fetchone()
            if not p:
                raise HTTPException(404, "unknown user")
            gs = [
                r["group_id"]
                for r in conn.execute(
                    "select group_id from principal_group where principal_id = %s order by group_id",
                    (principal_id,),
                ).fetchall()
            ]
        return _scim_user_resource(p, gs)

    @router.delete("/scim/v2/Users/{principal_id}", status_code=204)
    def delete_user(principal_id: str, _=ScimCaller) -> None:
        with db.tx() as conn:
            _reject_service_principal(conn, principal_id)
            p = conn.execute(
                "select principal_id from principal where principal_id = %s and not is_service",
                (principal_id,),
            ).fetchone()
            if not p:
                raise HTTPException(404, "unknown user")
            _deactivate_user(conn, principal_id)

    @router.put("/scim/v2/Users/{principal_id}")
    def put_user(principal_id: str, body: dict, _=ScimCaller) -> dict:
        """Full user replacement (used by Okta for profile/barrier updates — H1)."""
        merged = {**body, "id": principal_id, "userName": body.get("userName") or principal_id}
        return create_user(merged)

    @router.patch("/scim/v2/Users/{principal_id}")
    def patch_user(principal_id: str, body: dict, _=ScimCaller) -> dict:
        ops = body.get("Operations") or []
        with db.tx() as conn:
            _reject_service_principal(conn, principal_id)
            p = conn.execute("select * from principal where principal_id = %s", (principal_id,)).fetchone()
            if not p:
                raise HTTPException(404, "unknown user")
            prior_barrier = p["barrier"]
            barrier_changed = False

            def _apply_ext(ext: dict) -> None:
                nonlocal barrier_changed
                if "barrier" in ext:
                    conn.execute(
                        "update principal set barrier = %s where principal_id = %s",
                        (ext["barrier"], principal_id),
                    )
                    barrier_changed = barrier_changed or (ext["barrier"] != prior_barrier)
                if "canAct" in ext:
                    can_act_v = _parse_scim_bool(ext["canAct"], "canAct")
                    conn.execute(
                        "update principal set can_act = %s where principal_id = %s",
                        (can_act_v, principal_id),
                    )
                if "isCompliance" in ext:
                    is_comp_v = _parse_scim_bool(ext["isCompliance"], "isCompliance")
                    conn.execute(
                        "update principal set is_compliance = %s where principal_id = %s",
                        (is_comp_v, principal_id),
                    )
                    _sync_compliance_role(conn, principal_id, is_comp_v)

            for op in ops:
                path = str(op.get("path") or "")
                low = path.lower()
                val = op.get("value")
                if low == "active":
                    act_val = _parse_scim_bool(val, "active")
                    if not act_val:
                        _deactivate_user(conn, principal_id)
                    else:
                        # HIGH #6: Do NOT silently restore a previously revoked can_act on reactivation!
                        conn.execute(
                            "update principal set active = true where principal_id = %s",
                            (principal_id,),
                        )
                elif not low and isinstance(val, dict):
                    if "active" in val:
                        act_val = _parse_scim_bool(val["active"], "active")
                        if not act_val:
                            _deactivate_user(conn, principal_id)
                        else:
                            conn.execute(
                                "update principal set active = true where principal_id = %s",
                                (principal_id,),
                            )
                    if "displayName" in val and isinstance(val["displayName"], str):
                        conn.execute(
                            "update principal set display_name = %s where principal_id = %s",
                            (val["displayName"], principal_id),
                        )
                    if "barrier" in val:
                        conn.execute(
                            "update principal set barrier = %s where principal_id = %s",
                            (val["barrier"], principal_id),
                        )
                        barrier_changed = barrier_changed or (val["barrier"] != prior_barrier)
                    if isinstance(val.get(CONCLAVE_EXT_SCHEMA), dict):
                        _apply_ext(val[CONCLAVE_EXT_SCHEMA])
                elif low in ("displayname", "name.formatted") and isinstance(val, str):
                    conn.execute(
                        "update principal set display_name = %s where principal_id = %s", (val, principal_id)
                    )
                elif low.endswith(":barrier") or low == "barrier":
                    conn.execute(
                        "update principal set barrier = %s where principal_id = %s", (val, principal_id)
                    )
                    barrier_changed = barrier_changed or (val != prior_barrier)
                elif low.endswith(":iscompliance"):
                    is_comp_v = _parse_scim_bool(val, "isCompliance")
                    conn.execute(
                        "update principal set is_compliance = %s where principal_id = %s",
                        (is_comp_v, principal_id),
                    )
                    _sync_compliance_role(conn, principal_id, is_comp_v)
                elif low.endswith(":canact"):
                    can_act_v = _parse_scim_bool(val, "canAct")
                    conn.execute(
                        "update principal set can_act = %s where principal_id = %s",
                        (can_act_v, principal_id),
                    )
                elif isinstance(val, dict) and isinstance(val.get(CONCLAVE_EXT_SCHEMA), dict):
                    _apply_ext(val[CONCLAVE_EXT_SCHEMA])
            if barrier_changed:
                rescope_principal(conn, principal_id, "revocation", barrier_changed=True)
            p = conn.execute("select * from principal where principal_id = %s", (principal_id,)).fetchone()
            gs = [
                r["group_id"]
                for r in conn.execute(
                    "select group_id from principal_group where principal_id = %s order by group_id",
                    (principal_id,),
                ).fetchall()
            ]
        return _scim_user_resource(p, gs)

    @router.get("/scim/v2/Groups")
    def list_groups(_=ScimCaller) -> dict:
        with db.tx() as conn:
            groups = conn.execute("select * from acg_group order by group_id").fetchall()
            resources = []
            for g in groups:
                ms = [
                    r["principal_id"]
                    for r in conn.execute(
                        "select principal_id from principal_group where group_id = %s order by principal_id",
                        (g["group_id"],),
                    ).fetchall()
                ]
                resources.append(_scim_group_resource(g, ms))
        return {"schemas": [SCIM_LIST_SCHEMA], "totalResults": len(resources), "Resources": resources}

    @router.post("/scim/v2/Groups", status_code=201)
    def create_group(body: dict, _=ScimCaller) -> dict:
        gid = str(body.get("id") or body.get("displayName") or "").strip()
        if not gid:
            raise HTTPException(400, "group id or displayName is required")
        display_name = str(body.get("displayName") or gid)
        members_in = sorted(
            {
                str(m["value"]).strip()
                for m in (body.get("members") or [])
                if isinstance(m, dict) and m.get("value")
            }
        )
        with db.tx() as conn:
            for pid in members_in:
                _reject_service_principal(conn, pid)
            if members_in:
                known = {
                    r["principal_id"]
                    for r in conn.execute(
                        "select principal_id from principal where principal_id = any(%s)", (members_in,)
                    ).fetchall()
                }
                missing = sorted(set(members_in) - known)
                if missing:
                    raise HTTPException(400, f"unknown group members: {', '.join(missing)}")
            # New SCIM groups default fail-closed (allow_release = false).
            conn.execute(
                """insert into acg_group (group_id, display_name, allow_release) values (%s, %s, false)
                   on conflict (group_id) do update set display_name = excluded.display_name""",
                (gid, display_name),
            )
            added_pids: list[str] = []
            for pid in members_in:
                ins = conn.execute(
                    "insert into principal_group values (%s, %s) on conflict do nothing returning principal_id",
                    (pid, gid),
                ).fetchone()
                if ins:
                    conn.execute(
                        "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'add')",
                        (pid, gid),
                    )
                    added_pids.append(pid)
            _prelock_spaces_for(conn, added_pids)
            for pid in added_pids:
                rescope_principal(conn, pid, "entitlement_added")
            g = conn.execute("select * from acg_group where group_id = %s", (gid,)).fetchone()
            ms = [
                r["principal_id"]
                for r in conn.execute(
                    "select principal_id from principal_group where group_id = %s order by principal_id",
                    (gid,),
                ).fetchall()
            ]
        return _scim_group_resource(g, ms)

    @router.patch("/scim/v2/Groups/{group_id}")
    def patch_group(group_id: str, body: dict, _=ScimCaller) -> dict:
        """Apply RFC 7644 Group PATCH operations (add/remove/replace members) and re-scope affected spaces immediately."""
        ops = body.get("Operations") or []
        with db.tx() as conn:
            g = conn.execute("select * from acg_group where group_id = %s", (group_id,)).fetchone()
            if not g:
                raise HTTPException(404, "unknown group")
            # Pre-lock ALL spaces impacted by ANY operation in this PATCH in a single global sorted order (M11).
            candidate_pids: set[str] = {
                r["principal_id"]
                for r in conn.execute(
                    "select principal_id from principal_group where group_id = %s", (group_id,)
                ).fetchall()
            }
            for op in ops:
                path = str(op.get("path") or "")
                val = op.get("value")
                if 'value eq "' in path:
                    candidate_pids.add(path.split('value eq "', 1)[1].split('"', 1)[0])
                elif isinstance(val, list):
                    for e in val:
                        if isinstance(e, dict) and e.get("value"):
                            candidate_pids.add(str(e["value"]).strip())
                elif isinstance(val, dict):
                    if val.get("value"):
                        candidate_pids.add(str(val["value"]).strip())
                    if isinstance(val.get("members"), list):
                        for e in val["members"]:
                            if isinstance(e, dict) and e.get("value"):
                                candidate_pids.add(str(e["value"]).strip())
            _prelock_spaces_for(conn, sorted(candidate_pids))
            for op in ops:
                action = str(op.get("op") or "").lower()
                path = str(op.get("path") or "")
                val = op.get("value")
                if action == "add" and (path.lower() == "members" or not path):
                    entries = val if isinstance(val, list) else ([val] if isinstance(val, dict) else [])
                    for e in entries:
                        pid = str(e.get("value") or "").strip()
                        if not pid:
                            continue
                        _reject_service_principal(conn, pid)
                        if not conn.execute(
                            "select 1 from principal where principal_id = %s", (pid,)
                        ).fetchone():
                            continue
                        inserted = conn.execute(
                            "insert into principal_group values (%s, %s) on conflict do nothing returning principal_id",
                            (pid, group_id),
                        ).fetchone()
                        if inserted:
                            conn.execute(
                                "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'add')",
                                (pid, group_id),
                            )
                            rescope_principal(conn, pid, "entitlement_added")
                elif action == "remove":
                    pids: list[str] = []
                    if 'value eq "' in path:
                        pids.append(path.split('value eq "', 1)[1].split('"', 1)[0])
                    elif isinstance(val, list):
                        pids.extend(str(e["value"]) for e in val if isinstance(e, dict) and e.get("value"))
                    elif isinstance(val, dict) and val.get("value"):
                        pids.append(str(val["value"]))
                    for pid in pids:
                        deleted = conn.execute(
                            "delete from principal_group where principal_id = %s and group_id = %s returning principal_id",
                            (pid, group_id),
                        ).fetchone()
                        if deleted:
                            conn.execute(
                                "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'remove')",
                                (pid, group_id),
                            )
                            rescope_principal(conn, pid, "revocation")
                elif action == "replace" and (
                    (path.lower() == "members" and isinstance(val, list))
                    or (not path and isinstance(val, dict) and isinstance(val.get("members"), list))
                ):
                    member_entries = val if isinstance(val, list) else val["members"]
                    desired = {
                        str(e["value"])
                        for e in member_entries
                        if isinstance(e, dict) and e.get("value")
                    }
                    current = {
                        r["principal_id"]
                        for r in conn.execute(
                            "select principal_id from principal_group where group_id = %s", (group_id,)
                        ).fetchall()
                    }
                    affected = sorted((current - desired) | (desired - current))
                    _prelock_spaces_for(conn, affected)
                    for pid in sorted(current - desired):
                        conn.execute(
                            "delete from principal_group where principal_id = %s and group_id = %s",
                            (pid, group_id),
                        )
                        conn.execute(
                            "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'remove')",
                            (pid, group_id),
                        )
                        rescope_principal(conn, pid, "revocation")
                    for pid in sorted(desired - current):
                        _reject_service_principal(conn, pid)
                        if not conn.execute(
                            "select 1 from principal where principal_id = %s", (pid,)
                        ).fetchone():
                            continue
                        conn.execute(
                            "insert into principal_group values (%s, %s) on conflict do nothing",
                            (pid, group_id),
                        )
                        conn.execute(
                            "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'add')",
                            (pid, group_id),
                        )
                        rescope_principal(conn, pid, "entitlement_added")
            ms = [
                r["principal_id"]
                for r in conn.execute(
                    "select principal_id from principal_group where group_id = %s order by principal_id",
                    (group_id,),
                ).fetchall()
            ]
        return _scim_group_resource(g, ms)

    # ------------------------------------------------------------ IdP drift reconciliation

    @router.post("/v1/entitlements/reconcile")
    def reconcile_entitlements(body: ReconcileIn, _=EdgeOrCoreCaller) -> dict:
        """Authoritative IdP snapshot sync: detects and fixes any drift from missed webhooks atomically."""
        added_memberships: list[dict] = []
        removed_memberships: list[dict] = []
        rescoped: list[dict] = []
        with db.tx() as conn:
            for item in body.principals:
                _reject_service_principal(conn, item.principal_id)
            _prelock_spaces_for(conn, [item.principal_id for item in body.principals])
            for item in body.principals:
                prior = conn.execute(
                    "select barrier, active from principal where principal_id = %s", (item.principal_id,)
                ).fetchone()
                prior_groups = (
                    {
                        r["group_id"]
                        for r in conn.execute(
                            "select group_id from principal_group where principal_id = %s",
                            (item.principal_id,),
                        ).fetchall()
                    }
                    if prior
                    else set()
                )
                conn.execute(
                    """insert into principal (principal_id, display_name, barrier, can_act, is_compliance, active)
                       values (%s, %s, %s, %s, %s, %s)
                       on conflict (principal_id) do update
                         set display_name = excluded.display_name, barrier = excluded.barrier,
                             can_act = excluded.can_act, is_compliance = excluded.is_compliance, active = excluded.active""",
                    (
                        item.principal_id,
                        item.display_name,
                        item.barrier,
                        item.can_act,
                        item.is_compliance,
                        item.active,
                    ),
                )
                ensure_personal_space(conn, item.principal_id)
                if not item.active:
                    rescoped.extend(_deactivate_user(conn, item.principal_id))
                    continue
                _sync_compliance_role(conn, item.principal_id, item.is_compliance)
                desired = set(item.groups)
                to_remove = sorted(prior_groups - desired)
                to_add = sorted(desired - prior_groups)
                for gid in to_remove:
                    conn.execute(
                        "delete from principal_group where principal_id = %s and group_id = %s",
                        (item.principal_id, gid),
                    )
                    conn.execute(
                        "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'remove')",
                        (item.principal_id, gid),
                    )
                    removed_memberships.append({"principal_id": item.principal_id, "group_id": gid})
                for gid in to_add:
                    conn.execute(
                        "insert into principal_group values (%s, %s) on conflict do nothing",
                        (item.principal_id, gid),
                    )
                    conn.execute(
                        "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'add')",
                        (item.principal_id, gid),
                    )
                    added_memberships.append({"principal_id": item.principal_id, "group_id": gid})
                barrier_changed = prior is not None and prior["barrier"] != item.barrier
                if to_remove or barrier_changed:
                    rescoped.extend(
                        rescope_principal(
                            conn, item.principal_id, "revocation", barrier_changed=barrier_changed
                        )
                    )
                elif to_add:
                    rescoped.extend(rescope_principal(conn, item.principal_id, "entitlement_added"))
        return {
            "checked": len(body.principals),
            "added": added_memberships,
            "removed": removed_memberships,
            "rescoped": rescoped,
        }

    return router
