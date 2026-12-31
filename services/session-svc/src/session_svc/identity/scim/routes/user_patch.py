from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

from conclave_db import Database
from conclave_policy import barriers_of
from fastapi import APIRouter, HTTPException

from session_svc.identity.scim.barriers import _normalize_scim_barriers, _sync_scim_barriers
from session_svc.identity.scim.identifiers import (
    _assert_can_rebind_oid,
    _assert_oid_available,
    _normalize_scim_new_pid,
    _valid_scim_oid,
)
from session_svc.identity.scim.provisioning import (
    _deactivate_user,
    _parse_scim_bool,
    _prelock_spaces_for,
    _reject_service_principal,
    _resolve_existing_scim_pid,
    _rotate_personal_on_reactivation,
    _sync_compliance_role,
)
from session_svc.identity.scim.resources import _scim_user_resource
from session_svc.identity.scim.schemas import _SCIM_PERSON, CONCLAVE_EXT_SCHEMA, ScimCaller

log = logging.getLogger("conclave.scim")


def add_user_patch_routes(router: APIRouter, db: Database, rescope_principal: Callable) -> None:
    @router.patch("/scim/v2/Users/{principal_id}")
    def patch_user(principal_id: str, body: dict, _=ScimCaller) -> dict:
        ops = body.get("Operations") or []
        with db.tx() as conn:
            pid = _resolve_existing_scim_pid(conn, principal_id) or principal_id
            _reject_service_principal(conn, pid)
            _prelock_spaces_for(conn, [pid])
            p = conn.execute(
                "select * from principal where principal_id = %s for no key update", (pid,)
            ).fetchone()
            if not p:
                raise HTTPException(404, "unknown user")
            prior_barriers = set(barriers_of(conn, pid))
            currently_active = bool(p["active"])

            final_active = currently_active
            saw_active_false = False
            for op in ops:
                low_p = str(op.get("path") or "").lower()
                v_p = op.get("value")
                if low_p == "active":
                    final_active = _parse_scim_bool(v_p, "active")
                    if not final_active:
                        saw_active_false = True
                elif not low_p and isinstance(v_p, dict) and "active" in v_p:
                    final_active = _parse_scim_bool(v_p["active"], "active")
                    if not final_active:
                        saw_active_false = True
            deactivating_patch = currently_active and saw_active_false and not final_active

            def _apply_patch_barrier(raw_b: Any, raw_bs: Any, patch_op: str) -> None:
                if deactivating_patch:
                    try:
                        with conn.transaction():
                            desired_b = _normalize_scim_barriers(raw_b, raw_bs)
                            _sync_scim_barriers(conn, pid, desired_b, op=patch_op)
                    except HTTPException as exc:
                        log.warning(
                            "scim patch barrier skipped for deactivating user %s: %s", pid, exc.detail
                        )
                else:
                    desired_b = _normalize_scim_barriers(raw_b, raw_bs)
                    _sync_scim_barriers(conn, pid, desired_b, op=patch_op)

            def _apply_ext(ext: dict, patch_op: str = "replace") -> None:
                if "barriers" in ext or "barrier" in ext:
                    _apply_patch_barrier(ext.get("barrier"), ext.get("barriers"), patch_op)
                if "canAct" in ext:
                    can_act_v = _parse_scim_bool(ext["canAct"], "canAct")
                    conn.execute(
                        "update principal set can_act = %s where principal_id = %s",
                        (can_act_v, pid),
                    )
                if "isCompliance" in ext:
                    _sync_compliance_role(conn, pid, _parse_scim_bool(ext["isCompliance"], "isCompliance"))

            for op in ops:
                patch_op = str(op.get("op") or "replace").strip().lower()
                path = str(op.get("path") or "")
                low = path.lower()
                val = op.get("value")
                if low == "active":
                    act_val = _parse_scim_bool(val, "active")
                    if not act_val:
                        _deactivate_user(conn, pid)
                        currently_active = False
                    else:
                        conn.execute(
                            "update principal set active = true where principal_id = %s",
                            (pid,),
                        )
                        _rotate_personal_on_reactivation(conn, pid, was_inactive=not currently_active)
                        currently_active = True
                elif low == "externalid":
                    valid_oid = _valid_scim_oid(val)
                    if valid_oid:
                        _assert_can_rebind_oid(p, valid_oid)
                        _assert_oid_available(conn, pid, valid_oid)
                        conn.execute(
                            "update principal set external_oid = %s where principal_id = %s",
                            (valid_oid, pid),
                        )
                elif low == "username" and isinstance(val, str) and val.strip():
                    _, next_upn = _normalize_scim_new_pid(val)
                    if next_upn:
                        other_u = conn.execute(
                            "select principal_id from principal where lower(upn) = %s and principal_id <> %s",
                            (next_upn, pid),
                        ).fetchone()
                        if other_u:
                            raise HTTPException(409, "userName is already bound to a different principal")
                        conn.execute(
                            "update principal set upn = %s where principal_id = %s",
                            (next_upn, pid),
                        )
                elif not low and isinstance(val, dict):
                    if "active" in val:
                        act_val = _parse_scim_bool(val["active"], "active")
                        if not act_val:
                            _deactivate_user(conn, pid)
                            currently_active = False
                        else:
                            conn.execute(
                                "update principal set active = true where principal_id = %s",
                                (pid,),
                            )
                            _rotate_personal_on_reactivation(conn, pid, was_inactive=not currently_active)
                            currently_active = True
                    if "externalId" in val:
                        valid_oid = _valid_scim_oid(val["externalId"])
                        if valid_oid:
                            _assert_can_rebind_oid(p, valid_oid)
                            _assert_oid_available(conn, pid, valid_oid)
                            conn.execute(
                                "update principal set external_oid = %s where principal_id = %s",
                                (valid_oid, pid),
                            )
                    if "userName" in val and isinstance(val["userName"], str) and val["userName"].strip():
                        _, next_upn = _normalize_scim_new_pid(val["userName"])
                        if next_upn:
                            other_u = conn.execute(
                                "select principal_id from principal where lower(upn) = %s and principal_id <> %s",
                                (next_upn, pid),
                            ).fetchone()
                            if other_u:
                                raise HTTPException(409, "userName is already bound to a different principal")
                            conn.execute(
                                "update principal set upn = %s where principal_id = %s",
                                (next_upn, pid),
                            )
                    if "displayName" in val and isinstance(val["displayName"], str):
                        conn.execute(
                            "update principal set display_name = %s where principal_id = %s",
                            (val["displayName"], pid),
                        )
                    if "barriers" in val or "barrier" in val:
                        _apply_patch_barrier(val.get("barrier"), val.get("barriers"), patch_op)
                    if isinstance(val.get(CONCLAVE_EXT_SCHEMA), dict):
                        _apply_ext(val[CONCLAVE_EXT_SCHEMA], patch_op)
                elif low in ("displayname", "name.formatted") and isinstance(val, str):
                    conn.execute("update principal set display_name = %s where principal_id = %s", (val, pid))
                elif low.endswith(":barriers") or low == "barriers":
                    _apply_patch_barrier(None, val if val is not None else [], patch_op)
                elif low.endswith(":barrier") or low == "barrier":
                    _apply_patch_barrier(val, None, patch_op)
                elif low.endswith(":iscompliance"):
                    _sync_compliance_role(conn, pid, _parse_scim_bool(val, "isCompliance"))
                elif low.endswith(":canact"):
                    can_act_v = _parse_scim_bool(val, "canAct")
                    conn.execute(
                        "update principal set can_act = %s where principal_id = %s",
                        (can_act_v, pid),
                    )
                elif isinstance(val, dict) and isinstance(val.get(CONCLAVE_EXT_SCHEMA), dict):
                    _apply_ext(val[CONCLAVE_EXT_SCHEMA], patch_op)
            if set(barriers_of(conn, pid)) != prior_barriers:
                rescope_principal(conn, pid, "revocation", barrier_changed=True)
            p = conn.execute(f"{_SCIM_PERSON} where principal_id = %s", (pid,)).fetchone()
            gs = [
                r["group_id"]
                for r in conn.execute(
                    "select group_id from principal_group where principal_id = %s order by group_id",
                    (pid,),
                ).fetchall()
            ]
            bs = sorted(barriers_of(conn, pid))
        return _scim_user_resource(p, gs, bs)
