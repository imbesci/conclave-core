from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

import psycopg
from conclave_db import Database
from conclave_policy import barriers_of
from fastapi import APIRouter, HTTPException

from session_svc.config.roles import IS_COMPLIANCE_SQL
from session_svc.identity.scim.barriers import _normalize_scim_barriers, _sync_scim_barriers
from session_svc.identity.scim.identifiers import (
    _assert_can_rebind_oid,
    _assert_oid_available,
    _normalize_scim_new_pid,
    _scim_lock_key,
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
from session_svc.identity.scim.schemas import _SCIM_PERSON, CONCLAVE_EXT_SCHEMA, SCIM_LIST_SCHEMA, ScimCaller

log = logging.getLogger("conclave.scim")


def add_users_routes(
    router: APIRouter, db: Database, ensure_personal_space: Callable, rescope_principal: Callable
) -> None:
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
            people = conn.execute(f"{_SCIM_PERSON} where not is_service order by principal_id").fetchall()
            resources = []
            for p in people:
                gs = [
                    r["group_id"]
                    for r in conn.execute(
                        "select group_id from principal_group where principal_id = %s order by group_id",
                        (p["principal_id"],),
                    ).fetchall()
                ]
                resources.append(_scim_user_resource(p, gs, sorted(barriers_of(conn, p["principal_id"]))))
        return {"schemas": [SCIM_LIST_SCHEMA], "totalResults": len(resources), "Resources": resources}

    def _upsert_scim_user(body: dict, *, path_principal_id: str | None = None) -> dict:
        raw_lookup = (path_principal_id or str(body.get("id") or body.get("userName") or "")).strip()
        if not raw_lookup:
            raise HTTPException(400, "userName is required")
        ext_oid = _valid_scim_oid(body.get("externalId"))
        raw_upn_src = str(body.get("userName") or raw_lookup).strip()
        default_pid, norm_upn = _normalize_scim_new_pid(raw_upn_src)
        if path_principal_id:
            default_pid, path_upn = _normalize_scim_new_pid(path_principal_id)
            norm_upn = norm_upn or path_upn
        display_name = str(body.get("displayName") or raw_lookup)
        active = _parse_scim_bool(body["active"], "active") if "active" in body else True
        raw_ext = body.get(CONCLAVE_EXT_SCHEMA)
        ext: dict[str, Any] = raw_ext if isinstance(raw_ext, dict) else {}
        adv_tags = {f"entra_pid:{default_pid}"}
        if ext_oid:
            adv_tags.add(f"entra_oid:{ext_oid}")
        if norm_upn:
            adv_tags.add(f"entra_upn:{norm_upn}")
        try:
            with db.tx() as conn:
                for tag in sorted(adv_tags):
                    conn.execute("select pg_advisory_xact_lock(%s)", (_scim_lock_key(tag),))
                resolved = _resolve_existing_scim_pid(
                    conn,
                    raw_lookup,
                    external_id=ext_oid if path_principal_id is None else None,
                    allow_oid_lookup=(path_principal_id is None),
                )
                pid = resolved or default_pid
                _reject_service_principal(conn, pid)
                _prelock_spaces_for(conn, [pid])
                prior = conn.execute(
                    f"""select barrier, can_act, {IS_COMPLIANCE_SQL} as is_compliance, active, external_oid, upn, last_entra_iat
                        from principal where principal_id = %s for no key update""",
                    (pid,),
                ).fetchone()
                if ext_oid:
                    _assert_can_rebind_oid(prior, ext_oid)
                    _assert_oid_available(conn, pid, ext_oid)
                if norm_upn:
                    other_upn = conn.execute(
                        "select principal_id from principal where lower(upn) = %s and principal_id <> %s",
                        (norm_upn, pid),
                    ).fetchone()
                    if other_upn:
                        raise HTTPException(409, "userName is already bound to a different principal")
                has_barrier_update = "barriers" in ext or "barrier" in ext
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
                effective_oid = ext_oid if ext_oid is not None else (prior["external_oid"] if prior else None)
                effective_upn = norm_upn or (prior.get("upn") if prior else None)
                conn.execute(
                    """insert into principal (principal_id, display_name, can_act, active, external_oid, upn)
                       values (%s, %s, %s, %s, %s, %s)
                       on conflict (principal_id) do update
                         set display_name = excluded.display_name,
                             can_act = excluded.can_act,
                             active = excluded.active,
                             external_oid = excluded.external_oid,
                             upn = coalesce(excluded.upn, principal.upn)""",
                    (pid, display_name, can_act, active, effective_oid, effective_upn),
                )
                ensure_personal_space(conn, pid)
                barrier_changed = False
                if not active:
                    _deactivate_user(conn, pid)
                    if has_barrier_update:
                        try:
                            with conn.transaction():
                                desired_barriers = _normalize_scim_barriers(
                                    ext.get("barrier"), ext.get("barriers")
                                )
                                _sync_scim_barriers(conn, pid, desired_barriers, op="replace")
                        except HTTPException as exc:
                            if prior is None or not prior["active"]:
                                raise
                            log.warning("leaver barrier sync skipped for %s: %s", pid, exc.detail)
                else:
                    if has_barrier_update:
                        desired_barriers = _normalize_scim_barriers(ext.get("barrier"), ext.get("barriers"))
                        barrier_changed = _sync_scim_barriers(conn, pid, desired_barriers, op="replace")
                    if prior is not None:
                        _rotate_personal_on_reactivation(conn, pid, was_inactive=not bool(prior["active"]))
                    _sync_compliance_role(conn, pid, is_compliance)
                    if prior is not None and barrier_changed:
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
        except psycopg.errors.UniqueViolation as exc:
            raise HTTPException(409, "principal identity conflicts with an existing account") from exc
        return _scim_user_resource(p, gs, bs)

    @router.post("/scim/v2/Users", status_code=201)
    def create_user(body: dict, _=ScimCaller) -> dict:
        return _upsert_scim_user(body)

    @router.get("/scim/v2/Users/{principal_id}")
    def get_user(principal_id: str, _=ScimCaller) -> dict:
        with db.tx() as conn:
            pid = _resolve_existing_scim_pid(conn, principal_id) or principal_id
            _reject_service_principal(conn, pid)
            p = conn.execute(f"{_SCIM_PERSON} where principal_id = %s and not is_service", (pid,)).fetchone()
            if not p:
                raise HTTPException(404, "unknown user")
            gs = [
                r["group_id"]
                for r in conn.execute(
                    "select group_id from principal_group where principal_id = %s order by group_id",
                    (pid,),
                ).fetchall()
            ]
            bs = sorted(barriers_of(conn, pid))
        return _scim_user_resource(p, gs, bs)

    @router.delete("/scim/v2/Users/{principal_id}", status_code=204)
    def delete_user(principal_id: str, _=ScimCaller) -> None:
        with db.tx() as conn:
            pid = _resolve_existing_scim_pid(conn, principal_id) or principal_id
            _reject_service_principal(conn, pid)
            p = conn.execute(
                "select principal_id from principal where principal_id = %s and not is_service",
                (pid,),
            ).fetchone()
            if not p:
                raise HTTPException(404, "unknown user")
            _deactivate_user(conn, pid)

    @router.put("/scim/v2/Users/{principal_id}")
    def put_user(principal_id: str, body: dict, _=ScimCaller) -> dict:
        """Full user replacement (used by Okta/Entra for profile/barrier/externalId updates — H1, B4, LOW-1)."""
        return _upsert_scim_user(body, path_principal_id=principal_id)
