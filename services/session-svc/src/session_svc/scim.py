"""Native SCIM 2.0 (RFC 7644) provisioning endpoints for Okta / Microsoft Entra + IdP drift reconciliation.

Every group membership change, barrier change, or user deactivation flows through the same atomic re-scoping
engine as ``/v1/entitlements/events``, so revocations cancel running tasks, remove access from private and
division spaces, and rotate epochs immediately (<1s).
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import re
from collections.abc import Callable
from typing import Any

import psycopg
from conclave_db import Database
from conclave_policy import barriers_of
from conclave_service import EdgeOrCoreCaller, require_caller_roles
from fastapi import APIRouter, Depends, Header, HTTPException, Response
from pydantic import BaseModel, Field

from .config_common import IS_COMPLIANCE_SQL, is_valid_barrier
from .epochs import start_new_epoch
from .helpers import (
    _DESK_BARRIERS,
    assert_no_self_conflicting_barriers,
    conflicting_barriers_for,
    group_add_is_revocation,
    seed_legacy_scalar_barrier,
    sync_principal_barriers,
    table_barriers_of,
)

_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

log = logging.getLogger("conclave.scim")


def _scim_lock_key(tag: str) -> int:
    return int.from_bytes(hashlib.sha256(tag.encode("utf-8")).digest()[:8], "big", signed=True)


def _valid_scim_oid(raw: Any) -> str | None:
    """Only accept RFC 4122 UUIDs (Entra objectId) for external_oid binding; ignore default mailNickname strings (B4)."""
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    return s.lower() if _UUID_RE.fullmatch(s) else None


def _single_email_domain() -> str | None:
    raw = os.environ.get("CONCLAVE_EMAIL_DOMAIN", "").strip().lower()
    domains = [d.strip() for d in raw.split(",") if d.strip()]
    return domains[0] if len(domains) == 1 else None


def _normalize_scim_new_pid(raw_id: str) -> tuple[str, str | None]:
    """Return (principal_id, normalized_upn) for a new SCIM user.

    Only strips `@domain` when CONCLAVE_EMAIL_DOMAIN specifies a single matching domain (B3);
    preserves full `local@domain` on `upn` so Entra sign-in correlates even when core has no domain set (B5).
    """
    raw = raw_id.strip()
    if "@" not in raw:
        return raw, None
    local, _, domain = raw.partition("@")
    norm_local = local.strip().lower()
    norm_domain = domain.strip().lower()
    norm_upn = f"{norm_local}@{norm_domain}" if (norm_local and norm_domain) else None
    single_dom = _single_email_domain()
    if single_dom and norm_domain == single_dom and norm_local:
        return norm_local, norm_upn
    return (norm_upn or raw), norm_upn


def _assert_oid_available(conn, pid: str, ext_oid: str) -> None:
    """Return 409 (never 500) if another principal already owns this Entra object ID (B4, LOW-1, LOW-3)."""
    other = conn.execute(
        "select principal_id from principal where external_oid = %s and principal_id <> %s",
        (ext_oid, pid),
    ).fetchone()
    if other:
        raise HTTPException(409, "externalId is already bound to a different principal")


def _assert_can_rebind_oid(prior: dict | None, ext_oid: str) -> None:
    """N1: Never overwrite external_oid of a principal that has already signed in via Entra ID (409)."""
    if (
        prior is not None
        and prior.get("external_oid")
        and prior["external_oid"] != ext_oid
        and int(prior.get("last_entra_iat") or 0) > 0
    ):
        raise HTTPException(
            409, "cannot reassign externalId of a principal that has already signed in via Entra ID"
        )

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


# A person as SCIM shows them. `isCompliance` is whether they hold the compliance_admin role.
_SCIM_PERSON = f"select principal.*, {IS_COMPLIANCE_SQL} as is_compliance from principal"


def _normalize_scim_barriers(barrier_val: Any = None, barriers_val: Any = None) -> list[str]:
    out: set[str] = set()
    if barrier_val is not None:
        if not isinstance(barrier_val, str) or not is_valid_barrier(barrier_val):
            raise HTTPException(400, f"invalid barrier class {barrier_val!r}")
        if barrier_val.strip():
            out.add(barrier_val.strip().lower())
    if barriers_val is not None:
        if not isinstance(barriers_val, list):
            raise HTTPException(400, "barriers must be a list of strings")
        for raw in barriers_val:
            if not isinstance(raw, str) or not raw.strip() or not is_valid_barrier(raw):
                raise HTTPException(400, f"invalid barrier class {raw!r}")
            out.add(raw.strip().lower())
    return sorted(out)


def _sync_scim_barriers(conn, pid: str, desired: list[str], *, op: str = "replace") -> bool:
    """Apply SCIM add/remove/replace barrier mutations while preserving acl_push & entra deal walls (B1, M1, L4)."""
    from .helpers import act_as

    act_as(conn, "scim")
    seed_legacy_scalar_barrier(conn, pid)
    prior = table_barriers_of(conn, pid)
    norm_op = (op or "replace").strip().lower()
    desired_set = {b.strip().lower() for b in desired if b and b.strip()}
    if norm_op == "add":
        # R4-N5: Adding a desk barrier (public/private) via SCIM PATCH displaces conflicting directory/manual
        # desk rows (never acl_push and never opposing deal walls).
        desk_adds = desired_set & _DESK_BARRIERS
        displaced_desks: set[str] = set()
        if desk_adds:
            conflicts = conflicting_barriers_for(conn, desk_adds) & _DESK_BARRIERS
            if conflicts:
                rows = conn.execute(
                    "select lower(btrim(barrier)) as b, source from principal_barrier where principal_id = %s",
                    (pid,),
                ).fetchall()
                for r in rows:
                    if str(r["b"]) in conflicts and str(r["source"]) in ("entra", "scim", "manual", "legacy"):
                        displaced_desks.add(str(r["b"]))
        effective_prior = (
            table_barriers_of(conn, pid, exclude_sources=("entra", "scim", "manual", "legacy"))
            | {b for b in prior if b not in displaced_desks}
        )
        assert_no_self_conflicting_barriers(conn, effective_prior | desired_set, prior_barriers=prior)
        if displaced_desks:
            conn.execute(
                """delete from principal_barrier
                   where principal_id = %s and barrier = any(%s) and source = any(%s)""",
                (pid, sorted(displaced_desks), ["entra", "scim", "manual", "legacy"]),
            )
        for b in sorted(desired_set):
            conn.execute(
                """insert into principal_barrier (principal_id, barrier, source)
                   values (%s, %s, 'scim')
                   on conflict (principal_id, barrier, source) do nothing""",
                (pid, b),
            )
        return table_barriers_of(conn, pid) != prior
    if norm_op == "remove":
        if desired_set:
            desk_rems = sorted(desired_set & _DESK_BARRIERS)
            other_rems = sorted(desired_set - _DESK_BARRIERS)
            if desk_rems:
                # R4-N5: Removing a desk barrier also clears peer-directory Entra desk row so remove+add desk move works.
                conn.execute(
                    """delete from principal_barrier
                       where principal_id = %s and barrier = any(%s) and source = any(%s)""",
                    (pid, desk_rems, ["scim", "entra", "manual", "legacy"]),
                )
            if other_rems:
                conn.execute(
                    """delete from principal_barrier
                       where principal_id = %s and barrier = any(%s) and source = any(%s)""",
                    (pid, other_rems, ["scim", "manual", "legacy"]),
                )
        else:
            conn.execute(
                "delete from principal_barrier where principal_id = %s and source = any(%s)",
                (pid, ["scim", "legacy"]),
            )
        return table_barriers_of(conn, pid) != prior
    # Default: replace SCIM/legacy rows and displace conflicting Entra desk rows (H1), preserving acl_push & manual walls (L-c).
    _prior, changed = sync_principal_barriers(
        conn,
        pid,
        sorted(desired_set),
        source="scim",
        replace_sources=("scim", "legacy"),
        displace_sources=("entra",),
    )
    return changed


def _scim_user_resource(p: dict, groups: list[str], barriers: list[str] | None = None) -> dict:
    b_list = sorted(barriers) if barriers is not None else ([p["barrier"]] if p.get("barrier") else [])
    res: dict[str, Any] = {
        "schemas": [SCIM_USER_SCHEMA, CONCLAVE_EXT_SCHEMA],
        "id": p["principal_id"],
        "userName": p["principal_id"],
        "displayName": p["display_name"],
        "active": bool(p.get("active", True)),
        "groups": [{"value": g} for g in groups],
        CONCLAVE_EXT_SCHEMA: {
            "barrier": p.get("barrier"),
            "barriers": b_list,
            "canAct": bool(p.get("can_act", True)),
            "isCompliance": bool(p.get("is_compliance", False)),
        },
    }
    if p.get("external_oid"):
        res["externalId"] = p["external_oid"]
    return res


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
    barriers: list[str] | None = None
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
        deleted = conn.execute(
            "delete from principal_role where principal_id = %s and role = 'compliance_admin' returning role",
            (pid,),
        ).fetchall()
        if deleted:
            conn.execute(
                "update principal set entitlements_updated_at = now() where principal_id = %s",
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


def _prelock_spaces_for(conn, pids: list[str]) -> None:
    """Lock every space touched by a batch of principals in a single global sorted order to prevent deadlocks (M11)."""
    clean = sorted({p for p in pids if p})
    if not clean:
        return
    conn.execute(
        """select s.space_id from space s
           where exists (select 1 from space_member m where m.space_id = s.space_id and m.principal_id = any(%s))
           order by s.space_id for update""",
        (clean,),
    ).fetchall()


def _resolve_existing_scim_pid(
    conn, raw_id: str, *, external_id: str | None = None, allow_oid_lookup: bool = False
) -> str | None:
    """Resolve an incoming SCIM user id / UPN to an existing principal_id WITHOUT blind local-part stripping.

    - Exact `principal_id` match (case-preserving, then lowercased).
    - Exact `lower(upn)` match (correlates `kim@firm.example` <-> Entra `kim` safely across single- and multi-domain!).
    - Single-domain normalization ONLY when `CONCLAVE_EMAIL_DOMAIN` names one exact matching domain (B3).
    - `externalId` lookup ONLY on `POST /Users` when a valid UUID is provided (never on `PUT`/`PATCH /{id}`, LOW-1).
    """
    raw = raw_id.strip()
    if allow_oid_lookup:
        valid_oid = _valid_scim_oid(external_id)
        if valid_oid:
            by_oid = conn.execute(
                "select principal_id from principal where external_oid = %s", (valid_oid,)
            ).fetchone()
            if by_oid:
                return by_oid["principal_id"]
    if not raw:
        return None
    for cand in (raw, raw.lower()):
        hit = conn.execute(
            "select principal_id from principal where principal_id = %s", (cand,)
        ).fetchone()
        if hit:
            return hit["principal_id"]
    if "@" in raw:
        norm_upn = raw.lower()
        by_upn = conn.execute(
            "select principal_id from principal where lower(upn) = %s", (norm_upn,)
        ).fetchone()
        if by_upn:
            return by_upn["principal_id"]
        # B3: Strip domain ONLY when CONCLAVE_EMAIL_DOMAIN explicitly pins ONE matching corporate domain!
        local, _, domain = norm_upn.partition("@")
        single_dom = _single_email_domain()
        if single_dom and domain.strip() == single_dom and local.strip():
            hit = conn.execute(
                "select principal_id from principal where principal_id = %s", (local.strip(),)
            ).fetchone()
            if hit:
                return hit["principal_id"]
    return None


def _deactivate_user(conn, pid: str) -> list[dict]:
    """Deactivating a user in Okta/Entra strips all groups, admin roles & compliance authority, removes them from every
    shared space, cancels all tasks & pending approvals, and rotates affected private room epochs with revocation."""
    # Global lock order: lock spaces FIRST (sorted space_id), then lock/update principal!
    spaces = conn.execute(
        """select s.* from space s join space_member m using (space_id)
           where m.principal_id = %s
           order by s.space_id for update of s""",
        (pid,),
    ).fetchall()
    conn.execute("select 1 from principal where principal_id = %s for no key update", (pid,)).fetchone()
    removed = conn.execute(
        "delete from principal_group where principal_id = %s returning group_id", (pid,)
    ).fetchall()
    for r in removed:
        conn.execute(
            "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'remove')",
            (pid, r["group_id"]),
        )
    roles = conn.execute("delete from principal_role where principal_id = %s returning role", (pid,)).fetchall()
    conn.execute(
        "update principal set active = false, can_act = false, entitlements_updated_at = now() where principal_id = %s",
        (pid,),
    )
    from .helpers import evict_entra_group_cache

    evict_entra_group_cache(conn, principal_id=pid)
    if roles and not conn.execute("select 1 from principal_permission where permission = 'roles.manage' limit 1").fetchone():
        # Someone who left must lose access whatever they were, so this is said, not refused.
        log.error("Nobody can manage roles any more. Name the next super admin in CONCLAVE_FIRST_SUPER_ADMIN.")
    cancelled = conn.execute(
        "update task set status = 'cancelled', ended_at = now() where requested_by = %s and status = 'running' returning task_id",
        (pid,),
    ).fetchall()
    conn.execute(
        """update approval set status = 'cancelled', decided_at = now()
           where status = 'pending' and (approver = %s or task_id = any(%s))""",
        (pid, [r["task_id"] for r in cancelled]),
    )
    changed: list[dict] = []
    for sp in spaces:
        if sp["kind"] == "personal":
            # They keep the space, not what their groups let agents read in it: coming back starts from no groups.
            info = start_new_epoch(conn, sp, "revocation")
            changed.append({"space_id": sp["space_id"], "epoch": info["epoch"]})
            continue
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


def _rotate_personal_on_reactivation(conn, pid: str, *, was_inactive: bool) -> None:
    """Rotate a reactivated user's personal epoch so groups stripped before an upgrade cannot return."""
    person = conn.execute(
        "select entitlements_updated_at from principal where principal_id = %s", (pid,)
    ).fetchone()
    ent_at = person["entitlements_updated_at"] if person else None
    spaces = conn.execute(
        """select s.*, e.started_at as epoch_started_at
           from space s
           join space_member m using (space_id)
           left join epoch e on e.space_id = s.space_id and e.epoch = s.current_epoch
           where m.principal_id = %s and s.kind = 'personal'
           order by s.space_id for update of s""",
        (pid,),
    ).fetchall()
    for sp in spaces:
        stale = ent_at is not None and sp["epoch_started_at"] is not None and sp["epoch_started_at"] < ent_at
        if was_inactive or stale:
            start_new_epoch(conn, sp, "revocation")


def _group_members(conn, group_id: str) -> list[str]:
    return [
        r["principal_id"]
        for r in conn.execute(
            "select principal_id from principal_group where group_id = %s order by principal_id", (group_id,)
        ).fetchall()
    ]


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
        # B4: Only bind UUID-shaped externalId (Entra objectId); ignore default mailNickname strings!
        ext_oid = _valid_scim_oid(body.get("externalId"))
        raw_upn_src = str(body.get("userName") or raw_lookup).strip()
        default_pid, norm_upn = _normalize_scim_new_pid(raw_upn_src)
        if path_principal_id:
            # For PUT /Users/{id}, derive new pid from path id if creating.
            default_pid, path_upn = _normalize_scim_new_pid(path_principal_id)
            norm_upn = norm_upn or path_upn
        display_name = str(body.get("displayName") or raw_lookup)
        active = _parse_scim_bool(body["active"], "active") if "active" in body else True
        raw_ext = body.get(CONCLAVE_EXT_SCHEMA)
        ext: dict[str, Any] = raw_ext if isinstance(raw_ext, dict) else {}
        # Serialize first-sign-in races with `entra_sync` using the exact same sorted advisory tags!
        adv_tags = {f"entra_pid:{default_pid}"}
        if ext_oid:
            adv_tags.add(f"entra_oid:{ext_oid}")
        if norm_upn:
            adv_tags.add(f"entra_upn:{norm_upn}")
        try:
            with db.tx() as conn:
                for tag in sorted(adv_tags):
                    conn.execute("select pg_advisory_xact_lock(%s)", (_scim_lock_key(tag),))
                # LOW-1: Never allow PUT /Users/{id} body.externalId to redirect mutation to another principal!
                resolved = _resolve_existing_scim_pid(
                    conn,
                    raw_lookup,
                    external_id=ext_oid if path_principal_id is None else None,
                    allow_oid_lookup=(path_principal_id is None),
                )
                pid = resolved or default_pid
                _reject_service_principal(conn, pid)
                # Global lock order (M3): pre-lock spaces FIRST, then lock principal FOR NO KEY UPDATE!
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
                # Preserve existing barriers/can_act/is_compliance when SCIM PUT omits the Conclave extension.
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
                # B4 + N1: Allow authoritative SCIM PUT/POST to bind or correct external_oid only before first Entra sign-in.
                effective_oid = ext_oid if ext_oid is not None else (prior["external_oid"] if prior else None)
                effective_upn = norm_upn or (prior.get("upn") if prior else None)
                # Do NOT overwrite principal.barrier ahead of _sync_scim_barriers; DB trigger maintains the scalar mirror (P1-C1/C2).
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
                    # R4-N3 / R5-3: Deactivate leavers FIRST so a stale/malformed barrier never keeps a leaver active,
                    # then still persist valid barriers in an inner savepoint so inactive pre-hires keep their walls!
                    _deactivate_user(conn, pid)
                    if has_barrier_update:
                        try:
                            with conn.transaction():
                                desired_barriers = _normalize_scim_barriers(ext.get("barrier"), ext.get("barriers"))
                                _sync_scim_barriers(conn, pid, desired_barriers, op="replace")
                        except HTTPException as exc:
                            # R6-1: Only tolerate barrier errors when actively deactivating an existing active leaver!
                            # New pre-hires and already-inactive accounts with invalid/conflicting walls must fail closed.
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
                        "select group_id from principal_group where principal_id = %s order by group_id", (pid,)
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
            p = conn.execute(
                f"{_SCIM_PERSON} where principal_id = %s and not is_service", (pid,)
            ).fetchone()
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

    @router.patch("/scim/v2/Users/{principal_id}")
    def patch_user(principal_id: str, body: dict, _=ScimCaller) -> dict:
        ops = body.get("Operations") or []
        with db.tx() as conn:
            pid = _resolve_existing_scim_pid(conn, principal_id) or principal_id
            _reject_service_principal(conn, pid)
            # Global lock order: lock spaces FIRST, then lock principal FOR NO KEY UPDATE!
            _prelock_spaces_for(conn, [pid])
            p = conn.execute(
                "select * from principal where principal_id = %s for no key update", (pid,)
            ).fetchone()
            if not p:
                raise HTTPException(404, "unknown user")
            prior_barriers = set(barriers_of(conn, pid))
            currently_active = bool(p["active"])

            # R5-5: Check whether this PATCH explicitly deactivates the user so a conflicting/malformed barrier
            # in any operation order can never roll back a leaver's deactivation!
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
                        log.warning("scim patch barrier skipped for deactivating user %s: %s", pid, exc.detail)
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
                        # HIGH #6: Do NOT silently restore a previously revoked can_act on reactivation!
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
                    conn.execute(
                        "update principal set display_name = %s where principal_id = %s", (val, pid)
                    )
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
            # Global lock order (M3): serialize concurrent SCIM group ops via advisory lock (never FOR UPDATE
            # on acg_group, which conflicts with principal_group FK FOR KEY SHARE!), then lock spaces ascending,
            # then lock principals ascending FOR NO KEY UPDATE!
            conn.execute("select pg_advisory_xact_lock(%s)", (_scim_lock_key(f"scim_group:{gid}"),))
            resolved_members = sorted(
                {_resolve_existing_scim_pid(conn, m) or m for m in members_in}
            )
            for pid in resolved_members:
                _reject_service_principal(conn, pid)
            _prelock_spaces_for(conn, resolved_members)
            if resolved_members:
                known = {
                    r["principal_id"]
                    for r in conn.execute(
                        "select principal_id from principal where principal_id = any(%s) order by principal_id for no key update",
                        (resolved_members,),
                    ).fetchall()
                }
                missing = sorted(set(resolved_members) - known)
                if missing:
                    raise HTTPException(400, f"unknown group members: {', '.join(missing)}")
            conn.execute(
                """insert into acg_group (group_id, display_name, allow_release) values (%s, %s, false)
                   on conflict (group_id) do update set display_name = excluded.display_name""",
                (gid, display_name),
            )
            added_pids: list[str] = []
            for pid in resolved_members:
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
            add_reason = "revocation" if group_add_is_revocation(conn, [gid]) else "entitlement_added"
            for pid in added_pids:
                rescope_principal(conn, pid, add_reason)
            g = conn.execute("select * from acg_group where group_id = %s", (gid,)).fetchone()
            ms = [
                r["principal_id"]
                for r in conn.execute(
                    "select principal_id from principal_group where group_id = %s order by principal_id",
                    (gid,),
                ).fetchall()
            ]
        return _scim_group_resource(g, ms)

    @router.get("/scim/v2/Groups/{group_id}")
    def get_group(group_id: str, _=ScimCaller) -> dict:
        with db.tx() as conn:
            g = conn.execute("select * from acg_group where group_id = %s", (group_id,)).fetchone()
            if not g:
                raise HTTPException(404, "unknown group")
            return _scim_group_resource(g, _group_members(conn, group_id))

    @router.put("/scim/v2/Groups/{group_id}")
    def replace_group(group_id: str, body: dict, _=ScimCaller) -> dict:
        """Replace group attributes; replace members only when the request includes a `members` key."""
        with db.tx() as conn:
            g = conn.execute("select * from acg_group where group_id = %s", (group_id,)).fetchone()
            if not g:
                raise HTTPException(404, "unknown group")
            if name := str(body.get("displayName") or "").strip():
                conn.execute("update acg_group set display_name = %s where group_id = %s", (name, group_id))
                g = conn.execute("select * from acg_group where group_id = %s", (group_id,)).fetchone()
            if "members" not in body or body["members"] is None:
                return _scim_group_resource(g, _group_members(conn, group_id))
        members_in = [m for m in (body.get("members") or []) if isinstance(m, dict) and m.get("value")]
        return patch_group(group_id, {"Operations": [{"op": "replace", "path": "members", "value": members_in}]})

    @router.delete("/scim/v2/Groups/{group_id}", status_code=204)
    def delete_group(group_id: str, _=ScimCaller) -> Response:
        """The group is gone at the identity provider: everyone in it loses it, and their spaces are scoped again. The
        group's own row stays, because labels and policies name it; with nobody in it, it opens nothing."""
        with db.tx() as conn:
            conn.execute("select pg_advisory_xact_lock(%s)", (_scim_lock_key(f"scim_group:{group_id}"),))
            if not conn.execute("select 1 from acg_group where group_id = %s", (group_id,)).fetchone():
                raise HTTPException(404, "unknown group")
            pids = _group_members(conn, group_id)
            _prelock_spaces_for(conn, pids)
            conn.execute(
                "select 1 from principal where principal_id = any(%s) order by principal_id for no key update", (pids,)
            ).fetchall()
            for pid in sorted({*pids, *_group_members(conn, group_id)}):
                conn.execute("delete from principal_group where principal_id = %s and group_id = %s", (pid, group_id))
                conn.execute(
                    "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'remove')", (pid, group_id)
                )
                rescope_principal(conn, pid, "revocation")
        return Response(status_code=204)

    @router.patch("/scim/v2/Groups/{group_id}")
    def patch_group(group_id: str, body: dict, _=ScimCaller) -> dict:
        """Apply RFC 7644 Group PATCH operations (add/remove/replace members) and re-scope affected spaces immediately."""
        ops = body.get("Operations") or []
        with db.tx() as conn:
            # Serialize concurrent PATCH operations on the same group via advisory lock (never FOR UPDATE on
            # acg_group, which conflicts with principal_group FK FOR KEY SHARE — M3)!
            conn.execute("select pg_advisory_xact_lock(%s)", (_scim_lock_key(f"scim_group:{group_id}"),))
            g = conn.execute(
                "select * from acg_group where group_id = %s", (group_id,)
            ).fetchone()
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
            resolved_candidates: set[str] = set()
            for raw_cand in candidate_pids:
                resolved_candidates.add(_resolve_existing_scim_pid(conn, raw_cand) or raw_cand)
            _prelock_spaces_for(conn, sorted(resolved_candidates))
            if resolved_candidates:
                conn.execute(
                    "select 1 from principal where principal_id = any(%s) order by principal_id for no key update",
                    (sorted(resolved_candidates),),
                ).fetchall()
            for op in ops:
                action = str(op.get("op") or "").lower()
                path = str(op.get("path") or "")
                val = op.get("value")
                if action == "add" and (path.lower() == "members" or not path):
                    entries = val if isinstance(val, list) else ([val] if isinstance(val, dict) else [])
                    for e in entries:
                        raw_pid = str(e.get("value") or "").strip()
                        if not raw_pid:
                            continue
                        pid = _resolve_existing_scim_pid(conn, raw_pid) or raw_pid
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
                            rescope_principal(
                                conn,
                                pid,
                                "revocation" if group_add_is_revocation(conn, [group_id]) else "entitlement_added",
                            )
                elif action == "remove":
                    pids: list[str] = []
                    if 'value eq "' in path:
                        pids.append(path.split('value eq "', 1)[1].split('"', 1)[0])
                    elif isinstance(val, list):
                        pids.extend(str(e["value"]) for e in val if isinstance(e, dict) and e.get("value"))
                    elif isinstance(val, dict) and val.get("value"):
                        pids.append(str(val["value"]))
                    for raw_pid in pids:
                        pid = _resolve_existing_scim_pid(conn, raw_pid) or raw_pid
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
                    # LOW-2: Resolve UPN member values cleanly so group `replace` never strips UPN-referenced members!
                    desired = {
                        _resolve_existing_scim_pid(conn, str(e["value"])) or str(e["value"]).strip()
                        for e in member_entries
                        if isinstance(e, dict) and e.get("value")
                    }
                    current = {
                        r["principal_id"]
                        for r in conn.execute(
                            "select principal_id from principal_group where group_id = %s", (group_id,)
                        ).fetchall()
                    } & resolved_candidates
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
                        rescope_principal(
                            conn,
                            pid,
                            "revocation" if group_add_is_revocation(conn, [group_id]) else "entitlement_added",
                        )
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
        errors: list[dict] = []
        with db.tx() as conn:
            for item in body.principals:
                _reject_service_principal(conn, item.principal_id)
            rec_pids = sorted({item.principal_id for item in body.principals})
            _prelock_spaces_for(conn, rec_pids)
            if rec_pids:
                conn.execute(
                    "select 1 from principal where principal_id = any(%s) order by principal_id for no key update",
                    (rec_pids,),
                ).fetchall()
            for item in body.principals:
                item_added: list[dict] = []
                item_removed: list[dict] = []
                item_rescoped: list[dict] = []
                try:
                    # H1 / R4-N3 / R4-N4 / R5-2: Isolate each principal in its own SAVEPOINT. Apply deactivation and
                    # group removals FIRST, then sync barriers BEFORE any grant (to_add / compliance_admin) so a
                    # refused barrier NEVER grants deal access or creates/reactivates an unbarred principal!
                    with conn.transaction():
                        prior = conn.execute(
                            "select barrier, active, can_act from principal where principal_id = %s", (item.principal_id,)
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
                        # R6-4: Preserve prior can_act until barrier sync succeeds so a refused wall never grants can_act=True!
                        init_can_act = (
                            bool(prior["can_act"]) and bool(item.can_act)
                            if prior is not None and item.active
                            else item.can_act
                        )
                        conn.execute(
                            """insert into principal (principal_id, display_name, can_act, active)
                               values (%s, %s, %s, %s)
                               on conflict (principal_id) do update
                                 set display_name = excluded.display_name,
                                     can_act = excluded.can_act, active = excluded.active""",
                            (
                                item.principal_id,
                                item.display_name,
                                init_can_act,
                                item.active,
                            ),
                        )
                        ensure_personal_space(conn, item.principal_id)
                        if not item.active:
                            item_rescoped.extend(_deactivate_user(conn, item.principal_id))
                            # Record any barrier conflict or malformed barrier without rolling back deactivation (R4-N3, R5-3).
                            # R6-1: New/already-inactive users with bad walls roll back instead of saving an unwalled account!
                            try:
                                with conn.transaction():
                                    desired_barriers = _normalize_scim_barriers(item.barrier, item.barriers)
                                    _sync_scim_barriers(conn, item.principal_id, desired_barriers, op="replace")
                            except HTTPException as exc:
                                if prior is None or not prior["active"]:
                                    raise
                                log.warning(
                                    "reconcile barrier error for deactivated principal %s: %s",
                                    item.principal_id,
                                    exc.detail,
                                )
                                errors.append(
                                    {
                                        "principal_id": item.principal_id,
                                        "status": exc.status_code,
                                        "detail": exc.detail,
                                    }
                                )
                        else:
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
                                item_removed.append({"principal_id": item.principal_id, "group_id": gid})
                            # R5-2: Sync barriers BEFORE granting new groups, can_act=True, or compliance_admin!
                            barrier_changed = False
                            barrier_failed = False
                            try:
                                with conn.transaction():
                                    desired_barriers = _normalize_scim_barriers(item.barrier, item.barriers)
                                    barrier_changed = _sync_scim_barriers(
                                        conn, item.principal_id, desired_barriers, op="replace"
                                    )
                            except HTTPException as exc:
                                # New hire or reactivation with refused/invalid barrier must roll back completely!
                                if prior is None or not prior["active"]:
                                    raise
                                # Existing active user: keep revocations above, but NEVER grant new groups/roles/can_act!
                                to_add = []
                                barrier_failed = True
                                log.warning(
                                    "reconcile barrier conflict for principal %s: %s",
                                    item.principal_id,
                                    exc.detail,
                                )
                                errors.append(
                                    {
                                        "principal_id": item.principal_id,
                                        "status": exc.status_code,
                                        "detail": exc.detail,
                                    }
                                )
                            if not barrier_failed and item.can_act != init_can_act:
                                conn.execute(
                                    "update principal set can_act = %s where principal_id = %s",
                                    (item.can_act, item.principal_id),
                                )
                            if not (barrier_failed and item.is_compliance):
                                _sync_compliance_role(conn, item.principal_id, item.is_compliance)
                            added_now: list[str] = []
                            for gid in to_add:
                                try:
                                    with conn.transaction():
                                        conn.execute(
                                            "insert into principal_group values (%s, %s) on conflict do nothing",
                                            (item.principal_id, gid),
                                        )
                                        conn.execute(
                                            "insert into entitlement_event (principal_id, group_id, op) values (%s, %s, 'add')",
                                            (item.principal_id, gid),
                                        )
                                    added_now.append(gid)
                                    item_added.append({"principal_id": item.principal_id, "group_id": gid})
                                except psycopg.IntegrityError:
                                    # R4-N4: Unknown group must not roll back group removals or other principals.
                                    log.warning(
                                        "reconcile unknown group %s for principal %s", gid, item.principal_id
                                    )
                                    errors.append(
                                        {
                                            "principal_id": item.principal_id,
                                            "status": 400,
                                            "detail": f"unknown group {gid!r}",
                                        }
                                    )
                            add_is_rev = group_add_is_revocation(conn, added_now)
                            if to_remove or (prior is not None and barrier_changed) or add_is_rev:
                                item_rescoped.extend(
                                    rescope_principal(
                                        conn,
                                        item.principal_id,
                                        "revocation",
                                        barrier_changed=bool(prior is not None and barrier_changed),
                                    )
                                )
                            elif added_now:
                                item_rescoped.extend(rescope_principal(conn, item.principal_id, "entitlement_added"))
                except HTTPException as exc:
                    log.warning("reconcile failed for principal %s: %s", item.principal_id, exc.detail)
                    errors.append(
                        {"principal_id": item.principal_id, "status": exc.status_code, "detail": exc.detail}
                    )
                    continue
                except psycopg.IntegrityError as exc:
                    log.warning("reconcile integrity error for principal %s: %s", item.principal_id, exc)
                    errors.append(
                        {"principal_id": item.principal_id, "status": 400, "detail": "invalid principal or group reference"}
                    )
                    continue
                added_memberships.extend(item_added)
                removed_memberships.extend(item_removed)
                rescoped.extend(item_rescoped)
        return {
            "checked": len(body.principals),
            "added": added_memberships,
            "removed": removed_memberships,
            "rescoped": rescoped,
            "errors": errors,
        }

    return router
