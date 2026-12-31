from __future__ import annotations

import logging
from typing import Any

from fastapi import HTTPException

from session_svc.identity.scim.identifiers import _single_email_domain, _valid_scim_oid
from session_svc.spaces.epochs import start_new_epoch

log = logging.getLogger("conclave.scim")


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
        hit = conn.execute("select principal_id from principal where principal_id = %s", (cand,)).fetchone()
        if hit:
            return hit["principal_id"]
    if "@" in raw:
        norm_upn = raw.lower()
        by_upn = conn.execute(
            "select principal_id from principal where lower(upn) = %s", (norm_upn,)
        ).fetchone()
        if by_upn:
            return by_upn["principal_id"]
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
    roles = conn.execute(
        "delete from principal_role where principal_id = %s returning role", (pid,)
    ).fetchall()
    conn.execute(
        "update principal set active = false, can_act = false, entitlements_updated_at = now() where principal_id = %s",
        (pid,),
    )
    from session_svc.spaces.membership.lookups import evict_entra_group_cache

    evict_entra_group_cache(conn, principal_id=pid)
    if (
        roles
        and not conn.execute(
            "select 1 from principal_permission where permission = 'roles.manage' limit 1"
        ).fetchone()
    ):
        log.error(
            "Nobody can manage roles any more. Name the next super admin in CONCLAVE_FIRST_SUPER_ADMIN."
        )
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
            info = start_new_epoch(conn, sp, "revocation")
            changed.append({"space_id": sp["space_id"], "epoch": info["epoch"]})
            continue
        conn.execute(
            "delete from space_member where space_id = %s and principal_id = %s", (sp["space_id"], pid)
        )
        from session_svc.teams.bridge.deliveries import disable_bindings_for_removed_member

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
