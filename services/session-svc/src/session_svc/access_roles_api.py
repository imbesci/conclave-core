"""Roles: make one from ticked permissions, give it to people for the firm or one division, and take it back.

Nobody can hand out more than they hold. Making, changing, giving or taking away a role needs ``roles.manage`` and every
permission in that role. Built-in roles can be given but not changed; platform and compliance admins keep the right they
always had to give their own role and division admin.
"""

from __future__ import annotations

import json
import logging
import os
import re
from typing import Literal

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, ServiceIdentity
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .config_common import _is_internal_system_caller, _require_active, principal_roles
from .helpers import new_id
from .jobs import periodic
from .permissions import BY_ID, CATALOG, can, can_any

BuiltInRole = Literal["super_admin", "platform_admin", "division_admin", "compliance_admin"]
_ALWAYS_ONE_DIVISION = "division_admin"
log = logging.getLogger("conclave.access")


class RoleGrantIn(BaseModel):
    principal_id: str
    role: BuiltInRole
    scope_id: str = "*"
    granted_by: str = "system"


class RoleRevokeIn(BaseModel):
    principal_id: str
    role: BuiltInRole
    scope_id: str = "*"
    revoked_by: str = "system"


class RoleIn(BaseModel):
    actor: str
    name: str = Field(min_length=2, max_length=60)
    description: str = Field(default="", max_length=200)
    permissions: list[str] = Field(min_length=1, max_length=100)


class MemberIn(BaseModel):
    actor: str
    principal_id: str
    scope_id: str = Field(default="*", max_length=60)


def _role(conn, role_id: str, *, lock: bool = False) -> dict:
    row = conn.execute(
        "select * from access_role where role_id = %s" + (" for update" if lock else ""), (role_id,)
    ).fetchone()
    if not row:
        raise HTTPException(404, "this role no longer exists")
    return row


def _held_for_the_firm(conn, actor: str) -> set[str]:
    return {
        r["permission"]
        for r in conn.execute(
            "select distinct permission from principal_permission where principal_id = %s and scope_id = '*'", (actor,)
        ).fetchall()
    }


def _may_hand_out(conn, actor: str, role: dict, held: set[str] | None = None) -> bool:
    held = _held_for_the_firm(conn, actor) if held is None else held
    if "roles.manage" in held and set(role["permissions"]) <= held:
        return True
    if not role["built_in"]:
        return False
    enough = {
        "super_admin": ["super_admin"],
        "platform_admin": ["platform_admin"],
        "compliance_admin": ["compliance_admin"],
        "division_admin": ["platform_admin", "compliance_admin"],
    }[role["role_id"]]
    return bool(
        conn.execute(
            "select 1 from principal_permission where principal_id = %s and scope_id = '*' and role_id = any(%s) limit 1",
            (actor, enough),
        ).fetchone()
    )


def _need_every(conn, actor: str, permissions: set[str]) -> None:
    """403 unless ``actor`` manages roles and holds all of ``permissions`` for the firm."""
    _require_active(conn, actor)
    held = _held_for_the_firm(conn, actor)
    if "roles.manage" not in held:
        raise HTTPException(403, "you need the 'manage roles' permission")
    missing = sorted(BY_ID[p].name if p in BY_ID else p for p in permissions - held)
    if missing:
        raise HTTPException(403, f"you can only hand out permissions you have. You don't have: {', '.join(missing)}")


def _checked_permissions(asked: list[str]) -> list[str]:
    unknown = sorted(set(asked) - BY_ID.keys())
    if unknown:
        raise HTTPException(400, f"unknown permission: {', '.join(unknown)}")
    return [p.id for p in CATALOG if p.id in set(asked)]


def _firm_only(permissions: list[str]) -> list[str]:
    return [BY_ID[p].name for p in permissions if p in BY_ID and not BY_ID[p].per_division]


def _checked_scope(conn, role: dict, scope_id: str) -> str:
    scope = scope_id.strip() or "*"
    if role["role_id"] == _ALWAYS_ONE_DIVISION and scope == "*":
        raise HTTPException(400, "division_admin requires an explicit division_id scope")
    if scope == "*":
        return scope
    if role["built_in"] and role["role_id"] != _ALWAYS_ONE_DIVISION:
        raise HTTPException(400, f"{role['role_id']} scope_id must be '*'")
    if not conn.execute("select 1 from division where division_id = %s", (scope,)).fetchone():
        raise HTTPException(404, f"unknown division {scope!r}")
    whole = _firm_only(role["permissions"])
    if whole:
        raise HTTPException(400, f"this role can only be given for the whole firm, because of: {', '.join(whole)}")
    return scope


def _lock_person(conn, principal_id: str) -> dict:
    # Lock order everywhere: spaces by id, then the person.
    conn.execute(
        """select s.space_id from space s join space_member m using (space_id)
           where m.principal_id = %s order by s.space_id for update of s""",
        (principal_id,),
    ).fetchall()
    person = conn.execute(
        "select principal_id, is_service, active from principal where principal_id = %s for no key update", (principal_id,)
    ).fetchone()
    if not person:
        raise HTTPException(404, "unknown principal")
    return person


def _give(conn, role: dict, principal_id: str, scope_id: str, actor: str, *, internal: bool = False) -> None:
    if not internal:
        _require_active(conn, actor)
        if principal_id == actor:
            raise HTTPException(403, "cannot grant admin roles to yourself")
        if not _may_hand_out(conn, actor, role):
            raise HTTPException(403, f"you can't give the {role['name']} role: it includes permissions you don't have")
    scope = _checked_scope(conn, role, scope_id)
    person = _lock_person(conn, principal_id)
    if person.get("is_service"):
        raise HTTPException(400, "service principals cannot hold admin roles")
    if not person.get("active", True):
        raise HTTPException(403, "cannot grant admin roles to an inactive principal")
    table, column = ("principal_role", "role") if role["built_in"] else ("access_role_member", "role_id")
    conn.execute(
        f"insert into {table} (principal_id, {column}, scope_id, granted_by) values (%s, %s, %s, %s) on conflict do nothing",
        (principal_id, role["role_id"], scope, actor),
    )
    if role["role_id"] == "compliance_admin":
        conn.execute("update principal set is_compliance = true where principal_id = %s", (principal_id,))


def _take(conn, role: dict, principal_id: str, scope_id: str, actor: str, *, internal: bool = False) -> None:
    if not internal:
        _require_active(conn, actor)
        if not _may_hand_out(conn, actor, role):
            raise HTTPException(403, f"you can't remove the {role['name']} role: it includes permissions you don't have")
    _lock_person(conn, principal_id)
    if role["role_id"] == "super_admin" and not internal:
        # One at a time, so two super admins can't remove each other in the same moment.
        conn.execute("select pg_advisory_xact_lock(hashtext('conclave.super_admin'))")
        if not conn.execute(
            """select 1 from principal_permission
               where role_id = 'super_admin' and permission = 'roles.manage' and principal_id <> %s limit 1""",
            (principal_id,),
        ).fetchone():
            raise HTTPException(409, "this is the only super admin. Give someone else the role first")
    table, column = ("principal_role", "role") if role["built_in"] else ("access_role_member", "role_id")
    conn.execute(
        f"delete from {table} where principal_id = %s and {column} = %s and scope_id = %s",
        (principal_id, role["role_id"], scope_id),
    )
    # So an older Entra sign-in can't bring the role back.
    conn.execute("update principal set entitlements_updated_at = now() where principal_id = %s", (principal_id,))
    from .helpers import evict_entra_group_cache

    evict_entra_group_cache(conn, principal_id=principal_id)
    if role["role_id"] == "compliance_admin":
        conn.execute(
            """update principal set is_compliance = false where principal_id = %s and not exists (
                 select 1 from principal_role where principal_id = %s and role = 'compliance_admin')""",
            (principal_id, principal_id),
        )


@periodic("first_super_admin", seconds=30)
def give_first_super_admin(conn) -> str | None:
    """Make the person named in CONCLAVE_FIRST_SUPER_ADMIN (id or sign-in name) super admin while nobody active is one.

    This is how a new firm starts, and the way back in if the last super admin leaves the company.
    """
    name = os.environ.get("CONCLAVE_FIRST_SUPER_ADMIN", "").strip()
    if not name:
        return None
    conn.execute("select pg_advisory_xact_lock(hashtext('conclave.super_admin'))")
    if conn.execute("select 1 from principal_permission where role_id = 'super_admin' limit 1").fetchone():
        return None
    person = conn.execute(
        """select principal_id from principal where (principal_id = %(n)s or lower(upn) = lower(%(n)s)) and active and not is_service
           order by principal_id = %(n)s desc limit 1 for no key update""",
        {"n": name},
    ).fetchone()
    if not person:
        return None  # until they sign in for the first time
    conn.execute(
        """insert into principal_role (principal_id, role, scope_id, granted_by) values (%s, 'super_admin', '*', 'system')
           on conflict do nothing""",
        (person["principal_id"],),
    )
    log.warning("%s is now super admin: nobody was", person["principal_id"])
    return person["principal_id"]


def build_access_roles_router(db: Database) -> APIRouter:
    router = APIRouter()

    # ------------------------------------------------------------- built-in roles, by name (seed, Entra, scripts)
    @router.post("/v1/roles")
    def grant_role(body: RoleGrantIn, caller: ServiceIdentity = EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            internal = _is_internal_system_caller(caller, body.granted_by)
            _give(conn, _role(conn, body.role), body.principal_id, body.scope_id, body.granted_by, internal=internal)
        return {"ok": True}

    @router.delete("/v1/roles")
    def revoke_role(body: RoleRevokeIn, caller: ServiceIdentity = EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            internal = _is_internal_system_caller(caller, body.revoked_by)
            _take(conn, _role(conn, body.role), body.principal_id, body.scope_id, body.revoked_by, internal=internal)
        return {"ok": True}

    @router.get("/v1/roles/{principal_id}")
    def get_roles(principal_id: str, _=EdgeOrCoreCaller) -> list[dict]:
        with db.tx() as conn:
            return principal_roles(conn, principal_id)

    # ------------------------------------------------------------- every role, for the admin page
    @router.get("/v1/access/roles")
    def list_access_roles(viewer: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            _require_active(conn, viewer)
            if not can_any(conn, viewer, "roles.manage", "divisions.manage"):
                raise HTTPException(403, "you need the 'manage roles' permission")
            held = _held_for_the_firm(conn, viewer)
            roles = conn.execute(
                """select * from access_role
                   order by not built_in, array_position(array['super_admin','platform_admin','compliance_admin','division_admin'], role_id), lower(name)"""
            ).fetchall()
            members = conn.execute(
                """select g.role_id, g.principal_id, p.display_name, g.scope_id, g.granted_by
                   from (
                     select principal_id, role as role_id, scope_id, granted_by from principal_role
                     union all
                     select principal_id, role_id, scope_id, granted_by from access_role_member
                   ) g join principal p using (principal_id)
                   where p.active and not p.is_service order by p.display_name, g.scope_id"""
            ).fetchall()
            for r in roles:
                mine = [m for m in members if m["role_id"] == r["role_id"]]
                r["members"] = [{k: v for k, v in m.items() if k != "role_id"} for m in mine]
                r["can_give"] = _may_hand_out(conn, viewer, r, held)
                r["can_edit"] = not r["built_in"] and r["can_give"]
                r["firm_only"] = r["role_id"] != _ALWAYS_ONE_DIVISION and (
                    r["built_in"] or bool(_firm_only(r["permissions"]))
                )
            return {
                "catalog": [p._asdict() for p in CATALOG],
                "held": sorted(held),
                "can_create": can(conn, viewer, "roles.manage"),
                "roles": roles,
            }

    @router.post("/v1/access/roles")
    def create_role(body: RoleIn, _=EdgeOrCoreCaller) -> dict:
        perms = _checked_permissions(body.permissions)
        with db.tx() as conn:
            _need_every(conn, body.actor, set(perms))
            name = _free_name(conn, body.name, None)
            return conn.execute(
                """insert into access_role (role_id, name, description, permissions, created_by, updated_by)
                   values (%s, %s, %s, %s, %s, %s) returning *""",
                (new_id("role"), name, body.description.strip(), perms, body.actor, body.actor),
            ).fetchone()

    @router.put("/v1/access/roles/{role_id}")
    def change_role(role_id: str, body: RoleIn, _=EdgeOrCoreCaller) -> dict:
        perms = _checked_permissions(body.permissions)
        with db.tx() as conn:
            role = _role(conn, role_id, lock=True)
            if role["built_in"]:
                raise HTTPException(403, "built-in roles can't be changed. Make a copy instead")
            _need_every(conn, body.actor, set(perms) | set(role["permissions"]))
            whole = _firm_only(perms)
            if whole and conn.execute(
                "select 1 from access_role_member where role_id = %s and scope_id <> '*' limit 1", (role_id,)
            ).fetchone():
                raise HTTPException(
                    409, f"some people have this role for one division only, so it can't include: {', '.join(whole)}"
                )
            name = _free_name(conn, body.name, role_id)
            return conn.execute(
                """update access_role set name = %s, description = %s, permissions = %s, updated_by = %s, updated_at = now()
                   where role_id = %s returning *""",
                (name, body.description.strip(), perms, body.actor, role_id),
            ).fetchone()

    @router.delete("/v1/access/roles/{role_id}")
    def delete_role(role_id: str, actor: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            role = _role(conn, role_id, lock=True)
            if role["built_in"]:
                raise HTTPException(403, "built-in roles can't be deleted")
            _need_every(conn, actor, set(role["permissions"]))
            named = json.dumps([{"role_id": role_id}])
            rule = conn.execute(
                "select name from approval_policy where stages @> %s::jsonb order by name limit 1", (named,)
            ).fetchone()
            if rule:
                raise HTTPException(409, f"the approval rule {rule['name']!r} needs this role. Change that rule first")
            if conn.execute(
                "select 1 from approval where status = 'pending' and stages @> %s::jsonb limit 1", (named,)
            ).fetchone():
                raise HTTPException(409, "something is still waiting for approval by this role")
            conn.execute("delete from access_role where role_id = %s", (role_id,))
        return {"deleted": True}

    @router.post("/v1/access/roles/{role_id}/members")
    def add_member(role_id: str, body: MemberIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            _give(conn, _role(conn, role_id, lock=True), body.principal_id, body.scope_id, body.actor)
        return {"ok": True}

    @router.delete("/v1/access/roles/{role_id}/members")
    def remove_member(role_id: str, body: MemberIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            _take(conn, _role(conn, role_id, lock=True), body.principal_id, body.scope_id, body.actor)
        return {"ok": True}

    return router


def _free_name(conn, name: str, own_id: str | None) -> str:
    clean = re.sub(r"\s+", " ", name).strip()
    if len(clean) < 2:
        raise HTTPException(400, "give the role a name")
    if conn.execute(
        "select 1 from access_role where lower(name) = lower(%s) and role_id is distinct from %s", (clean, own_id)
    ).fetchone():
        raise HTTPException(409, f"there is already a role called {clean!r}")
    return clean
