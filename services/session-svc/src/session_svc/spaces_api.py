"""Spaces, personal sessions, epochs, room membership, and barrier-safe invite checks."""

from __future__ import annotations

import json
from typing import Any, Literal

from conclave_contracts import EpochInfo
from conclave_db import Database
from conclave_policy import authorize_join, groups_of, meets_admission
from conclave_service import EdgeOrCoreCaller, ServiceCaller, new_id
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .bridge import disable_bindings_for_removed_member
from .compliance import expire_wall_crossings, has_active_wall_crossing
from .epochs import epoch_info, members, start_new_epoch
from .helpers import _admit, _advisory_lock_key, _event, _principal, _space, _space_barriers


class SpaceIn(BaseModel):
    kind: Literal["personal", "private", "division"]
    name: str
    created_by: str
    members: list[str] = Field(default_factory=list)
    admission: list[list[str]] = Field(
        default_factory=list, description="division only: alternatives of required groups"
    )
    barriers: list[str] = Field(
        default_factory=list, description="optional declared barrier classes for the space"
    )
    division_id: str | None = None
    label_mode: Literal["per_person", "strict"] | None = None
    space_id: str | None = None


class SpaceUpdateIn(BaseModel):
    actor: str
    name: str | None = Field(default=None, max_length=120)
    archived: bool | None = None


class MemberIn(BaseModel):
    principal_id: str
    added_by: str


class CheckInviteIn(BaseModel):
    inviter: str
    candidate: str
    existing_members: list[str] = Field(default_factory=list)
    space_id: str | None = None


def build_spaces_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/spaces/check-invite")
    def check_invite(body: CheckInviteIn, _=ServiceCaller) -> dict:
        """Check ONLY Cedar barrier rules for a specific invite (never accepts arbitrary colleague lists)."""
        with db.tx() as conn:
            candidate = _principal(conn, body.candidate)
            if body.space_id:
                expire_wall_crossings(conn, space_id=body.space_id, principal_id=body.candidate)
                space = _space(conn, body.space_id)
                if body.inviter not in members(conn, body.space_id):
                    raise HTTPException(403, "inviter is not a member of this space")
                barriers = _space_barriers(conn, body.space_id)
                crossed = has_active_wall_crossing(conn, body.candidate, body.space_id)
            else:
                # When starting a new room, check ONLY against the inviter (never arbitrary caller-supplied pairs).
                space = {"space_id": "new-room", "kind": "private", "barriers": []}
                inv = _principal(conn, body.inviter)
                barriers = [inv["barrier"]] if inv.get("barrier") else []
                crossed = False
            decision = authorize_join(candidate, space, barriers, True, has_wall_crossing=crossed)
        return {"allowed": decision.allowed, "reason": decision.reason, "wall_crossed": crossed}


    @router.post("/v1/spaces")
    def create_space(body: SpaceIn, _=EdgeOrCoreCaller) -> dict:
        if body.space_id and body.space_id.startswith("personal_"):
            raise HTTPException(400, "space_id cannot use the reserved personal_ prefix")
        if body.kind == "personal":
            extra_members = [m for m in body.members if m != body.created_by]
            if extra_members:
                raise HTTPException(400, "personal sessions cannot include other members")
            clean_name = (body.name or "").strip()[:120] or "New session"
            title_custom = clean_name.lower() not in ("new session", "my workspace")
            space_id = body.space_id or new_id("ps")
            with db.tx() as conn:
                if body.space_id and conn.execute(
                    "select 1 from space where space_id = %s", (space_id,)
                ).fetchone():
                    raise HTTPException(409, "space_id already exists")
                conn.execute(
                    """insert into space (space_id, kind, name, created_by, title_customized)
                       values (%s, 'personal', %s, %s, %s)""",
                    (space_id, clean_name, body.created_by, title_custom),
                )
                space = _space(conn, space_id, for_update=True)
                _admit(conn, space, body.created_by)
                conn.execute("insert into space_member values (%s, %s, 1)", (space_id, body.created_by))
                info = start_new_epoch(conn, space, None)
            return {"space_id": space_id, "epoch": info["epoch"], "kind": "personal", "name": clean_name}

        if body.kind == "division" and (not body.admission or any(not alt for alt in body.admission)):
            raise HTTPException(400, "division space admission alternatives cannot be empty")
        space_id = body.space_id or new_id("sp")
        with db.tx() as conn:
            if body.space_id and conn.execute(
                "select 1 from space where space_id = %s", (space_id,)
            ).fetchone():
                raise HTTPException(409, "space_id already exists")
            conn.execute(
                """insert into space (space_id, kind, name, created_by, admission, barriers, division_id, label_mode, title_customized)
                   values (%s, %s, %s, %s, %s, %s, %s, %s, true)""",
                (
                    space_id,
                    body.kind,
                    body.name,
                    body.created_by,
                    json.dumps(body.admission),
                    body.barriers,
                    body.division_id,
                    body.label_mode,
                ),
            )
            space = _space(conn, space_id, for_update=True)
            for pid in dict.fromkeys([body.created_by, *body.members]):
                _admit(conn, space, pid)
                conn.execute("insert into space_member values (%s, %s, 1)", (space_id, pid))
            info = start_new_epoch(conn, space, None)
            _event(conn, space_id, info["epoch"], f"Space created by {body.created_by}")
        return {"space_id": space_id, "epoch": info["epoch"]}


    @router.patch("/v1/spaces/{space_id}")
    def update_space(space_id: str, body: SpaceUpdateIn, _=EdgeOrCoreCaller) -> dict:
        """Rename or archive/unarchive an owner's personal session (strictly sole-owner; zero admin override)."""
        with db.tx() as conn:
            space = _space(conn, space_id, for_update=True)
            if space["kind"] != "personal":
                raise HTTPException(400, "only personal sessions can be renamed or archived here")
            if space["created_by"] != body.actor or body.actor not in members(conn, space_id):
                raise HTTPException(404, "unknown space")
            new_name = space["name"]
            new_custom = bool(space.get("title_customized"))
            if body.name is not None:
                cleaned = body.name.strip()[:120]
                if not cleaned:
                    raise HTTPException(400, "session name cannot be empty")
                new_name = cleaned
                new_custom = True
            new_archived = space.get("archived_at")
            if body.archived is True and new_archived is None:
                # Serialize concurrent archive calls for the same owner so >= 1 active personal session always remains.
                conn.execute("select pg_advisory_xact_lock(%s)", (_advisory_lock_key(f"personal_archive:{body.actor}"),))
                others = conn.execute(
                    """
                    select count(*)::int as cnt
                    from space s join space_member m using (space_id)
                    where m.principal_id = %s and s.kind = 'personal'
                      and s.archived_at is null and s.space_id <> %s
                    """,
                    (body.actor, space_id),
                ).fetchone()["cnt"]
                if others < 1:
                    raise HTTPException(400, "cannot archive your only active personal session")
                # Cancel any active tasks and their pending approvals when archiving a session.
                cancelled = conn.execute(
                    """update task set status = 'cancelled', ended_at = now()
                       where space_id = %s and status = 'running' returning task_id""",
                    (space_id,),
                ).fetchall()
                if cancelled:
                    conn.execute(
                        "update approval set status = 'cancelled', decided_at = now() where task_id = any(%s) and status = 'pending'",
                        ([r["task_id"] for r in cancelled],),
                    )
                conn.execute(
                    "update space set name = %s, title_customized = %s, archived_at = now() where space_id = %s",
                    (new_name, new_custom, space_id),
                )
            elif body.archived is False:
                conn.execute(
                    "update space set name = %s, title_customized = %s, archived_at = null where space_id = %s",
                    (new_name, new_custom, space_id),
                )
            else:
                conn.execute(
                    "update space set name = %s, title_customized = %s where space_id = %s",
                    (new_name, new_custom, space_id),
                )
            updated = conn.execute("select * from space where space_id = %s", (space_id,)).fetchone()
        return {
            "space_id": updated["space_id"],
            "kind": updated["kind"],
            "name": updated["name"],
            "archived_at": updated.get("archived_at"),
            "current_epoch": updated["current_epoch"],
        }


    @router.get("/v1/spaces")
    def list_spaces(principal_id: str, include_archived: bool = False, _=ServiceCaller) -> list[dict]:
        """The directory: spaces you're in (with live working/idle activity status), plus joinable division spaces."""
        with db.tx() as conn:
            person = _principal(conn, principal_id)
            if not person.get("active", True):
                raise HTTPException(403, "account is inactive")
            mine_rows = conn.execute(
                """
                select s.space_id, s.kind, s.name, s.current_epoch, s.division_id, s.archived_at, s.created_at,
                       true as member,
                       (select count(*)::int from task t
                        where t.space_id = s.space_id and t.status = 'running' and t.parent_task_id is null) as active_tasks,
                       (select count(*)::int from approval a join task t using (task_id)
                        where t.space_id = s.space_id and a.status = 'pending') as pending_approvals,
                       greatest(
                         s.created_at,
                         coalesce((select max(msg.created_at) from message msg where msg.space_id = s.space_id), s.created_at),
                         coalesce((select max(t.created_at) from task t where t.space_id = s.space_id), s.created_at)
                       ) as last_activity_at,
                       (select max(msg.created_at) from message msg
                        where msg.space_id = s.space_id and msg.kind = 'agent') as last_agent_at
                from space s join space_member m using (space_id)
                where m.principal_id = %s and (%s or s.archived_at is null)
                order by s.kind, last_activity_at desc, s.name
                """,
                (principal_id, include_archived),
            ).fetchall()
            mine = []
            for r in mine_rows:
                item = dict(r)
                active = int(item.get("active_tasks") or 0)
                pending = int(item.get("pending_approvals") or 0)
                # Parked approvals keep task.status='running', so pending_approvals takes precedence over working!
                item["activity_state"] = "needs_input" if pending > 0 else ("working" if active > 0 else "idle")
                mine.append(item)
            groups = groups_of(conn, principal_id)
            candidates = conn.execute(
                """
                select * from space s where kind = 'division' and archived_at is null
                and not exists (select 1 from space_member m where m.space_id = s.space_id and m.principal_id = %s)
                order by s.name
                """,
                (principal_id,),
            ).fetchall()
            joinable = []
            for r in candidates:
                qualifies = meets_admission(groups, r["admission"])
                if not qualifies:
                    continue
                barriers = _space_barriers(conn, r["space_id"])
                crossed = has_active_wall_crossing(conn, principal_id, r["space_id"])
                if not authorize_join(person, r, barriers, qualifies, has_wall_crossing=crossed).allowed:
                    continue
                joinable.append(
                    {
                        "space_id": r["space_id"],
                        "kind": r["kind"],
                        "name": r["name"],
                        "current_epoch": r["current_epoch"],
                        "division_id": r.get("division_id"),
                        "member": False,
                        "active_tasks": 0,
                        "pending_approvals": 0,
                        "activity_state": "idle",
                    }
                )
        return [*mine, *joinable]


    @router.get("/v1/spaces/{space_id}")
    def get_space(space_id: str, _=ServiceCaller) -> dict:
        with db.tx() as conn:
            space = _space(conn, space_id, for_update=False)
            return {
                "space_id": space_id,
                "kind": space["kind"],
                "name": space["name"],
                "current_epoch": space["current_epoch"],
                "division_id": space.get("division_id"),
                "label_mode": space.get("label_mode"),
                "admission": space.get("admission", []),
                "members": members(conn, space_id),
            }


    @router.get("/v1/spaces/{space_id}/epochs/{epoch}", response_model=EpochInfo)
    def get_epoch(space_id: str, epoch: int, _=ServiceCaller) -> Any:
        with db.tx() as conn:
            # Expire any overdue wall-crossings in this space in real time (M9).
            expire_wall_crossings(conn, space_id=space_id)
            info = epoch_info(conn, space_id, epoch)
        if not info:
            raise HTTPException(404, "unknown epoch")
        return info


    @router.post("/v1/spaces/{space_id}/members")
    def add_member(space_id: str, body: MemberIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            expire_wall_crossings(conn, space_id=space_id, principal_id=body.principal_id)
            space = _space(conn, space_id, for_update=True)
            if space["kind"] == "personal":
                raise HTTPException(400, "personal spaces have one member")
            if conn.execute(
                "select 1 from space_member where space_id=%s and principal_id=%s", (space_id, body.principal_id)
            ).fetchone():
                return {"space_id": space_id, "epoch": space["current_epoch"], "changed": False}
            _admit(conn, space, body.principal_id)
            name = _principal(conn, body.principal_id)["display_name"]
            if space["kind"] == "division":
                conn.execute(
                    "insert into space_member values (%s, %s, %s)",
                    (space_id, body.principal_id, space["current_epoch"]),
                )
                return {"space_id": space_id, "epoch": space["current_epoch"], "changed": False}
            conn.execute(
                "insert into space_member values (%s, %s, %s)",
                (space_id, body.principal_id, space["current_epoch"] + 1),
            )
            info = start_new_epoch(conn, space, "member_joined")
            _event(
                conn,
                space_id,
                info["epoch"],
                f"{name} joined · agents restarted for the people now here",
                kind_detail="member_joined",
                principal_id=body.principal_id,
            )
        return {"space_id": space_id, "epoch": info["epoch"], "changed": True}


    @router.delete("/v1/spaces/{space_id}/members/{principal_id}")
    def remove_member(space_id: str, principal_id: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            space = _space(conn, space_id, for_update=True)
            if space["kind"] == "personal":
                raise HTTPException(400, "cannot remove the sole owner of a personal session")
            conn.execute(
                "delete from space_member where space_id = %s and principal_id = %s", (space_id, principal_id)
            )
            disable_bindings_for_removed_member(conn, space_id, principal_id)
            if space["kind"] == "division":
                return {"space_id": space_id, "epoch": space["current_epoch"], "changed": False}
            info = start_new_epoch(conn, space, "member_left")
            _event(
                conn,
                space_id,
                info["epoch"],
                "Someone left · agents restarted for the people now here",
                kind_detail="member_left",
            )
        return {"space_id": space_id, "epoch": info["epoch"], "changed": True}

    return router
