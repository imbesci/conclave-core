from __future__ import annotations

from typing import Any

from conclave_policy import authorize_join, barrier_conflicts, flow_allowed, groups_of, meets_admission
from conclave_service import new_id
from fastapi import HTTPException
from pydantic import Field

from session_svc.governance.compliance.wall_crossings import expire_wall_crossings, has_active_wall_crossing
from session_svc.governance.content_guard.checking import check_text_dlp_global, classify_text_to_label_ids
from session_svc.platform_tools.actions.common import ShortStr
from session_svc.platform_tools.making.audience import _target
from session_svc.platform_tools.making.inputs import Input, Named, OneLine
from session_svc.platform_tools.making.proposals import Ask, Proposal
from session_svc.spaces.epochs import members, settle_entitlements, start_new_epoch
from session_svc.spaces.membership.admission import _admit, check_cross_division_room_allowed
from session_svc.spaces.membership.lookups import _principal, _space, _space_barriers
from session_svc.spaces.membership.task_context import _event


class CreateRoomIn(Input):
    name: OneLine
    members: list[ShortStr] = Field(default_factory=list, max_length=40)


def _create_room_find(conn, ask: Ask) -> dict:
    person = ask.who.principal_id
    initial = list(dict.fromkeys([person, *ask.args.members]))
    return {"members": initial}


def _create_room_card(conn, ask: Ask, plan: dict) -> Proposal:
    person = ask.who.principal_id
    initial = list(plan.get("members") or [person])
    rows = conn.execute(
        "select principal_id, display_name, active, is_service from principal where principal_id = any(%s)",
        (initial,),
    ).fetchall()
    by_id = {r["principal_id"]: r for r in rows}
    missing = [m for m in initial if m not in by_id or not by_id[m]["active"] or by_id[m]["is_service"]]
    if missing:
        raise HTTPException(404, f"unknown or inactive member(s): {', '.join(missing[:5])}")
    cross_ok, cross_reason = check_cross_division_room_allowed(conn, initial)
    if not cross_ok:
        raise HTTPException(403, cross_reason or "cross-division private room is not allowed")
    conflicts = barrier_conflicts(conn)
    all_barriers: list[str] = []
    for pid in initial:
        p = _principal(conn, pid)
        dec = authorize_join(
            p,
            {"space_id": "new-room", "kind": "private", "barriers": []},
            all_barriers,
            True,
            has_wall_crossing=False,
            conflict_pairs=conflicts,
        )
        if not dec.allowed:
            raise HTTPException(403, dec.reason or "ethical barrier conflict prevents creating this room")
        all_barriers.extend(p.get("barriers") or ([] if not p.get("barrier") else [p["barrier"]]))
    check_text_dlp_global(conn, actor=person, texts=[ask.args.name])
    name_labels = sorted({*ask.labels, *classify_text_to_label_ids(conn, [ask.args.name])})
    if name_labels and not flow_allowed(conn, name_labels, initial):
        raise HTTPException(
            403,
            "This room name or context carries restricted information that not all initial members may see.",
        )
    names = ", ".join(by_id[m]["display_name"] for m in initial[:8])
    if len(initial) > 8:
        names += f" and {len(initial) - 8} more"
    return Proposal(
        [("Room", ask.args.name), ("Kind", "Private room"), ("Members", names)],
        f"Create private room '{ask.args.name}' with {len(initial)} member(s).",
        plan,
        elsewhere=True,
        labels=ask.labels,
    )


def _create_room_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    initial = list(dict.fromkeys([person, *(plan.get("members") or [])]))
    settle_entitlements(conn, initial)
    cross_ok, cross_reason = check_cross_division_room_allowed(conn, initial)
    if not cross_ok:
        raise HTTPException(403, cross_reason or "cross-division room denied")
    name_labels = sorted({*ask.labels, *classify_text_to_label_ids(conn, [ask.args.name])})
    if name_labels and not flow_allowed(conn, name_labels, initial):
        raise HTTPException(
            403,
            "This room name or context carries restricted information that not all initial members may see.",
        )
    space_id = new_id("sp")
    conn.execute(
        """insert into space (space_id, kind, name, created_by, admission, barriers, title_customized, title_source)
           values (%s, 'private', %s, %s, '[]', '{}', true, 'user')""",
        (space_id, ask.args.name, person),
    )
    space = _space(conn, space_id, for_update=True)
    for pid in initial:
        _admit(conn, space, pid)
        conn.execute("insert into space_member values (%s, %s, 1)", (space_id, pid))
    info = start_new_epoch(conn, space, None)
    check_text_dlp_global(conn, actor=person, texts=[ask.args.name], allowed_space=space)
    _event(conn, space_id, info["epoch"], f"Space created by {person}")
    return (
        "space",
        space_id,
        {"space_id": space_id, "name": ask.args.name, "epoch": info["epoch"], "members": initial},
    )


class InviteMemberIn(Input):
    principal_id: ShortStr
    room: Named = ""


def _invite_find(conn, ask: Ask) -> dict:
    room = _target(conn, ask, ask.args.room)
    return {"space_id": room["space_id"], "principal_id": ask.args.principal_id}


def _invite_card(conn, ask: Ask, plan: dict) -> Proposal:
    room = conn.execute("select * from space where space_id = %s", (plan["space_id"],)).fetchone()
    if not room or room.get("archived_at") is not None:
        raise HTTPException(404, "unknown or archived room")
    if room["kind"] == "personal":
        raise HTTPException(400, "personal sessions cannot have additional members")
    person = ask.who.principal_id
    current_mems = members(conn, room["space_id"])
    if person not in current_mems:
        raise HTTPException(403, "you are not a member of that room")
    pid = plan["principal_id"]
    expire_wall_crossings(conn, space_id=room["space_id"], principal_id=pid)
    cand = _principal(conn, pid)
    if not cand.get("active", True) or cand.get("is_service"):
        raise HTTPException(404, f"unknown or inactive principal {pid}")
    barriers = _space_barriers(conn, room["space_id"])
    crossed = has_active_wall_crossing(conn, pid, room["space_id"])
    admission = room.get("admission") or []
    qualifies = (not admission) or meets_admission(groups_of(conn, pid), admission)
    dec = authorize_join(
        cand, room, barriers, qualifies, has_wall_crossing=crossed, conflict_pairs=barrier_conflicts(conn)
    )
    if not dec.allowed:
        raise HTTPException(403, dec.reason or "this person cannot be invited to that room")
    if room["kind"] == "private":
        cross_ok, cross_reason = check_cross_division_room_allowed(
            conn, [*current_mems, pid], space_id=room["space_id"]
        )
        if not cross_ok:
            raise HTTPException(403, cross_reason or "cross-division invite denied")
    return Proposal(
        [("Room", room["name"]), ("Invite", cand["display_name"]), ("Principal ID", pid)],
        f"Invite {cand['display_name']} to '{room['name']}'.",
        plan,
        elsewhere=(room["space_id"] != ask.space["space_id"]),
        labels=ask.labels,
    )


def _invite_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    space_id, pid = plan["space_id"], plan["principal_id"]
    expire_wall_crossings(conn, space_id=space_id, principal_id=pid)
    space = _space(conn, space_id, for_update=True)
    if space["kind"] == "personal":
        raise HTTPException(400, "personal spaces have one member")
    if conn.execute(
        "select 1 from space_member where space_id = %s and principal_id = %s", (space_id, pid)
    ).fetchone():
        return (
            "space_member",
            f"{space_id}:{pid}",
            {"space_id": space_id, "principal_id": pid, "changed": False, "epoch": space["current_epoch"]},
        )
    settle_entitlements(conn, [pid])
    _admit(conn, space, pid)
    if space["kind"] == "private":
        cross_ok, cross_reason = check_cross_division_room_allowed(
            conn, [*members(conn, space_id), pid], space_id=space_id
        )
        if not cross_ok:
            raise HTTPException(403, cross_reason or "cross-division invite denied")
    name = _principal(conn, pid)["display_name"]
    if space["kind"] == "division":
        conn.execute("insert into space_member values (%s, %s, %s)", (space_id, pid, space["current_epoch"]))
        return (
            "space_member",
            f"{space_id}:{pid}",
            {"space_id": space_id, "principal_id": pid, "changed": False, "epoch": space["current_epoch"]},
        )
    conn.execute("insert into space_member values (%s, %s, %s)", (space_id, pid, space["current_epoch"] + 1))
    info = start_new_epoch(conn, space, "member_joined")
    _event(
        conn,
        space_id,
        info["epoch"],
        f"{name} joined · agents restarted for the people now here",
        kind_detail="member_joined",
        principal_id=pid,
    )
    return (
        "space_member",
        f"{space_id}:{pid}",
        {"space_id": space_id, "principal_id": pid, "changed": True, "epoch": info["epoch"]},
    )
