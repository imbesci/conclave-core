from __future__ import annotations

import re

from conclave_contracts import tool_matches
from fastapi import HTTPException

from session_svc.features.evaluation import disabled_tools_for_task
from session_svc.grids.runs.ending import readable_by_space
from session_svc.platform_tools.making.inputs import JOINED, NAMES_SHOWN, NO_ROOM, NOT_FOR_ALL
from session_svc.platform_tools.making.proposals import Ask


def _target(conn, ask: Ask, named: str) -> dict:
    """The person's own open room with this link, id or name; the one the run is in when nothing is named."""
    if not named:
        return ask.space
    linked = re.search(r"/spaces/([\w-]+)", named)
    want = linked[1] if linked else named
    rooms = [r for r in ask.who.rooms.values() if not r.archived]
    found = [r for r in rooms if r.space_id == want] or [
        r for r in rooms if r.name.strip().casefold() == want.casefold()
    ]
    if not found:
        raise HTTPException(404, NO_ROOM)
    if len(found) > 1:
        raise HTTPException(
            409, "more than one of this person's rooms has that name, so give the room's link"
        )
    return conn.execute("select * from space where space_id = %s", (found[0].space_id,)).fetchone()


def _other(conn, ask: Ask, named: str, instead: str) -> dict:
    room = _target(conn, ask, named)
    if room["space_id"] == ask.space["space_id"]:
        raise HTTPException(409, f"that is this room: {instead}")
    return room


def _planned(conn, ask: Ask, plan: dict) -> dict:
    """The room of a plan, if it is still open and the person still in it."""
    known = ask.who.rooms.get(plan["space_id"])
    if not known or known.archived:
        raise HTTPException(404, NO_ROOM)
    return conn.execute("select * from space where space_id = %s", (plan["space_id"],)).fetchone()


def _members(conn, space_id: str) -> list[dict]:
    return conn.execute(
        """select p.principal_id, p.display_name from space_member m join principal p using (principal_id)
           where m.space_id = %s and p.active and not p.is_service order by p.display_name, p.principal_id""",
        (space_id,),
    ).fetchall()


def _audience(conn, ask: Ask, room: dict) -> tuple[str, list[str]]:
    """Who can see what is made in a room, for the card, and the ids that go in the plan."""
    people = _members(conn, room["space_id"])
    others = [p["display_name"] for p in people if p["principal_id"] != ask.who.principal_id]
    ids = [p["principal_id"] for p in people]
    more = len(others) - NAMES_SHOWN
    names = ", ".join(others[:NAMES_SHOWN]) + (f" and {more} more" if more > 0 else "")
    if room["kind"] == "division":
        return f"Anyone who can open this division room{f', now you, {names}' if others else ''}", ids
    return (f"You, {names}" if others else "Only you"), ids


def _nobody_new(conn, room: dict, plan: dict) -> None:
    """The card named who can see it. A division room's says that others can come in."""
    if room["kind"] != "division" and {p["principal_id"] for p in _members(conn, room["space_id"])} - set(
        plan["people"]
    ):
        raise HTTPException(409, JOINED)


def _in_room(conn, ask: Ask, plan: dict, labels: list[int]) -> tuple[dict, str]:
    """The planned room and who can see it, once everybody there may read this."""
    room = _planned(conn, ask, plan)
    off = disabled_tools_for_task(conn, {"requested_by": ask.who.principal_id}, room)
    if any(tool_matches(pattern, ask.tool) for pattern in off):
        raise HTTPException(403, "this is turned off for that room")
    if "people" in plan:
        _nobody_new(conn, room, plan)
    seen_by, plan["people"] = _audience(conn, ask, room)
    if not readable_by_space(conn, room, labels):
        raise HTTPException(403, NOT_FOR_ALL)
    return room, seen_by
