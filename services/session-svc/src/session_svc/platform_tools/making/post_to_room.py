from __future__ import annotations

import json
import re

from conclave_service import new_id
from fastapi import HTTPException

from session_svc.documents.artifacts.content_scan import _scan_inline_dlp
from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.grids.runs.ending import readable_by_space
from session_svc.live.hub.live_hub import hub
from session_svc.messages.sharing import share_answer, shareable_answer
from session_svc.platform_tools.making.audience import _in_room, _other, _planned
from session_svc.platform_tools.making.inputs import NO_ROOM, NOT_FOR_ALL
from session_svc.platform_tools.making.proposals import Ask, Proposal
from session_svc.spaces.membership.acting_for import rooms_behind
from session_svc.spaces.membership.lookups import _principal
from session_svc.verification.checks.starting import message_text

CHECKED_ONLY = (
    "answers have to be checked before they go to another room. Give the answer here first, then post that answer once it "
    "has been checked"
)


def _post_find(conn, ask: Ask) -> dict:
    room = _other(conn, ask, ask.args.room, "answer here instead")
    if ask.args.text and ask.args.answer:
        raise HTTPException(422, "give either a text or an earlier answer, not both")
    if ask.args.text:
        return {"space_id": room["space_id"]}
    if ask.args.answer:
        linked = re.search(r"\bmsg_\w+", ask.args.answer)
        if not linked:
            raise HTTPException(422, "give the answer's link, or leave it out for the last answer here")
        return {"space_id": room["space_id"], "message_id": linked[0]}
    last = conn.execute(
        """select message_id from message
           where space_id = %s and kind = 'agent' and thread_root_id is not distinct from %s and label_ids <@ %s::int[]
             and epoch >= %s order by created_at desc, message_id desc limit 1""",
        (
            ask.space["space_id"],
            ask.task.get("thread_root_id"),
            sorted(ask.who.labels),
            ask.who.rooms[ask.space["space_id"]].since,
        ),
    ).fetchone()
    if not last:
        raise HTTPException(404, "there is no earlier answer here, so give the text to post")
    return {"space_id": room["space_id"], "message_id": last["message_id"]}


def _goes_along(body: dict) -> str:
    """What an answer takes with it besides its text and the notes on its figures."""

    def size(key: str) -> int:
        return len(body[key]) if isinstance(body.get(key), list) else 0

    counted = (
        (size("sources"), "source", "sources"),
        (size("calculations") + int(body.get("calculations_more") or 0), "calculation", "calculations"),
        (size("artifacts"), "chart or file", "charts or files"),
    )
    parts = [f"{n:,} {one if n == 1 else many}" for n, one, many in counted if n]
    return ", ".join([*parts, *(["the agent's notes on how it worked"] if body.get("thinking") else [])])


def _post_card(conn, ask: Ask, plan: dict) -> Proposal:
    if "message_id" in plan:
        src, source, _target_room, labels, _needs = shareable_answer(
            conn, plan["message_id"], ask.who.principal_id, plan["space_id"]
        )
        text, what, along = message_text(src), "An answer an agent gave earlier", _goes_along(src["body"])
        came_from = rooms_behind(conn, things=[src["message_id"]])
        if notes := src["body"].get("figure_notes"):
            text += f"\n\n{notes}"
    else:
        from session_svc.verification.checks.settings import room_modes

        text, what, source, along = ask.args.text, "A text an agent wrote", ask.space, ""
        came_from = rooms_behind(conn, runs=[ask.task["root_task_id"]])
        if any(
            room_modes(conn, s)["effective"] == "required" for s in (plan["space_id"], source["space_id"])
        ):
            raise HTTPException(409, CHECKED_ONLY)
        if hit := _scan_inline_dlp(conn, text):
            raise HTTPException(400, f"text blocked by data loss prevention policy ({hit})")
        target_space = _planned(conn, ask, plan)
        labels = classify_and_check_room_content(
            conn,
            space=target_space,
            actor=ask.who.principal_id,
            texts=[text],
            existing_label_ids=ask.labels,
            enforce_actor=True,
            enforce_epoch=False,
            include_space_admission=target_space["kind"] == "private" and bool(target_space.get("admission")),
        )
    room, seen_by = _in_room(conn, ask, plan, labels)
    if room.get("archived_at") is not None:
        raise HTTPException(404, NO_ROOM)
    origin = "your workspace" if source["kind"] == "personal" else source["name"]
    return Proposal(
        [
            ("Room", room["name"]),
            ("Who can see it", seen_by),
            ("What", what),
            *([("Goes along", along)] if along else []),
            ("Shown as", f"Shared by you from {origin}"),
        ],
        text,
        plan,
        labels=labels,
        rooms=(source["space_id"], *came_from),
    )


def _post(conn, ask: Ask, plan: dict) -> tuple[str, str]:
    person = ask.who.principal_id
    if "message_id" in plan:
        return "message", share_answer(
            conn, plan["message_id"], person, plan["space_id"], {"by_agent": True}
        )["message_id"]
    target = conn.execute(
        "select * from space where space_id = %s for update", (plan["space_id"],)
    ).fetchone()
    post_labels = classify_and_check_room_content(
        conn,
        space=target,
        actor=person,
        texts=[ask.args.text],
        existing_label_ids=ask.labels,
        enforce_actor=True,
        enforce_epoch=False,
        include_space_admission=target["kind"] == "private" and bool(target.get("admission")),
    )
    if not readable_by_space(conn, target, post_labels):
        raise HTTPException(403, NOT_FOR_ALL)
    message_id = new_id("msg")
    body = {
        "text": ask.args.text,
        "by_agent": True,
        "shared_by": person,
        "shared_by_name": _principal(conn, person)["display_name"],
        "shared_from": "their workspace" if ask.space["kind"] == "personal" else ask.space["name"],
        "shared_from_space_id": ask.space["space_id"],
    }
    conn.execute(
        """insert into message (message_id, space_id, epoch, author, kind, body, label_ids)
           values (%s, %s, %s, %s, 'agent', %s, %s)""",
        (
            message_id,
            target["space_id"],
            target["current_epoch"],
            f"agent:{ask.task['agent_role']}",
            json.dumps(body),
            post_labels,
        ),
    )
    hub.publish_space_event(
        target["space_id"],
        "message",
        epoch=int(target["current_epoch"]),
        vis_epoch=int(target["current_epoch"]),
        vis_labels=post_labels,
        conn=conn,
    )
    return "message", message_id
