from __future__ import annotations

from typing import Annotated, Any, NamedTuple

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import new_id
from fastapi import HTTPException
from pydantic import BeforeValidator, StringConstraints

from session_svc.access.permissions import can
from session_svc.access.viewer_access.rooms import room_scope
from session_svc.access.viewer_access.threads import effective_thread_visibility, message_visible_in_scope
from session_svc.calculators.house.delivery import text_with_notes
from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.live.hub.live_hub import hub
from session_svc.platform_tools.actions.common import OptShort, ShortStr
from session_svc.platform_tools.making.audience import _in_room, _target
from session_svc.platform_tools.making.inputs import Input, Named, one_line
from session_svc.platform_tools.making.proposals import Ask, Proposal
from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership.lookups import _space
from session_svc.spaces.membership.untrusted_reads import task_has_untrusted_reads


class MemoryPinIn(Input):
    title: Annotated[str, BeforeValidator(one_line), StringConstraints(max_length=160)] = ""
    body: Annotated[str, StringConstraints(strip_whitespace=True, max_length=4000)] = ""
    source_message_id: OptShort = ""
    room: Named = ""


def _mem_pin_find(conn, ask: Ask) -> dict:
    room = _target(conn, ask, ask.args.room)
    return {"space_id": room["space_id"]}


def _mem_pin_card(conn, ask: Ask, plan: dict) -> Proposal:
    if not ask.args.body and not ask.args.source_message_id:
        raise HTTPException(422, "provide body text or source_message_id")
    room, seen_by = _in_room(conn, ask, plan, ask.labels)
    preview = ask.args.body[:400] or f"Pin message {ask.args.source_message_id}"
    return Proposal(
        [("Room", room["name"]), ("Title", ask.args.title or "Pinned note"), ("Who can see it", seen_by)],
        preview,
        plan,
        elsewhere=(room["space_id"] != ask.space["space_id"]),
        labels=ask.labels,
    )


class _Pin(NamedTuple):
    title: str
    body: str
    label_ids: list[int]
    epoch: int
    message_id: str | None
    untrusted: bool
    truncated: bool


def _store_pinned_memory(
    conn, person: str, space_id: str, task_id: str, pin: _Pin
) -> tuple[str, str, dict[str, Any]]:
    from session_svc.memory.versions import _record_version, add_memory_evidence

    memory_id = new_id("mem")
    row = conn.execute(
        """insert into memory (
             memory_id, space_id, epoch, task_id, source_message_id, label_ids,
             title, body, created_by, pinned, untrusted, truncated,
             scope, kind, authority, status, origin, updated_by
           )
           values (%s, %s, %s, %s, %s, %s, %s, %s, %s, true, %s, %s, 'space', 'reference', 'data', 'active', 'human', %s)
           returning *""",
        (
            memory_id,
            space_id,
            pin.epoch,
            task_id,
            pin.message_id,
            pin.label_ids,
            pin.title,
            pin.body,
            person,
            pin.untrusted,
            pin.truncated,
            person,
        ),
    ).fetchone()
    _record_version(conn, dict(row), edited_by=person, change_note="Pinned via agent")
    add_memory_evidence(
        conn,
        memory_id=memory_id,
        kind="pin",
        space_id=space_id,
        message_id=pin.message_id,
        task_id=task_id,
        speaker_id=person,
        quote=pin.body[:400],
        label_ids=pin.label_ids,
    )
    hub.publish_space_event(
        space_id, "memory", epoch=pin.epoch, vis_epoch=pin.epoch, vis_labels=pin.label_ids, conn=conn
    )
    return "memory", memory_id, {"memory_id": memory_id, "space_id": space_id, "title": pin.title}


def _mem_pin_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    space_id = plan["space_id"]
    space = _space(conn, space_id, for_update=False)
    mem = conn.execute(
        "select joined_epoch from space_member where space_id = %s and principal_id = %s",
        (space_id, person),
    ).fetchone()
    if not mem:
        raise HTTPException(403, "not a member")
    mine = viewer_permitted(conn, person)
    title = ask.args.title.strip()[:160]
    text_body = ask.args.body.strip()[:4000]
    labels = list(ask.labels)
    source_msg_id = ask.args.source_message_id or None
    task_id = ask.task["task_id"]
    pin_untrusted = task_has_untrusted_reads(conn, ask.task["root_task_id"], exempt_history=True)
    pin_truncated = False

    if source_msg_id:
        src_msg = conn.execute(
            "select * from message where message_id = %s and space_id = %s", (source_msg_id, space_id)
        ).fetchone()
        min_ep = int(mem["joined_epoch"]) if space["kind"] == "private" else 0
        if not message_visible_in_scope(conn, space, min_ep, set(mine), src_msg):
            raise HTTPException(404, "unknown message")
        src_body = src_msg.get("body") or {}
        if src_body.get("released") or src_body.get("no_reshare"):
            raise HTTPException(403, "Compliance-released items marked no-reshare cannot be pinned.")
        epoch, labels, _rid = effective_thread_visibility(
            conn, space, epoch=int(src_msg["epoch"]), label_ids=labels, source_message=src_msg
        )
        raw_text = text_with_notes(src_body).strip()
        pin_truncated = len(raw_text) > 4000
        text_body = raw_text[:4000]
        if not title:
            said = str(src_body.get("text") or "").strip()
            title = (said.splitlines()[0] if said else "Pinned insight").lstrip("#*•- ").strip()[
                :90
            ] or "Pinned insight"
    else:
        epoch = int(space["current_epoch"])

    if not text_body:
        raise HTTPException(400, "memory body cannot be empty")
    from session_svc.memory.text_safety import assert_no_secrets

    assert_no_secrets(title, text_body)
    labels = classify_and_check_room_content(
        conn,
        space=space,
        actor=person,
        texts=[title, text_body],
        existing_label_ids=labels,
        epoch=epoch,
        enforce_actor=True,
        enforce_epoch=True,
        enforce_epoch_on_existing=False,
        include_space_admission=True,
    )
    if labels and not label_set_readable(labels, mine):
        raise HTTPException(403, "creator lacks required label entitlements")
    cur_ep = epoch_info(conn, space_id, int(space["current_epoch"]))
    if cur_ep and not label_set_readable(labels, set(cur_ep["permitted_label_ids"])):
        raise HTTPException(403, "memory labels exceed current room scope")

    pin = _Pin(title, text_body, labels, epoch, source_msg_id, pin_untrusted, pin_truncated)
    return _store_pinned_memory(conn, person, space_id, task_id, pin)


class MemoryUnpinIn(Input):
    memory_id: ShortStr
    room: Named = ""


def _mem_unpin_find(conn, ask: Ask) -> dict:
    row = conn.execute(
        "select memory_id, space_id from memory where memory_id = %s and scope = 'space' and status = 'active'",
        (ask.args.memory_id,),
    ).fetchone()
    if not row:
        raise HTTPException(404, "unknown memory")
    return {"memory_id": row["memory_id"], "space_id": row["space_id"]}


def _mem_unpin_card(conn, ask: Ask, plan: dict) -> Proposal:
    person = ask.who.principal_id
    space, min_epoch, mine = room_scope(
        conn, plan["space_id"], person, not_member_status=404, not_member_detail="unknown memory"
    )
    row = conn.execute(
        "select * from memory where memory_id = %s and space_id = %s and scope = 'space' and status = 'active'",
        (plan["memory_id"], plan["space_id"]),
    ).fetchone()
    if not row or row["epoch"] < min_epoch or not label_set_readable(row["label_ids"], mine):
        raise HTTPException(404, "unknown memory")
    if space["kind"] == "division":
        if row["created_by"] != person and not can(
            conn, person, "content.moderate", space.get("division_id")
        ):
            raise HTTPException(403, "only the author or a division admin can unpin this item")
    elif space["kind"] == "private" and row["created_by"] != person:
        raise HTTPException(403, "only the author of this pin can unpin it in a private room")
    return Proposal(
        [
            ("Room", space["name"]),
            ("Pinned note", row["title"] or row["memory_id"]),
            ("Action", "Remove pin"),
        ],
        f"Remove pinned room note '{row['title'] or row['memory_id']}'.",
        plan,
        elsewhere=(space["space_id"] != ask.space["space_id"]),
        labels=sorted({*ask.labels, *(row["label_ids"] or [])}),
    )


def _mem_unpin_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    space, min_epoch, mine = room_scope(
        conn, plan["space_id"], person, not_member_status=404, not_member_detail="unknown memory"
    )
    row = conn.execute(
        "select * from memory where memory_id = %s and space_id = %s and scope = 'space' and status = 'active'",
        (plan["memory_id"], plan["space_id"]),
    ).fetchone()
    if not row or row["epoch"] < min_epoch or not label_set_readable(row["label_ids"], mine):
        raise HTTPException(404, "unknown memory")
    if space["kind"] == "division":
        if row["created_by"] != person and not can(
            conn, person, "content.moderate", space.get("division_id")
        ):
            raise HTTPException(403, "only the author or a division admin can unpin this item")
    elif space["kind"] == "private" and row["created_by"] != person:
        raise HTTPException(403, "only the author of this pin can unpin it in a private room")
    conn.execute("delete from memory where memory_id = %s", (plan["memory_id"],))
    hub.publish_space_event(
        plan["space_id"],
        "memory",
        epoch=int(row["epoch"]),
        vis_epoch=int(row["epoch"]),
        vis_labels=list(row["label_ids"] or []),
        conn=conn,
    )
    return "memory", plan["memory_id"], {"memory_id": plan["memory_id"], "deleted": True}
