from __future__ import annotations

from typing import Annotated, Any, Literal, NamedTuple

from conclave_service import new_id
from fastapi import HTTPException
from pydantic import Field, StringConstraints

from session_svc.access.permissions import can
from session_svc.documents.anchors import anchor_json, normalize_anchor
from session_svc.documents.artifacts.content_validation import _has_visible_text, _validate_flat_anchor
from session_svc.documents.artifacts.render_modes import effective_render_mode
from session_svc.documents.artifacts.versions import viewer_artifact
from session_svc.documents.comments_router import MAX_ANCHOR_BYTES, MAX_REPLIES, load_comments
from session_svc.files.stored_files import version_epoch
from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.live.hub.live_hub import hub
from session_svc.messages.mentions import parse_mentions, room_people, who_can_see
from session_svc.notifications.notify import notify
from session_svc.platform_tools.actions.common import OptShort, ShortStr
from session_svc.platform_tools.making.audience import _in_room
from session_svc.platform_tools.making.inputs import Input
from session_svc.platform_tools.making.proposals import Ask, Proposal
from session_svc.spaces.membership.lookups import _principal


class CommentAddIn(Input):
    artifact_id: ShortStr
    body: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]
    anchor: dict[str, Any] = Field(default_factory=dict)
    reply_to: OptShort = ""


def _comment_add_find(conn, ask: Ask) -> dict:
    art = conn.execute(
        "select artifact_id, space_id from artifact where artifact_id = %s and deleted_at is null",
        (ask.args.artifact_id,),
    ).fetchone()
    if not art:
        raise HTTPException(404, "unknown artifact")
    return {"artifact_id": art["artifact_id"], "space_id": art["space_id"]}


def _comment_add_card(conn, ask: Ask, plan: dict) -> Proposal:
    if not _has_visible_text(ask.args.body):
        raise HTTPException(400, "comment body cannot be empty")
    space, _mem, art, _mine = viewer_artifact(
        conn, plan["space_id"], plan["artifact_id"], ask.who.principal_id
    )
    if space.get("archived_at") is not None:
        raise HTTPException(409, "this session is archived; unarchive it to comment")
    _room, seen_by = _in_room(conn, ask, plan, sorted({*ask.labels, *(art["label_ids"] or [])}))
    return Proposal(
        [("Document", art.get("title") or art["name"]), ("Room", space["name"]), ("Who can see it", seen_by)],
        ask.args.body[:400],
        plan,
        elsewhere=(space["space_id"] != ask.space["space_id"]),
        labels=sorted({*ask.labels, *(art["label_ids"] or [])}),
    )


class _CommentSpot(NamedTuple):
    artifact_id: str
    parent_id: str | None
    epoch: int
    label_ids: set[int]
    anchor: str


def _store_comment(
    conn, ask: Ask, person: str, space: dict, art: dict, spot: _CommentSpot
) -> tuple[str, str, dict[str, Any]]:
    text = ask.args.body.strip()
    people, _role = parse_mentions(text, room_people(conn, space["space_id"]))
    sorted_labels = classify_and_check_room_content(
        conn,
        space=space,
        actor=person,
        texts=[text],
        existing_label_ids=spot.label_ids,
        epoch=spot.epoch,
        enforce_actor=True,
        enforce_epoch=True,
        enforce_epoch_on_existing=False,
        include_space_admission=False,
    )
    cid = new_id("cmt")
    conn.execute(
        """insert into artifact_comment
             (comment_id, artifact_id, series_id, space_id, epoch, label_ids, author, anchor, body, parent_comment_id, mentions)
           values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
        (
            cid,
            spot.artifact_id,
            art["series_id"],
            space["space_id"],
            spot.epoch,
            sorted_labels,
            person,
            spot.anchor,
            text,
            spot.parent_id,
            people,
        ),
    )
    told = [p for p in people if p != person]
    if told:
        seers = who_can_see(conn, space, told, epoch=spot.epoch, label_ids=sorted_labels)
        if seers:
            who_row = _principal(conn, person)
            notify(
                conn,
                seers,
                kind="mention",
                title=f"{who_row['display_name']} mentioned you in a comment on {art.get('title') or art['name']}",
                body=f"{art.get('title') or art['name']}: {text}",
                link=f"/spaces/{space['space_id']}/artifacts/{art['artifact_id']}?comment={spot.parent_id or cid}",
                space_id=space["space_id"],
                epoch=spot.epoch,
                label_ids=sorted_labels,
                source={
                    "feature": "comment",
                    "ref": cid,
                    "comment_id": cid,
                    "artifact_id": art["artifact_id"],
                },
                dedupe_key=f"mention:{cid}",
            )
    hub.publish_space_event(
        space["space_id"],
        "comment",
        epoch=spot.epoch,
        vis_epoch=spot.epoch,
        vis_labels=sorted_labels,
        conn=conn,
    )
    return "comment", cid, {"comment_id": cid, "artifact_id": spot.artifact_id, "space_id": space["space_id"]}


def _comment_add_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    space, mem, art, mine = viewer_artifact(conn, plan["space_id"], plan["artifact_id"], person)
    if space.get("archived_at") is not None:
        raise HTTPException(409, "this session is archived; unarchive it to comment")
    labels = set(art["label_ids"] or []) | set(ask.labels)
    parent_id = None
    comment_epoch = version_epoch(space, int(art["epoch"]))
    if ask.args.reply_to:
        min_ep = mem["joined_epoch"] if space["kind"] == "private" else 0
        parent = None
        for c in load_comments(
            conn, space["space_id"], [art["series_id"]], min_epoch=min_ep, readers=[mine], limit=10000
        ):
            for row in (c, *c["replies"]):
                if row["comment_id"] == ask.args.reply_to and row["deleted_at"] is None:
                    parent = row
                    break
        if not parent:
            raise HTTPException(404, "unknown parent comment")
        parent_id = parent["parent_comment_id"] or parent["comment_id"]
        count = conn.execute(
            "select count(*)::int as n from artifact_comment where parent_comment_id = %s", (parent_id,)
        ).fetchone()["n"]
        if count >= MAX_REPLIES:
            raise HTTPException(409, "this comment has too many replies")
        on = parent["artifact_id"]
        labels |= {*(parent["label_ids"] or []), *(parent["parent_label_ids"] or [])}
        if space["kind"] == "private":
            comment_epoch = min(comment_epoch, int(parent["epoch"]), int(parent["parent_epoch"]))
        stored = "{}"
    else:
        on = art["artifact_id"]
        mode = effective_render_mode(art.get("render_mode"), art["kind"], art["name"])
        typed = normalize_anchor(ask.args.anchor, mode)
        if typed is None:
            _validate_flat_anchor(ask.args.anchor)
        stored = anchor_json(typed if typed is not None else ask.args.anchor)
        if typed is None and len(stored.encode("utf-8")) > MAX_ANCHOR_BYTES:
            raise HTTPException(400, "comment anchor metadata exceeds 1 KB limit")
    spot = _CommentSpot(on, parent_id, comment_epoch, labels, stored)
    return _store_comment(conn, ask, person, space, art, spot)


class CommentResolveIn(Input):
    comment_id: ShortStr
    status: Literal["resolved", "open"] = "resolved"


def _comment_resolve_find(conn, ask: Ask) -> dict:
    row = conn.execute(
        "select comment_id, artifact_id, space_id from artifact_comment where comment_id = %s and deleted_at is null",
        (ask.args.comment_id,),
    ).fetchone()
    if not row:
        raise HTTPException(404, "unknown comment")
    return {"comment_id": row["comment_id"], "artifact_id": row["artifact_id"], "space_id": row["space_id"]}


def _comment_resolve_card(conn, ask: Ask, plan: dict) -> Proposal:
    person = ask.who.principal_id
    space, mem, art, mine = viewer_artifact(conn, plan["space_id"], plan["artifact_id"], person)
    min_ep = mem["joined_epoch"] if space["kind"] == "private" else 0
    found = next(
        (
            c
            for c in load_comments(
                conn, space["space_id"], [art["series_id"]], min_epoch=min_ep, readers=[mine], limit=10000
            )
            if c["comment_id"] == plan["comment_id"] and c["deleted_at"] is None
        ),
        None,
    )
    if not found:
        raise HTTPException(404, "unknown top-level comment")
    can_settle = (
        found["author"] == person
        or space["kind"] == "private"
        or can(conn, person, "content.moderate", space.get("division_id"))
    )
    if not can_settle:
        raise HTTPException(403, "only the comment author or an admin can update this comment")
    return Proposal(
        [
            ("Document", art.get("title") or art["name"]),
            ("Comment", found["body"][:80]),
            ("New status", ask.args.status),
        ],
        f"Mark comment '{found['comment_id']}' as {ask.args.status}.",
        plan,
        elsewhere=(space["space_id"] != ask.space["space_id"]),
        labels=sorted({*ask.labels, *(found["label_ids"] or [])}),
    )


def _comment_resolve_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    space, mem, art, mine = viewer_artifact(conn, plan["space_id"], plan["artifact_id"], person)
    min_ep = mem["joined_epoch"] if space["kind"] == "private" else 0
    c = next(
        (
            x
            for x in load_comments(
                conn, space["space_id"], [art["series_id"]], min_epoch=min_ep, readers=[mine], limit=10000
            )
            if x["comment_id"] == plan["comment_id"] and x["deleted_at"] is None
        ),
        None,
    )
    if not c:
        raise HTTPException(404, "unknown top-level comment")
    done = ask.args.status == "resolved"
    row = conn.execute(
        """update artifact_comment
           set status = %s, resolved_by = %s, resolved_at = case when %s then now() end
           where comment_id = %s returning *""",
        (ask.args.status, person if done else None, done, plan["comment_id"]),
    ).fetchone()
    ev_ep = (
        min(version_epoch(space, int(art["epoch"])), int(c["epoch"]))
        if space["kind"] == "private"
        else int(space["current_epoch"])
    )
    ev_labels = sorted(set(row["label_ids"] or []) | set(art["label_ids"] or []))
    hub.publish_space_event(
        space["space_id"], "comment", epoch=ev_ep, vis_epoch=ev_ep, vis_labels=ev_labels, conn=conn
    )
    return "comment", plan["comment_id"], {"comment_id": plan["comment_id"], "status": ask.args.status}
