from __future__ import annotations

import json
import re
from typing import Annotated, Any

from conclave_db import Database
from conclave_service import AppCaller, EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException, Query

from session_svc.access.viewer_access.messages import visible_artifact
from session_svc.access.viewer_access.rooms import room_scope
from session_svc.access.viewer_access.threads import effective_thread_visibility
from session_svc.governance.content_guard.admission import space_admission_labels
from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.governance.content_guard.normalizing import extract_text_values
from session_svc.live.hub.live_hub import hub
from session_svc.messages.feed import _feed, _place, _read_place, _readable_message, _viewer_message_scope
from session_svc.messages.mentions import parse_mentions, room_people
from session_svc.messages.schemas import MessageIn
from session_svc.messages.sharing import _started_from_skill
from session_svc.messages.threads import add_thread_summaries, require_thread
from session_svc.spaces.membership.lookups import _space


def add_feed_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/spaces/{space_id}/messages")
    def post_message(space_id: str, body: MessageIn, _=AppCaller) -> dict:
        with db.tx() as conn:
            if body.kind == "chat":
                space, _min_ep, _mine = room_scope(
                    conn, space_id, body.author, not_member_status=403, not_member_detail="not a member"
                )
            else:
                space = _space(conn, space_id, for_update=False)
            if space.get("archived_at") is not None and body.kind in ("chat", "task"):
                raise HTTPException(
                    409,
                    "this room is closed"
                    if space.get("closed_by")
                    else "this session is archived; unarchive it to post messages",
                )
            if body.thread_root_id:
                require_thread(
                    conn, space, body.thread_root_id, body.author if body.kind in ("chat", "task") else None
                )
            message_id = new_id("msg")
            msg_epoch = int(space["current_epoch"])
            msg_labels: set[int] = set()
            msg_body = dict(body.body)
            if body.kind in ("chat", "task"):
                msg_body.pop("attachments", None)
                msg_body.pop("mentions", None)
                said = str(msg_body.get("text") or msg_body.get("prompt") or "")
                mentions = [
                    p for p in parse_mentions(said, room_people(conn, space_id))[0] if p != body.author
                ]
                if mentions:
                    msg_body["mentions"] = mentions
                if body.artifact_ids:
                    attached: list[dict[str, Any]] = []
                    for aid in dict.fromkeys(body.artifact_ids):
                        art, _art_space, _art_mine = visible_artifact(
                            conn, aid, body.author, space_id=space_id
                        )
                        attached.append(
                            {
                                "artifact_id": art["artifact_id"],
                                "name": art["name"],
                                "title": art.get("title") or art["name"],
                                "kind": art["kind"],
                                "size_bytes": art.get("size_bytes"),
                                "page_count": art.get("page_count"),
                            }
                        )
                        msg_labels |= set(art["label_ids"] or [])
                        if space["kind"] == "private":
                            msg_epoch = min(msg_epoch, int(art["epoch"]))
                    if attached:
                        msg_body["attachments"] = attached
                is_service_author = str(body.author or "").startswith("svc:")
                include_priv_adm = space["kind"] == "private" and bool(space.get("admission"))
                classified = classify_and_check_room_content(
                    conn,
                    space=space,
                    actor=None if is_service_author else body.author,
                    texts=extract_text_values(msg_body),
                    existing_label_ids=msg_labels,
                    epoch=msg_epoch,
                    enforce_actor=not is_service_author,
                    enforce_epoch=True,
                    enforce_epoch_on_existing=False,
                    include_space_admission=include_priv_adm,
                )
                msg_labels |= set(classified)
            if body.kind == "task" and body.task_id and msg_body.get("skill_id"):
                msg_labels |= _started_from_skill(conn, body.task_id, space_id, str(msg_body["skill_id"]))
            msg_epoch, label_ids_sorted, _rid = effective_thread_visibility(
                conn, space, epoch=msg_epoch, label_ids=msg_labels, thread_root_id=body.thread_root_id
            )
            conn.execute(
                """insert into message (message_id, space_id, epoch, author, kind, body, label_ids, task_id, thread_root_id)
                   values (%s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                (
                    message_id,
                    space_id,
                    msg_epoch,
                    body.author,
                    body.kind,
                    json.dumps(msg_body),
                    label_ids_sorted,
                    body.task_id,
                    body.thread_root_id,
                ),
            )
            if body.kind == "task" and body.task_id:
                t_row = conn.execute(
                    "select task_id, root_task_id from task where task_id = %s and space_id = %s",
                    (body.task_id, space_id),
                ).fetchone()
                include_priv_adm = space["kind"] == "private" and bool(space.get("admission"))
                seed_lids = set(label_ids_sorted) | (
                    set(space_admission_labels(conn, space)) if include_priv_adm else set()
                )
                if t_row and seed_lids:
                    already = {
                        int(r["label_id"])
                        for r in conn.execute(
                            "select distinct label_id from read_log where root_task_id = %s",
                            (t_row["root_task_id"],),
                        ).fetchall()
                    }
                    missing_seed = sorted(seed_lids - already)
                    if missing_seed:
                        from session_svc.files.room_files import log_reads

                        log_reads(conn, t_row, "prompt", [(message_id, missing_seed, {})])
            if body.thread_root_id and body.kind in ("chat", "task"):
                conn.execute(
                    """insert into thread_read (principal_id, space_id, thread_root_id, last_read_at)
                       values (%s, %s, %s, now())
                       on conflict (principal_id, space_id, thread_root_id) do update
                         set last_read_at = greatest(thread_read.last_read_at, now())""",
                    (body.author, space_id, body.thread_root_id),
                )
            if (
                space["kind"] == "personal"
                and space_id != f"personal_{space['created_by']}"
                and not space.get("title_customized")
                and body.kind in ("chat", "task")
            ):
                raw_txt = str(msg_body.get("text") or msg_body.get("prompt") or "").strip()
                first_line = raw_txt.splitlines()[0].strip() if raw_txt else ""
                cleaned_title = re.sub(
                    r"^(?:@[a-z0-9_-]+\s+|/[a-z0-9_-]+\s+)+", "", first_line, flags=re.IGNORECASE
                ).strip()
                if cleaned_title:
                    auto_title = cleaned_title[:56].rstrip(" .,;:-")
                    if len(cleaned_title) > 56:
                        auto_title += "…"
                    updated_title = conn.execute(
                        """update space
                           set name = %s,
                               title_customized = true,
                               title_source = case
                                 when title_source in ('default', 'pending', 'user') then 'fallback'
                                 else title_source
                               end
                           where space_id = %s and not title_customized
                           returning current_epoch""",
                        (auto_title, space_id),
                    ).fetchone()
                    if updated_title:
                        hub.publish_space_event(
                            space_id, "renamed", epoch=int(updated_title["current_epoch"]), conn=conn
                        )
            hub.publish_space_event(
                space_id,
                "message",
                epoch=msg_epoch,
                task_id=body.task_id,
                thread_root_id=body.thread_root_id,
                vis_epoch=msg_epoch,
                vis_labels=label_ids_sorted,
                conn=conn,
            )
        return {"message_id": message_id, "epoch": msg_epoch, "label_ids": label_ids_sorted}

    @router.get("/v1/spaces/{space_id}/messages")
    def list_messages(
        space_id: str, viewer: str, limit: int = 200, thread_root_id: str | None = None, _=EdgeOrCoreCaller
    ) -> list[dict]:
        """Messages a viewer may see: from when they joined (private rooms), and only content they could read alone."""
        with db.tx() as conn:
            space, min_epoch, mine = _viewer_message_scope(conn, space_id, viewer)
            scope = (min_epoch, mine)
            if thread_root_id:
                require_thread(conn, space, thread_root_id, viewer)
            rows = _feed(
                conn,
                space_id,
                scope,
                limit=max(1, min(limit, 500)),
                root=thread_root_id,
                include_reply_counts=False,
            )
            if not thread_root_id:
                add_thread_summaries(
                    conn,
                    space_id,
                    rows,
                    min_epoch=min_epoch,
                    readable=sorted(mine),
                    viewer=viewer,
                    compute_counts=True,
                )
            return rows

    @router.get("/v1/spaces/{space_id}/messages/page")
    def page_messages(
        space_id: str,
        viewer: str,
        before: Annotated[str | None, Query(max_length=200)] = None,
        after: Annotated[str | None, Query(max_length=200)] = None,
        around: Annotated[str | None, Query(max_length=120)] = None,
        thread_root_id: Annotated[str | None, Query(max_length=120)] = None,
        limit: Annotated[int, Query(ge=1, le=200)] = 60,
        _=EdgeOrCoreCaller,
    ) -> dict:
        """One page of a conversation, oldest first: the newest messages, those ``before`` or ``after`` a place, or the
        ones ``around`` a message. ``older`` and ``newer`` continue from here; null means there is nothing further.
        A reply is found through the message it answers, which ``thread_root_id`` names."""
        if sum(x is not None for x in (before, after, around)) > 1:
            raise HTTPException(400, "give one of before, after or around")
        with db.tx() as conn:
            space, min_epoch, mine = room_scope(conn, space_id, viewer)
            scope = (min_epoch, mine)
            if thread_root_id:
                require_thread(conn, space, thread_root_id, viewer)
            focus = root = None
            if around:
                focus = row = _readable_message(conn, space, min_epoch, mine, around)
                if row["thread_root_id"] and not thread_root_id:
                    root = row["thread_root_id"]
                    row = _readable_message(conn, space, min_epoch, mine, root)
                elif row["thread_root_id"] != thread_root_id:
                    raise HTTPException(404, "unknown message")
                place = (row["created_at"], row["message_id"])
                newer = _feed(
                    conn,
                    space_id,
                    scope,
                    limit=limit // 2 + 1,
                    root=thread_root_id,
                    side=">",
                    place=place,
                    include_reply_counts=False,
                )
                more_after = len(newer) > limit // 2
                newer = newer[: limit // 2]
                want = limit - len(newer)
                older = _feed(
                    conn,
                    space_id,
                    scope,
                    limit=want + 1,
                    root=thread_root_id,
                    side="<=",
                    place=place,
                    include_reply_counts=False,
                )
                more_before = len(older) > want
                rows = older[-want:] + newer
            elif after:
                place = _read_place(after)
                rows = _feed(
                    conn,
                    space_id,
                    scope,
                    limit=limit + 1,
                    root=thread_root_id,
                    side=">",
                    place=place,
                    include_reply_counts=False,
                )
                more_before, more_after = True, len(rows) > limit
                rows = rows[:limit]
            else:
                place = _read_place(before) if before else None
                rows = _feed(
                    conn,
                    space_id,
                    scope,
                    limit=limit + 1,
                    root=thread_root_id,
                    place=place,
                    include_reply_counts=False,
                )
                more_before, more_after = len(rows) > limit, before is not None
                rows = rows[-limit:]
            if not thread_root_id:
                add_thread_summaries(
                    conn,
                    space_id,
                    rows,
                    min_epoch=min_epoch,
                    readable=sorted(mine),
                    viewer=viewer,
                    compute_counts=True,
                )
        return {
            "messages": rows,
            "older": _place(rows[0]) if rows and more_before else None,
            "newer": _place(rows[-1]) if rows and more_after else None,
            "focus_id": focus["message_id"] if focus else None,
            "thread_root_id": root,
        }

    @router.get("/v1/spaces/{space_id}/messages/{message_id}")
    def get_message(space_id: str, message_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict:
        """Read one message if the viewer is allowed to see it (same visibility rules as list_messages)."""
        with db.tx() as conn:
            space, min_epoch, mine = _viewer_message_scope(conn, space_id, viewer)
            return _readable_message(conn, space, min_epoch, mine, message_id)
