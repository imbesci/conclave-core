"""Messages, thread feeds, flow-checked cross-room sharing, and core artifact registration/listing."""

from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Annotated, Any, Literal

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_service import (
    AppCaller,
    EdgeOrCoreCaller,
    ServiceCaller,
    ServiceIdentity,
    new_id,
    require_app_caller,
)
from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from .artifacts_api import effective_render_mode, infer_mime_type, infer_render_mode, refuse_if_newer
from .config_api import check_tool_policy_allowed
from .content_guard import (
    classify_and_check_room_content,
    extract_text_values,
    space_admission_labels,
)
from .epochs import epoch_info
from .helpers import LEFT_BY_UNFINISHED_CHILD, _principal, _space
from .live import hub
from .mentions import parse_mentions, room_people
from .send_gate import require_verified_message
from .threads import add_thread_summaries, require_thread
from .viewer_access import (
    effective_thread_visibility,
    message_visible_in_scope,
    room_scope,
    visible_artifact,
    visible_artifact_scope,
    visible_message,
)


class MessageIn(BaseModel):
    author: str
    kind: Literal["chat", "agent", "event", "task", "approval"] = "chat"
    body: dict
    task_id: str | None = None
    thread_root_id: str | None = None
    artifact_ids: list[str] = Field(default_factory=list, max_length=50)


class ShareIn(BaseModel):
    target_space_id: str
    shared_by: str


class ArtifactIn(BaseModel):
    space_id: str
    epoch: int
    task_id: str | None = None
    label_ids: list[int]
    uri: str
    kind: str
    name: str
    size_bytes: int | None = None
    series_id: str | None = None
    parent_artifact_id: str | None = None
    # Saving the same file name again in one run adds a version of that file instead of a second file.
    revise_same_name: bool = False
    title: str | None = None
    mime_type: str | None = None
    content_sha256: str | None = None
    render_mode: str | None = None
    meta: dict[str, Any] = Field(default_factory=dict)


def _same_run_file(conn, body: ArtifactIn, min_epoch: int) -> dict | None:
    """The latest file this very task already saved under the same name, if any.

    Not the whole run's: two subagents that each save a ``summary.xlsx`` made two files, not two versions of one. That is
    on purpose. To revise a file from another task, name it with ``series_id`` or ``parent_artifact_id``; a name in common
    never lets a subagent replace its lead's file or a sibling's.

    None too when somebody outside the run has saved a newer version of that file since: this one doesn't have their
    changes, so it starts a file of its own and theirs stays the newest."""
    task = conn.execute(
        "select root_task_id from task where task_id = %s and space_id = %s", (body.task_id, body.space_id)
    ).fetchone()
    if not task:
        return None
    # Two saves at once must not both find nothing and start separate files.
    conn.execute(
        "select pg_advisory_xact_lock(hashtextextended(%s, 0))", (f"artifact-name:{body.task_id}:{body.name}",)
    )
    mine = conn.execute(
        """
        select a.artifact_id, a.series_id, a.epoch, a.label_ids
        from artifact a
        where a.task_id = %s and a.space_id = %s and a.name = %s and a.kind = %s
          and a.uploaded_by is null and a.epoch between %s and %s
        order by a.created_at desc, a.version desc
        limit 1
        """,
        (body.task_id, body.space_id, body.name, body.kind, min_epoch, body.epoch),
    ).fetchone()
    if not mine:
        return None
    conn.execute("select artifact_id from artifact where series_id = %s for update", (mine["series_id"],))
    top = conn.execute(
        """select t.root_task_id from artifact a left join task t on t.task_id = a.task_id
           where a.series_id = %s order by a.version desc, a.created_at desc limit 1""",
        (mine["series_id"],),
    ).fetchone()
    return mine if top["root_task_id"] == task["root_task_id"] else None


def latest_versions(conn, artifact_ids: list) -> list:
    """The same list without files that a later version in the list replaces."""
    ids = [a for a in artifact_ids if isinstance(a, str)]
    if len(ids) < 2:
        return artifact_ids
    rows = conn.execute(
        "select artifact_id, series_id, version from artifact where artifact_id = any(%s)", (ids,)
    ).fetchall()
    top: dict[str, int] = {}
    for r in rows:
        top[r["series_id"]] = max(top.get(r["series_id"], 0), r["version"])
    replaced = {r["artifact_id"] for r in rows if r["version"] < top[r["series_id"]]}
    return [a for a in artifact_ids if not (isinstance(a, str) and a in replaced)]


def _viewer_message_scope(conn, space_id: str, viewer: str) -> tuple[dict, int, set[int]]:
    """Verify viewer access to a space and return ``(space, min_epoch, permitted_label_ids)``."""
    return room_scope(conn, space_id, viewer, not_member_status=403, not_member_detail="not a member")


Place = tuple[datetime, str]  # where a message stands in its feed; the id decides between equal times


def _place(row: dict) -> str:
    return f"{row['created_at'].isoformat()}|{row['message_id']}"


def _read_place(cursor: str) -> Place:
    at, _, message_id = cursor.partition("|")
    try:
        when = datetime.fromisoformat(at)
    except ValueError as exc:
        raise HTTPException(400, "that isn't a place in this conversation") from exc
    if when.tzinfo is None or not message_id:
        raise HTTPException(400, "that isn't a place in this conversation")
    return when, message_id


def _annotate_removed_artifacts(conn, space_id: str, rows: list[dict]) -> list[dict]:
    """Mark soft-removed scenario/artifact cards, agent answer artifacts, and calculation runs on messages."""
    ref_ids: set[str] = set()
    for r in rows:
        body = r.get("body")
        if not isinstance(body, dict):
            continue
        for att in body.get("attachments") or []:
            if isinstance(att, dict) and att.get("artifact_id"):
                ref_ids.add(str(att["artifact_id"]))
        for art in body.get("artifacts") or []:
            if isinstance(art, str) and art.strip():
                ref_ids.add(art.strip())
            elif isinstance(art, dict) and art.get("artifact_id"):
                ref_ids.add(str(art["artifact_id"]))
        for calc in body.get("calculations") or []:
            if isinstance(calc, dict) and calc.get("scenario_id"):
                ref_ids.add(str(calc["scenario_id"]))
    if not ref_ids:
        return rows
    removed_by_id = {
        row["artifact_id"]: row
        for row in conn.execute(
            """select artifact_id, title, name, kind, render_mode, version
               from artifact
               where space_id = %s and artifact_id = any(%s) and deleted_at is not null""",
            (space_id, sorted(ref_ids)),
        ).fetchall()
    }
    if not removed_by_id:
        return rows
    out: list[dict] = []
    for r in rows:
        body = r.get("body")
        if not isinstance(body, dict):
            out.append(r)
            continue
        changed = False
        next_body = dict(body)
        if isinstance(body.get("attachments"), list):
            att_changed = False
            new_atts = []
            for att in body["attachments"]:
                if isinstance(att, dict) and str(att.get("artifact_id") or "") in removed_by_id:
                    new_atts.append({**att, "removed": True})
                    att_changed = True
                else:
                    new_atts.append(att)
            if att_changed:
                next_body["attachments"] = new_atts
                changed = True
        if isinstance(body.get("artifacts"), list):
            art_changed = False
            new_arts = []
            for art in body["artifacts"]:
                aid = art.strip() if isinstance(art, str) else (str(art.get("artifact_id") or "") if isinstance(art, dict) else "")
                info = removed_by_id.get(aid)
                if info is not None:
                    stub = {
                        "artifact_id": info["artifact_id"],
                        "title": info["title"] or info["name"],
                        "name": info["name"],
                        "kind": info["kind"],
                        "render_mode": info["render_mode"] or info["kind"],
                        "version": int(info["version"] or 1),
                        "removed": True,
                    }
                    new_arts.append({**art, **stub} if isinstance(art, dict) else stub)
                    art_changed = True
                else:
                    new_arts.append(art)
            if art_changed:
                next_body["artifacts"] = new_arts
                changed = True
        if isinstance(body.get("calculations"), list):
            calc_changed = False
            new_calcs = []
            for calc in body["calculations"]:
                if isinstance(calc, dict) and str(calc.get("scenario_id") or "") in removed_by_id:
                    new_calcs.append({**calc, "scenario_removed": True})
                    calc_changed = True
                else:
                    new_calcs.append(calc)
            if calc_changed:
                next_body["calculations"] = new_calcs
                changed = True
        out.append({**r, "body": next_body} if changed else r)
    return out


def _readable_message(conn, space: dict, min_epoch: int, mine: set[int], message_id: str) -> dict:
    row = conn.execute(
        """
        select message_id, space_id, epoch, author, kind, body, label_ids, task_id, thread_root_id, created_at
        from message
        where space_id = %s and message_id = %s
        """,
        (space["space_id"], message_id),
    ).fetchone()
    if not message_visible_in_scope(conn, space, min_epoch, mine, row):
        raise HTTPException(404, "unknown message")
    return _annotate_removed_artifacts(conn, space["space_id"], [row])[0]


def _feed(
    conn,
    space_id: str,
    scope: tuple[int, set[int]],
    *,
    limit: int,
    root: str | None = None,
    side: Literal["<", "<=", ">"] = "<",
    place: Place | None = None,
    include_reply_counts: bool = True,
) -> list[dict]:
    """Up to ``limit`` readable messages of a room (or of the thread under ``root``), oldest first: those nearest to
    ``place`` on one ``side`` of it, or the newest. Hidden rows are left out by the query itself, so a page is never
    short because of them, and only readable replies are counted."""
    p: dict[str, Any] = {"space": space_id, "since": scope[0], "labels": sorted(scope[1]), "root": root, "limit": limit}
    where = "m.thread_root_id = %(root)s" if root else "m.thread_root_id is null"
    if place:
        where += f" and (m.created_at, m.message_id) {side} (%(at)s, %(id)s)"
        p |= {"at": place[0], "id": place[1]}
    way = "asc" if side == ">" else "desc"
    replies = (
        "0"
        if (root or not include_reply_counts)
        else """(select count(*)::int from message r where r.space_id = m.space_id and r.thread_root_id = m.message_id
                 and r.kind <> 'steer' and r.epoch >= %(since)s and r.label_ids <@ %(labels)s::int[])"""
    )
    rows = conn.execute(
        f"""
        select m.message_id, m.epoch, m.author, m.kind, m.body, m.label_ids, m.task_id, m.thread_root_id, m.created_at,
               {replies} as reply_count
        from message m
        where m.space_id = %(space)s and {where} and m.kind <> 'steer' and m.epoch >= %(since)s and m.label_ids <@ %(labels)s::int[]
        order by m.created_at {way}, m.message_id {way} limit %(limit)s
        """,
        p,
    ).fetchall()
    rows = [r for r in rows if label_set_readable(r["label_ids"], scope[1])]
    ordered = rows if side == ">" else rows[::-1]
    return _annotate_removed_artifacts(conn, space_id, ordered)


def shareable_answer(conn, message_id: str, shared_by: str, target_space_id: str) -> tuple[dict, dict, dict, list[int], bool]:
    """``(message, its room, the target room, the copy's labels, needs a check there too)`` for an answer that may be copied
    into another room; 4xx otherwise. When blocked, never names who or which source caused the block."""
    src, src_space, _mine = visible_message(conn, message_id, shared_by)
    if src["kind"] != "agent":
        raise HTTPException(404, "unknown message")
    if src["body"].get("released") or src["body"].get("no_reshare"):
        raise HTTPException(
            403,
            {
                "error": "share_blocked",
                "reason": "Compliance-released items cannot be re-shared outside their approved room.",
            },
        )
    room_scope(conn, target_space_id, shared_by)
    require_verified_message(conn, src, target_space_id=target_space_id)
    from .send_gate import message_provenance_details

    _eff_epoch, eff_labels, _rid = effective_thread_visibility(
        conn,
        src_space,
        epoch=int(src["epoch"]),
        label_ids=src["label_ids"] or [],
        source_message=src,
    )
    needs_ver, _check_labels, inherited_labels = message_provenance_details(conn, src)
    src_adm_labels = (
        set(space_admission_labels(conn, src_space))
        if src_space["kind"] == "private" and src_space.get("admission")
        else set()
    )
    copy_labels = sorted(set(eff_labels) | inherited_labels | src_adm_labels)
    target = _space(conn, target_space_id, for_update=True)
    target_epoch = epoch_info(conn, target["space_id"], target["current_epoch"])
    permitted = set(target_epoch["permitted_label_ids"]) if target_epoch else set()

    def _raise_share_blocked() -> None:
        prompt = None
        if src["task_id"]:
            prow = conn.execute(
                """select coalesce(nullif(body->>'rendered_prompt', ''), body->>'prompt') as prompt
                   from message where task_id = %s and kind = 'task' order by created_at limit 1""",
                (src["task_id"],),
            ).fetchone()
            prompt = prow["prompt"] if prow else None
        raise HTTPException(
            403,
            {
                "error": "share_blocked",
                "reason": "Not everyone in this room can access everything this answer used.",
                "prompt": prompt,
            },
        )

    if not label_set_readable(copy_labels, permitted):
        _raise_share_blocked()
    # P1-C3: Also screen the full answer body against group DLP rules and attach target room admission labels!
    try:
        copy_labels = classify_and_check_room_content(
            conn,
            space=target,
            actor=shared_by,
            texts=extract_text_values(src.get("body")),
            existing_label_ids=copy_labels,
            epoch=int(target["current_epoch"]),
            enforce_actor=True,
            enforce_epoch=True,
            enforce_epoch_on_existing=True,
            include_space_admission=True,
        )
    except HTTPException as exc:
        if exc.status_code == 403:
            _raise_share_blocked()
        raise
    return src, src_space, target, copy_labels, needs_ver


def share_answer(conn, message_id: str, shared_by: str, target_space_id: str, about: dict[str, Any] | None = None) -> dict:
    """Copy an agent's answer into another room. ``about`` adds to what the copy says of itself."""
    src, src_space, target, copy_labels, needs_ver = shareable_answer(conn, message_id, shared_by, target_space_id)
    sharer = _principal(conn, shared_by)["display_name"]
    origin = "their workspace" if src_space["kind"] == "personal" else src_space["name"]
    copied_body = {
        k: v
        for k, v in (src["body"] or {}).items()
        if k
        not in {
            "playbook_id",
            "playbook_run_id",
            "previous_run_id",
            "playbook_slug",
            "playbook_name",
            "playbook_diff",
            "material_change",
            "by_agent",  # how that message came there, not this copy
        }
    }
    new_body = {
        **copied_body,
        **(about or {}),
        "shared_by": shared_by,
        "shared_by_name": sharer,
        "shared_from": origin,
        "shared_from_space_id": src["space_id"],
        "shared_from_message_id": message_id,
    }
    if needs_ver:
        new_body["verification_required"] = True
    new_msg_id = new_id("msg")
    conn.execute(
        """insert into message (message_id, space_id, epoch, author, kind, body, label_ids, task_id)
           values (%s, %s, %s, %s, %s, %s, %s, %s)""",
        (
            new_msg_id,
            target["space_id"],
            target["current_epoch"],
            src["author"],
            src["kind"],
            json.dumps(new_body),
            copy_labels,
            src["task_id"],
        ),
    )
    hub.publish_space_event(target["space_id"], "message", epoch=int(target["current_epoch"]), conn=conn)
    return {"message_id": new_msg_id, "space_id": target["space_id"], "epoch": target["current_epoch"]}


def _started_from_skill(conn, task_id: str, space_id: str, skill_id: str) -> set[int]:
    """The labels of a request that holds the text of a skill an agent wrote. Its run counts as having read the skill."""
    from .skills import log_skill

    sk = conn.execute(
        """select * from skill s where skill_id = %s
             and (label_ids <> '{}' or exists (select 1 from agent_made where object_id = s.skill_id))""",
        (skill_id,),
    ).fetchone()
    task = conn.execute("select * from task where task_id = %s and space_id = %s", (task_id, space_id)).fetchone()
    if not sk or not task:
        return set()
    log_skill(conn, task, sk)
    return set(sk["label_ids"])


def build_messages_router(db: Database) -> APIRouter:
    router = APIRouter()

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
                raise HTTPException(409, "this room is closed" if space.get("closed_by") else "this session is archived; unarchive it to post messages")
            if body.thread_root_id:
                require_thread(conn, space, body.thread_root_id, body.author if body.kind in ("chat", "task") else None)
            message_id = new_id("msg")
            msg_epoch = int(space["current_epoch"])
            msg_labels: set[int] = set()
            msg_body = dict(body.body)
            if body.kind in ("chat", "task"):
                # Core alone decides what an attachment exposes; never trust caller-supplied attachment metadata.
                msg_body.pop("attachments", None)
                msg_body.pop("mentions", None)
                said = str(msg_body.get("text") or msg_body.get("prompt") or "")
                mentions = [p for p in parse_mentions(said, room_people(conn, space_id))[0] if p != body.author]
                if mentions:
                    msg_body["mentions"] = mentions
                if body.artifact_ids:
                    attached: list[dict[str, Any]] = []
                    for aid in dict.fromkeys(body.artifact_ids):
                        art, _art_space, _art_mine = visible_artifact(conn, aid, body.author, space_id=space_id)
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
                # Screen ALL text fields in human chat / task body (text, prompt, rendered_prompt, etc. — P2-H2/P1-M)
                # against group DLP rules and attach deal-bound private-room labels.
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
            # P1-C3: Seed prompt & deal-room admission labels into task read_log so answers/artifacts/memories inherit taint!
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
                        from .room_files import log_reads

                        log_reads(conn, t_row, "prompt", [(message_id, missing_seed, {})])
            if body.thread_root_id and body.kind in ("chat", "task"):
                conn.execute(
                    """insert into thread_read (principal_id, space_id, thread_root_id, last_read_at)
                       values (%s, %s, %s, now())
                       on conflict (principal_id, space_id, thread_root_id) do update
                         set last_read_at = greatest(thread_read.last_read_at, now())""",
                    (body.author, space_id, body.thread_root_id),
                )
            # Auto-title newly created untitled personal sessions (`ps_*`) from the user's first prompt/message.
            if (
                space["kind"] == "personal"
                and space_id != f"personal_{space['created_by']}"
                and not space.get("title_customized")
                and body.kind in ("chat", "task")
            ):
                raw_txt = str(msg_body.get("text") or msg_body.get("prompt") or "").strip()
                first_line = raw_txt.splitlines()[0].strip() if raw_txt else ""
                cleaned_title = re.sub(r"^(?:@[a-z0-9_-]+\s+|/[a-z0-9_-]+\s+)+", "", first_line, flags=re.IGNORECASE).strip()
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
                    conn, space_id, rows, min_epoch=min_epoch, readable=sorted(mine), viewer=viewer, compute_counts=True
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
                # One extra on each side says whether there is more.
                newer = _feed(
                    conn, space_id, scope, limit=limit // 2 + 1, root=thread_root_id, side=">", place=place, include_reply_counts=False
                )
                more_after = len(newer) > limit // 2
                newer = newer[: limit // 2]
                want = limit - len(newer)
                older = _feed(
                    conn, space_id, scope, limit=want + 1, root=thread_root_id, side="<=", place=place, include_reply_counts=False
                )
                more_before = len(older) > want
                rows = older[-want:] + newer
            elif after:
                place = _read_place(after)
                rows = _feed(
                    conn, space_id, scope, limit=limit + 1, root=thread_root_id, side=">", place=place, include_reply_counts=False
                )
                more_before, more_after = True, len(rows) > limit
                rows = rows[:limit]
            else:
                place = _read_place(before) if before else None
                rows = _feed(
                    conn, space_id, scope, limit=limit + 1, root=thread_root_id, place=place, include_reply_counts=False
                )
                more_before, more_after = len(rows) > limit, before is not None
                rows = rows[-limit:]
            if not thread_root_id:
                add_thread_summaries(
                    conn, space_id, rows, min_epoch=min_epoch, readable=sorted(mine), viewer=viewer, compute_counts=True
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

    @router.post("/v1/messages/{message_id}/share")
    def share_message(message_id: str, body: ShareIn, _=EdgeOrCoreCaller) -> dict:
        """Share an agent answer into another space if and only if its label set fits the destination's current epoch.

        * Restricted to ``kind == 'agent'`` (never approval cards, events, or task messages — C1).
        * Refuses re-sharing compliance-released copies outside their approved target room (M7).
        * When blocked, never names who or which source caused the block.
        """
        with db.tx() as conn:
            return share_answer(conn, message_id, body.shared_by, body.target_space_id)

    @router.post("/v1/artifacts")
    def create_artifact(body: ArtifactIn, _=ServiceCaller) -> dict:
        from .uploads import _room_file_min_epoch

        artifact_id = new_id("art")
        rmode = body.render_mode or infer_render_mode(body.kind, body.name)
        mime = body.mime_type or infer_mime_type(rmode, body.name)
        title = (body.title or body.name).strip()[:160]
        with db.tx() as conn:
            space = _space(conn, body.space_id, for_update=False)
            min_ep = _room_file_min_epoch(conn, space)
            series_id = artifact_id
            version = 1
            parent_id: str | None = None
            lids = list(body.label_ids)
            parent: dict | None = None
            if body.parent_artifact_id:
                parent = conn.execute(
                    "select artifact_id, series_id, version, epoch, label_ids from artifact where artifact_id = %s and space_id = %s and deleted_at is null",
                    (body.parent_artifact_id, body.space_id),
                ).fetchone()
                if not parent:
                    raise HTTPException(404, "unknown parent artifact")
                if space["kind"] == "private" and (parent["epoch"] < min_ep or parent["epoch"] > body.epoch):
                    raise HTTPException(404, "unknown parent artifact")
                run = conn.execute(
                    "select root_task_id from task where task_id = %s and space_id = %s", (body.task_id, body.space_id)
                ).fetchone()
                ep = epoch_info(conn, body.space_id, body.epoch)
                refuse_if_newer(
                    conn,
                    {"epoch": body.epoch, "root_task_id": run["root_task_id"] if run else None},
                    space,
                    parent,
                    min_ep,
                    set(ep["permitted_label_ids"]) if ep else set(),
                    stored_file=True,
                )
            elif body.series_id:
                parent = conn.execute(
                    """
                    select artifact_id, series_id, epoch, label_ids
                    from artifact
                    where series_id = %s and space_id = %s and deleted_at is null
                    order by version desc, created_at desc
                    limit 1
                    """,
                    (body.series_id, body.space_id),
                ).fetchone()
                if not parent:
                    raise HTTPException(404, "unknown artifact series")
                if space["kind"] == "private" and (parent["epoch"] < min_ep or parent["epoch"] > body.epoch):
                    raise HTTPException(404, "unknown artifact series")
            elif body.revise_same_name and body.task_id:
                parent = _same_run_file(conn, body, min_ep)
            art_epoch = int(body.epoch)
            if parent is not None:
                series_id = parent["series_id"]
                conn.execute(
                    "select artifact_id from artifact where series_id = %s order by artifact_id for update",
                    (series_id,),
                )
                still_live = conn.execute(
                    "select 1 from artifact where artifact_id = %s and deleted_at is null",
                    (parent["artifact_id"],),
                ).fetchone()
                if not still_live:
                    raise HTTPException(404, "unknown parent artifact")
                max_row = conn.execute(
                    "select max(version) as mv from artifact where series_id = %s", (series_id,)
                ).fetchone()
                version = int(max_row["mv"] or 1) + 1
                parent_id = parent["artifact_id"]
                lids = sorted(set(lids) | set(parent["label_ids"] or []))
                if space["kind"] == "private":
                    art_epoch = min(art_epoch, int(parent["epoch"]))
            art_task = (
                conn.execute(
                    "select task_id, root_task_id, thread_root_id from task where task_id = %s and space_id = %s",
                    (body.task_id, body.space_id),
                ).fetchone()
                if body.task_id
                else None
            )
            # P1-C3: Union task read_log + prompt labels + room admission + metadata DLP onto agent-created artifacts!
            if art_task is not None:
                from .helpers import _context_label_set

                lids = sorted(set(lids) | set(_context_label_set(conn, art_task)))
                for pm in conn.execute(
                    "select label_ids from message where task_id = %s and kind = 'task'",
                    (art_task["root_task_id"],),
                ).fetchall():
                    lids = sorted(set(lids) | {int(x) for x in (pm.get("label_ids") or [])})
            lids = classify_and_check_room_content(
                conn,
                space=space,
                actor=None,
                texts=[body.name, title, *extract_text_values(body.meta)],
                existing_label_ids=lids,
                epoch=art_epoch,
                enforce_actor=False,
                enforce_epoch=True,
                enforce_epoch_on_existing=False,
                include_space_admission=True,
            )
            art_epoch, lids, root_id = effective_thread_visibility(
                conn, space, epoch=art_epoch, label_ids=lids, task=art_task
            )
            sha = body.content_sha256 or str(body.meta.get("raw_sha256") or "")
            conn.execute(
                """insert into artifact (
                       artifact_id, space_id, epoch, task_id, label_ids, uri, kind, name, size_bytes,
                       series_id, version, parent_artifact_id, title, mime_type, content_sha256, render_mode, meta
                   )
                   values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                (
                    artifact_id,
                    body.space_id,
                    art_epoch,
                    body.task_id,
                    lids,
                    body.uri,
                    body.kind,
                    body.name,
                    body.size_bytes,
                    series_id,
                    version,
                    parent_id,
                    title,
                    mime,
                    sha,
                    rmode,
                    json.dumps(body.meta or {}),
                ),
            )
            hub.publish_space_event(
                body.space_id,
                "artifact",
                epoch=art_epoch,
                thread_root_id=root_id,
                vis_epoch=art_epoch,
                vis_labels=lids,
                conn=conn,
            )
        return {"artifact_id": artifact_id, "series_id": series_id, "version": version, "render_mode": rmode}


    @router.get("/v1/artifacts/{artifact_id}")
    def get_artifact(
        artifact_id: str,
        viewer: str | None = None,
        task_id: str | None = None,
        to_revise: bool = False,
        caller: ServiceIdentity = ServiceCaller,
    ) -> dict:
        """``to_revise``, with ``task_id``: refuse as saving a new version of this one would, so that a caller can ask before
        it stores a file that nothing would point to."""
        if viewer:
            require_app_caller(caller)
        with db.tx() as conn:
            if viewer:
                row, space, min_epoch, mine = visible_artifact_scope(conn, artifact_id, viewer)
                # L14: Null out parent_artifact_id if parent is pre-join or unreadable to viewer.
                item = dict(row)
                item["render_mode"] = effective_render_mode(item.get("render_mode"), item["kind"], item["name"])
                if item.get("parent_artifact_id"):
                    par = conn.execute(
                        "select epoch, label_ids from artifact where artifact_id = %s and space_id = %s and deleted_at is null",
                        (item["parent_artifact_id"], row["space_id"]),
                    ).fetchone()
                    if (
                        not par
                        or par["epoch"] < min_epoch
                        or not label_set_readable(par["label_ids"], mine)
                    ):
                        item["parent_artifact_id"] = None
                row = item
            else:
                row = conn.execute(
                    "select * from artifact where artifact_id = %s and deleted_at is null",
                    (artifact_id,),
                ).fetchone()
                if not row:
                    raise HTTPException(404, "unknown artifact")
            if task_id:
                task = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
                if not task or task["space_id"] != row["space_id"] or task["status"] != "running":
                    raise HTTPException(404, "unknown artifact")
                space = _space(conn, row["space_id"], for_update=False)
                ep = epoch_info(conn, space["space_id"], task["epoch"])
                if not ep or (ep["end_reason"] == "revocation"):
                    raise HTTPException(404, "unknown artifact")
                min_epoch = 0
                # Enforce private-room min epoch across all current members so sandbox cannot load pre-join uploads (M3).
                if space["kind"] == "private":
                    min_row = conn.execute(
                        "select coalesce(max(joined_epoch), 0) as m from space_member where space_id = %s",
                        (space["space_id"],),
                    ).fetchone()
                    min_epoch = int(min_row["m"]) if min_row else 0
                    if row["epoch"] < min_epoch or row["epoch"] > task["epoch"]:
                        raise HTTPException(404, "unknown artifact")
                if not label_set_readable(row["label_ids"], set(ep["permitted_label_ids"])):
                    raise HTTPException(404, "unknown artifact")
                # P2-H5: Sandbox/agent tasks must NEVER load pending or failed unclassified files!
                if row.get("classification_state", "ready") != "ready":
                    raise HTTPException(404, "unknown artifact")
                # Pass2-#13: Enforce room_files kill-switch on sandbox load_data artifact reads too!
                if (
                    row.get("uploaded_by") is not None
                    and check_tool_policy_allowed(conn, task, space, "room_files.read", check_scope=False, enforce_promoted_approval=False)
                    is not None
                ):
                    raise HTTPException(403, "room_files is disabled by policy")
                if to_revise:
                    refuse_if_newer(
                        conn, task, space, row, min_epoch, set(ep["permitted_label_ids"]), stored_file=True
                    )
            return row


    @router.get("/v1/spaces/{space_id}/artifacts")
    def list_artifacts(space_id: str, viewer: str, _=EdgeOrCoreCaller) -> list[dict]:
        with db.tx() as conn:
            space_row, min_epoch, mine = room_scope(
                conn, space_id, viewer, not_member_status=403, not_member_detail="not a member"
            )
            rows = conn.execute(
                f"""select a.* from artifact a left join task t on t.task_id = a.task_id
                    where a.space_id = %s and a.epoch >= %s and a.deleted_at is null
                      and (a.classification_state = 'ready' or a.uploaded_by = %s)
                      and not {LEFT_BY_UNFINISHED_CHILD}
                    order by a.created_at desc""",
                (space_id, min_epoch, viewer),
            ).fetchall()
            visible_rows = [r for r in rows if label_set_readable(r["label_ids"], mine)]
            visible_ids = {r["artifact_id"] for r in visible_rows}
            scenario_series_ids = {
                r.get("series_id") or r["artifact_id"]
                for r in visible_rows
                if r["kind"] == "scenario"
            }
            can_remove_by_series: dict[str, bool] = {}
            if scenario_series_ids:
                from .viewer_access import can_remove_room_calculator, series_origin_creators

                origin_by_series = series_origin_creators(conn, space_id, scenario_series_ids, kind="scenario")
                can_remove_by_series = {
                    sid: can_remove_room_calculator(conn, space_row, origin_by_series.get(sid), viewer)
                    for sid in scenario_series_ids
                }
            out: list[dict] = []
            for r in visible_rows:
                item = dict(r)
                rmode = effective_render_mode(item.get("render_mode"), item["kind"], item["name"])
                item["render_mode"] = rmode
                item["mime_type"] = item.get("mime_type") or infer_mime_type(rmode, item["name"])
                item["title"] = item.get("title") or item["name"]
                if item["kind"] == "scenario":
                    sid = item.get("series_id") or item["artifact_id"]
                    item["can_remove"] = can_remove_by_series.get(sid, False)
                # L14: Never leak an inaccessible pre-join/unpermitted parent_artifact_id in list output.
                if item.get("parent_artifact_id") not in visible_ids:
                    item["parent_artifact_id"] = None
                # Keep compact chart JSON inline so feed cards render immediately; strip heavy HTML/SVG from list payload.
                ic = item.get("inline_content")
                if not (rmode == "chart" and isinstance(ic, str) and len(ic) <= 24_000):
                    item.pop("inline_content", None)
                out.append(item)
            return out

    return router
