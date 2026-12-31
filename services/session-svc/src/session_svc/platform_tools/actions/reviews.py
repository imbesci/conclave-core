from __future__ import annotations

from typing import Annotated, Any, Literal

import psycopg
from conclave_labels import label_set_readable
from conclave_service import new_id
from fastapi import HTTPException
from pydantic import Field, StringConstraints

from session_svc.agents.model_pool import require_enabled_model
from session_svc.config.platform_settings import latest_platform_config
from session_svc.documents.artifacts.versions import viewer_artifact
from session_svc.documents.comments_router import comment_labels, load_comments
from session_svc.documents.reviews.prompting import _prompt as review_prompt
from session_svc.documents.reviews.prompting import result_schema as review_result_schema
from session_svc.documents.reviews.review_state import _mode as review_mode
from session_svc.documents.reviews.review_state import _signal as review_signal
from session_svc.documents.reviews.schemas import MAX_PROMPT_CHARS
from session_svc.documents.reviews.schemas import PURPOSE as REVIEW_PURPOSE
from session_svc.documents.reviews.schemas import READ_TOOLS as REVIEW_READ_TOOLS
from session_svc.documents.reviews.schemas import TEXT_MODES as REVIEW_TEXT_MODES
from session_svc.documents.text_edits import chart_blocks, text_blocks
from session_svc.files.uploads.room_files import _room_file_min_epoch
from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.messages.mentions import CHAT_ROLES
from session_svc.platform_tools.actions.common import ShortStr
from session_svc.platform_tools.making.audience import _in_room
from session_svc.platform_tools.making.inputs import Input
from session_svc.platform_tools.making.proposals import Ask, Proposal
from session_svc.spaces.epochs import epoch_info
from session_svc.tasks.launches.queueing import enqueue_run


class ReviewApplyCommentsIn(Input):
    artifact_id: ShortStr
    comment_ids: list[ShortStr] = Field(min_length=1, max_length=25)
    instruction: Annotated[str, StringConstraints(strip_whitespace=True, max_length=4000)] = ""
    role: Literal["lead", "analyst", "researcher", "reviewer"] = "lead"


def _review_apply_find(conn, ask: Ask) -> dict:
    art = conn.execute(
        "select artifact_id, space_id from artifact where artifact_id = %s and deleted_at is null",
        (ask.args.artifact_id,),
    ).fetchone()
    if not art:
        raise HTTPException(404, "unknown artifact")
    return {"artifact_id": art["artifact_id"], "space_id": art["space_id"]}


def _review_apply_card(conn, ask: Ask, plan: dict) -> Proposal:
    person = ask.who.principal_id
    _in_room(conn, ask, plan, ask.labels)
    space, _mem, art, mine = viewer_artifact(conn, plan["space_id"], plan["artifact_id"], person)
    if space.get("archived_at") is not None:
        raise HTTPException(409, "this session is archived")
    mode = review_mode(art)
    if mode not in REVIEW_TEXT_MODES:
        raise HTTPException(
            400,
            "agent review application currently supports inline text/markdown/html/chart/csv/json documents",
        )
    epoch = int(space["current_epoch"])
    permitted = set(epoch_info(conn, space["space_id"], epoch)["permitted_label_ids"])
    since = _room_file_min_epoch(conn, space)
    if (space["kind"] == "private" and art["epoch"] < since) or not label_set_readable(
        art["label_ids"], permitted
    ):
        raise HTTPException(403, "not everyone in this room can see this document")
    found = {
        c["comment_id"]: c
        for c in load_comments(
            conn,
            space["space_id"],
            [art["series_id"]],
            min_epoch=since,
            readers=[mine, permitted],
            open_only=True,
            limit=1000,
        )
    }
    wanted = list(dict.fromkeys(ask.args.comment_ids))
    if any(i not in found for i in wanted):
        raise HTTPException(409, "some comments were resolved, deleted, or are not accessible to the room")
    return Proposal(
        [
            ("Document", art.get("title") or art["name"]),
            ("Comments", f"{len(wanted)} open comment(s)"),
            ("Room", space["name"]),
        ],
        ask.args.instruction
        or f"Apply {len(wanted)} review comment(s) to '{art.get('title') or art['name']}'.",
        plan,
        elsewhere=(space["space_id"] != ask.space["space_id"]),
        labels=sorted({*ask.labels, *(art["label_ids"] or []), *comment_labels([found[i] for i in wanted])}),
    )


def _start_review(conn, ask: Ask, person, wanted, space, art, mine):
    if space.get("archived_at") is not None:
        raise HTTPException(409, "this session is archived")
    require_enabled_model(latest_platform_config(conn), None)
    mode = review_mode(art)
    if mode not in REVIEW_TEXT_MODES:
        raise HTTPException(400, "comments can only be applied directly to inline text documents here")
    conn.execute("select artifact_id from artifact where series_id = %s for update", (art["series_id"],))
    epoch = int(space["current_epoch"])
    permitted = set(epoch_info(conn, space["space_id"], epoch)["permitted_label_ids"])
    since = _room_file_min_epoch(conn, space)
    found = {
        c["comment_id"]: c
        for c in load_comments(
            conn,
            space["space_id"],
            [art["series_id"]],
            min_epoch=since,
            readers=[mine, permitted],
            open_only=True,
            limit=1000,
        )
    }
    if any(i not in found for i in wanted):
        raise HTTPException(409, "some comments are no longer open")
    comments = [found[i] for i in wanted]
    text = art.get("inline_content") or ""
    blocks = (
        chart_blocks(text) if mode == "chart" else text_blocks(text, paragraphs=mode in ("markdown", "text"))
    )
    if not blocks:
        raise HTTPException(400, "this document has no text to change")
    size, partial = 0, False
    for n, b in enumerate(blocks):
        size += len(b["text"]) + len(b["ref"]) + 24
        if size > MAX_PROMPT_CHARS:
            blocks, partial = blocks[:n], True
            break
    review_id = new_id("rvw")
    labels = classify_and_check_room_content(
        conn,
        space=space,
        actor=person,
        texts=[ask.args.instruction],
        existing_label_ids=sorted({*ask.labels, *(art["label_ids"] or []), *comment_labels(comments)}),
        epoch=epoch,
        enforce_actor=True,
        enforce_epoch=True,
        enforce_epoch_on_existing=False,
        include_space_admission=(space["kind"] == "private" and bool(space.get("admission"))),
    )
    try:
        with conn.transaction():
            review = conn.execute(
                """insert into artifact_review
                     (review_id, space_id, epoch, label_ids, series_id, artifact_id, requested_by, role, instruction, comment_ids)
                   values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) returning *""",
                (
                    review_id,
                    space["space_id"],
                    epoch,
                    labels,
                    art["series_id"],
                    art["artifact_id"],
                    person,
                    ask.args.role,
                    ask.args.instruction.strip(),
                    wanted,
                ),
            ).fetchone()
    except psycopg.errors.UniqueViolation as exc:
        raise HTTPException(409, "comments are already being applied to this document") from exc
    enqueue_run(
        conn,
        space_id=space["space_id"],
        requested_by=person,
        role=ask.args.role if ask.args.role in CHAT_ROLES else "lead",
        prompt=review_prompt(art, mode, blocks, comments, ask.args.instruction, partial=partial, other=""),
        purpose=REVIEW_PURPOSE,
        purpose_ref=review_id,
        result_schema=review_result_schema(len(wanted)),
        group_key=f"review:{space['space_id']}",
        group_limit=3,
        allowed_tools=REVIEW_READ_TOOLS,
        source_artifact_ids=[art["artifact_id"]],
        extra_spec={"source_taint_label_ids": labels},
    )
    return review_id, review


def _review_apply_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    wanted = list(dict.fromkeys(ask.args.comment_ids))
    _in_room(conn, ask, plan, ask.labels)
    space, _mem, art, mine = viewer_artifact(conn, plan["space_id"], plan["artifact_id"], person)
    review_id, review = _start_review(conn, ask, person, wanted, space, art, mine)
    review_signal(conn, review)
    return (
        "review",
        review_id,
        {
            "review_id": review_id,
            "artifact_id": art["artifact_id"],
            "status": review["status"],
            "comment_count": len(wanted),
        },
    )
