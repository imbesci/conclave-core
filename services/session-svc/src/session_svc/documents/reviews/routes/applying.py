from __future__ import annotations

import json

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException

from session_svc.agents.model_pool import require_enabled_model
from session_svc.config.platform_settings import latest_platform_config
from session_svc.documents.artifacts.versions import viewer_artifact
from session_svc.documents.comments_api import comment_labels, load_comments
from session_svc.documents.reviews.prompting import _prompt, result_schema
from session_svc.documents.reviews.review_state import _mode, _signal
from session_svc.documents.reviews.schemas import (
    MAX_PROMPT_CHARS,
    OFFICE_MODES,
    PURPOSE,
    READ_TOOLS,
    TEXT_MODES,
    ApplyIn,
)
from session_svc.documents.text_edits import chart_blocks, text_blocks
from session_svc.files.uploads.room_files import _room_file_min_epoch
from session_svc.messages.mentions import CHAT_ROLES
from session_svc.spaces.epochs import epoch_info
from session_svc.tasks.launches.queueing import enqueue_run


def add_applying_routes(router: APIRouter, db: Database, _reap_dead_reviews, _shown) -> None:
    from session_svc.documents.comments_api import build_comments_router
    from session_svc.messages.threads import build_threads_router

    router.include_router(build_comments_router(db))

    router.include_router(build_threads_router(db))

    @router.post("/v1/spaces/{space_id}/artifacts/{artifact_id}/reviews", status_code=201)
    def apply_comments(space_id: str, artifact_id: str, body: ApplyIn, _=EdgeOrCoreCaller) -> dict:
        """Ask an agent for the edits that settle these comments."""
        from psycopg.errors import UniqueViolation

        wanted = list(dict.fromkeys(body.comment_ids))
        with db.tx() as conn:
            space, _mem, art, mine = viewer_artifact(conn, space_id, artifact_id, body.actor)
            if space.get("archived_at") is not None:
                raise HTTPException(409, "this session is archived; unarchive it to apply comments")
            from session_svc.features.evaluation import is_feature_enabled

            if not is_feature_enabled(conn, "document_review", body.actor, space_id=space_id):
                raise HTTPException(403, "Document review is disabled by feature flag policy.")
            can_pick_model = is_feature_enabled(conn, "model_picker", body.actor, space_id=space_id)
            effective_model_id = (body.model_id or "").strip() or None if can_pick_model else None
            effective_thinking = body.thinking_level if can_pick_model else None
            require_enabled_model(latest_platform_config(conn), effective_model_id)
            mode = _mode(art)
            if mode not in TEXT_MODES | OFFICE_MODES:
                raise HTTPException(400, "comments can't be applied to this type of document")
            conn.execute(
                "select artifact_id from artifact where series_id = %s for update", (art["series_id"],)
            )
            epoch = int(space["current_epoch"])
            permitted = set(epoch_info(conn, space_id, epoch)["permitted_label_ids"])
            since = _room_file_min_epoch(conn, space)
            series = [art["series_id"]]
            other = ""
            source_labels: list[int] = []
            if body.comments_on and body.comments_on != artifact_id:
                _s, _m, source, _mine = viewer_artifact(conn, space_id, body.comments_on, body.actor)
                if (space["kind"] == "private" and source["epoch"] < since) or not label_set_readable(
                    source["label_ids"], permitted
                ):
                    raise HTTPException(
                        403,
                        "The agent can't open this document in this room, because not everyone here can see it.",
                    )
                series.append(source["series_id"])
                other = source.get("title") or source["name"]
                source_labels = list(source["label_ids"] or [])
            if (space["kind"] == "private" and art["epoch"] < since) or not label_set_readable(
                art["label_ids"], permitted
            ):
                raise HTTPException(
                    403,
                    "The agent can't open this document in this room, because not everyone here can see it.",
                )
            found = {
                c["comment_id"]: c
                for c in load_comments(
                    conn,
                    space_id,
                    series,
                    min_epoch=since,
                    readers=[mine, permitted],
                    open_only=True,
                    limit=1000,
                )
            }
            if any(i not in found for i in wanted):
                raise HTTPException(
                    409,
                    "Some of these comments were resolved, deleted, or can't be used by the agent. Refresh and try again.",
                )
            comments = [found[i] for i in wanted]
            if _reap_dead_reviews(conn, space_id, art["series_id"]):
                raise HTTPException(
                    409, "Comments are already being applied to this document. Wait for that to finish."
                )

            if art["inline_content"] is not None or body.content is not None:
                text = art["inline_content"] if art["inline_content"] is not None else body.content
                if mode == "chart":
                    try:
                        blocks = chart_blocks(text)
                    except ValueError as exc:
                        raise HTTPException(400, str(exc)) from exc
                else:
                    if mode == "json":
                        try:
                            json.loads(text)
                        except (json.JSONDecodeError, ValueError, RecursionError) as exc:
                            raise HTTPException(
                                400, "This JSON file is damaged and can't be edited here."
                            ) from exc
                    blocks = text_blocks(text, paragraphs=mode in ("markdown", "text"))
            else:
                blocks = [b.model_dump() for b in body.blocks or []]
            if not blocks:
                raise HTTPException(400, "This document has no text to change.")
            size, partial = 0, body.partial
            for n, b in enumerate(blocks):
                size += len(b["text"]) + len(b["ref"]) + 24
                if size > MAX_PROMPT_CHARS:
                    blocks, partial = blocks[:n], True
                    break
            review_id = new_id("rvw")
            from session_svc.governance.content_guard.checking import classify_and_check_room_content

            labels = sorted({*(art["label_ids"] or []), *source_labels, *comment_labels(comments)})
            labels = classify_and_check_room_content(
                conn,
                space=space,
                actor=body.actor,
                texts=[body.instruction],
                existing_label_ids=labels,
                epoch=epoch,
                enforce_actor=True,
                enforce_epoch=True,
                enforce_epoch_on_existing=False,
                include_space_admission=(space["kind"] == "private" and bool(space.get("admission"))),
            )
            conn.execute("select set_config('conclave.actor', %s, true)", (body.actor,))
            try:
                with conn.transaction():
                    review = conn.execute(
                        """insert into artifact_review
                             (review_id, space_id, epoch, label_ids, series_id, artifact_id, requested_by, role, instruction, comment_ids)
                           values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) returning *""",
                        (
                            review_id,
                            space_id,
                            epoch,
                            labels,
                            art["series_id"],
                            artifact_id,
                            body.actor,
                            body.role,
                            body.instruction.strip(),
                            wanted,
                        ),
                    ).fetchone()
            except UniqueViolation as exc:
                raise HTTPException(
                    409, "Comments are already being applied to this document. Wait for that to finish."
                ) from exc
            enqueue_run(
                conn,
                space_id=space_id,
                requested_by=body.actor,
                role=body.role if body.role in CHAT_ROLES else "lead",
                prompt=_prompt(art, mode, blocks, comments, body.instruction, partial=partial, other=other),
                purpose=PURPOSE,
                purpose_ref=review_id,
                result_schema=result_schema(len(wanted)),
                group_key=f"review:{space_id}",
                group_limit=3,
                allowed_tools=READ_TOOLS,
                source_artifact_ids=[artifact_id, *([body.comments_on] if other else [])],
                model_id=effective_model_id,
                thinking_level=effective_thinking,
            )
            _signal(conn, review)
            return _shown(conn, review)
