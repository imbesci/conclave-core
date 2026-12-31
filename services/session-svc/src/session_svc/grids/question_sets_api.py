"""Saved lists of questions for review grids: the starter sets, a person's own, and those shared with a space.

A shared set follows the space's rules: members see it, in a private room only those who were there when it was last
saved, and it carries the space's labels. Only its owner changes, shares or deletes it; anyone else saves a copy.
"""

from __future__ import annotations

import json
from typing import Annotated, Any

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field, StringConstraints

from session_svc.files.uploads.known_files import _division_upload_labels
from session_svc.grids.questions.rules import Question
from session_svc.grids.questions.starter_sets import STARTER_SETS
from session_svc.grids.reading import MAX_COLUMNS, Reader
from session_svc.spaces.membership.lookups import _principal

MAX_SETS_PER_PERSON = 200


class SetIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)]
    description: Annotated[str, StringConstraints(strip_whitespace=True, max_length=400)] = ""
    questions: list[Question] = Field(min_length=1, max_length=MAX_COLUMNS)
    space_id: str | None = Field(default=None, max_length=120)


def set_labels(conn, set_ids: list[str], reader: Reader) -> list[int]:
    """The labels of the question sets these questions came from, which the new columns must keep."""
    out: set[int] = set()
    for s in conn.execute(
        """select q.*, m.joined_epoch, sp.kind from question_set q
           left join space sp on sp.space_id = q.space_id
           left join space_member m on m.space_id = q.space_id and m.principal_id = %s
           where q.set_id = any(%s)""",
        (reader.principal_id, set_ids),
    ).fetchall():
        shared = s["joined_epoch"] is not None and (s["kind"] != "private" or s["epoch"] >= s["joined_epoch"])
        visible = s["owner_id"] == reader.principal_id if s["space_id"] is None else shared
        if not visible or not label_set_readable(s["label_ids"], set(reader.labels)):
            raise HTTPException(404, "That question set isn't available any more.")
        out |= set(s["label_ids"])
    return sorted(out)


def _where_kept(conn, body: SetIn) -> tuple[int | None, list[int]]:
    """The epoch and labels a set gets from the space it is shared with (plus DLP labels for personal sets)."""
    from session_svc.governance.content_guard.checking import (
        classify_and_check_room_content,
        classify_text_to_label_ids,
    )
    from session_svc.governance.content_guard.normalizing import extract_text_values

    if "\x00" in body.name + body.description:
        raise HTTPException(400, "Text can't contain NUL characters.")
    q_texts = [
        body.name,
        body.description,
        *(
            t
            for q in body.questions
            for t in (
                q.title,
                q.question,
                q.guidance,
                *(q.options or []),
                *(extract_text_values(q.flag_rule.model_dump()) if q.flag_rule else ()),
            )
        ),
    ]
    if body.space_id is None:
        dlp_lids = classify_text_to_label_ids(conn, q_texts)
        if dlp_lids and not label_set_readable(dlp_lids, viewer_permitted(conn, body.actor)):
            raise HTTPException(403, "This content is restricted and cannot be saved here.")
        return None, dlp_lids
    from session_svc.access.viewer_access.rooms import room_scope

    space, _min_epoch, _mine = room_scope(
        conn, body.space_id, body.actor, not_member_detail="You're not in that space."
    )
    labels = _division_upload_labels(conn, space)
    if labels and not label_set_readable(labels, viewer_permitted(conn, body.actor)):
        raise HTTPException(403, "You don't have the access this space's files need.")
    labels = classify_and_check_room_content(
        conn,
        space=space,
        actor=body.actor,
        texts=q_texts,
        existing_label_ids=labels,
        epoch=int(space["current_epoch"]),
        enforce_actor=True,
        enforce_epoch=True,
        enforce_epoch_on_existing=False,
        include_space_admission=True,
    )
    return int(space["current_epoch"]), labels


def _shown(s: dict, viewer: str) -> dict[str, Any]:
    return {
        **{k: s[k] for k in ("set_id", "name", "description", "questions", "space_id", "updated_at")},
        "space_name": s.get("space_name"),
        "owner_name": s.get("owner_name"),
        "mine": s["owner_id"] == viewer,
        "starter": False,
    }


def build_question_sets_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/question-sets")
    def list_sets(viewer: str, _=EdgeOrCoreCaller) -> list[dict]:
        with db.tx() as conn:
            from session_svc.access.viewer_access.rooms import require_active_principal
            from session_svc.governance.compliance.wall_crossings import expire_wall_crossings

            require_active_principal(conn, viewer)
            expire_wall_crossings(conn, principal_id=viewer)
            rows = conn.execute(
                """select q.*, s.name as space_name, coalesce(p.display_name, q.owner_id) as owner_name
                   from question_set q
                   left join space s on s.space_id = q.space_id
                   left join space_member m on m.space_id = q.space_id and m.principal_id = %(me)s
                   left join principal p on p.principal_id = q.owner_id
                   where (q.space_id is null and q.owner_id = %(me)s and q.label_ids <@ %(labels)s::int[])
                      or (m.principal_id is not null and (s.kind <> 'private' or q.epoch >= m.joined_epoch)
                          and q.label_ids <@ %(labels)s::int[])
                   order by q.updated_at desc limit 200""",
                {"me": viewer, "labels": sorted(viewer_permitted(conn, viewer))},
            ).fetchall()
            starters = [
                {
                    **s,
                    "space_id": None,
                    "space_name": None,
                    "owner_name": None,
                    "mine": False,
                    "starter": True,
                }
                for s in STARTER_SETS
            ]
            return [_shown(r, viewer) for r in rows] + starters

    @router.post("/v1/question-sets", status_code=201)
    def create_set(body: SetIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            if not _principal(conn, body.actor).get("active", True):
                raise HTTPException(403, "account is inactive")
            from session_svc.features.evaluation import is_feature_enabled

            if not is_feature_enabled(conn, "data_rooms", body.actor, space_id=body.space_id):
                raise HTTPException(403, "Data rooms are disabled by feature flag policy.")
            epoch, labels = _where_kept(conn, body)
            n = conn.execute(
                "select count(*)::int as n from question_set where owner_id = %s", (body.actor,)
            ).fetchone()["n"]
            if n >= MAX_SETS_PER_PERSON:
                raise HTTPException(
                    409, f"You can keep up to {MAX_SETS_PER_PERSON} question sets. Delete one first."
                )
            conn.execute("select set_config('conclave.actor', %s, true)", (body.actor,))
            row = conn.execute(
                """insert into question_set (set_id, owner_id, space_id, epoch, label_ids, name, description, questions, updated_by)
                   values (%s, %s, %s, %s, %s, %s, %s, %s, %s) returning *""",
                (
                    new_id("qst"),
                    body.actor,
                    body.space_id,
                    epoch,
                    labels,
                    body.name,
                    body.description,
                    json.dumps([q.model_dump() for q in body.questions]),
                    body.actor,
                ),
            ).fetchone()
            return _shown(row, body.actor)

    def _own(conn, set_id: str, actor: str) -> dict:
        from session_svc.access.viewer_access.rooms import require_active_principal
        from session_svc.features.evaluation import is_feature_enabled

        require_active_principal(conn, actor)
        row = conn.execute("select * from question_set where set_id = %s for update", (set_id,)).fetchone()
        if not row or row["owner_id"] != actor:
            raise HTTPException(404, "That question set isn't yours to change. Save a copy instead.")
        if not is_feature_enabled(conn, "data_rooms", actor, space_id=row.get("space_id")):
            raise HTTPException(403, "Data rooms are disabled by feature flag policy.")
        return row

    @router.put("/v1/question-sets/{set_id}")
    def update_set(set_id: str, body: SetIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            old = _own(conn, set_id, body.actor)
            epoch, labels = _where_kept(conn, body)
            if not set(old["label_ids"]) <= set(labels):
                raise HTTPException(
                    409, "This set belongs to its space. Save a copy to use it somewhere else."
                )
            conn.execute("select set_config('conclave.actor', %s, true)", (body.actor,))
            row = conn.execute(
                """update question_set set space_id = %s, epoch = %s, label_ids = %s, name = %s, description = %s,
                          questions = %s, updated_by = %s, updated_at = now() where set_id = %s returning *""",
                (
                    body.space_id,
                    epoch,
                    labels,
                    body.name,
                    body.description,
                    json.dumps([q.model_dump() for q in body.questions]),
                    body.actor,
                    set_id,
                ),
            ).fetchone()
            return _shown(row, body.actor)

    @router.delete("/v1/question-sets/{set_id}")
    def delete_set(set_id: str, actor: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            _own(conn, set_id, actor)
            conn.execute("select set_config('conclave.actor', %s, true)", (actor,))
            conn.execute("delete from question_set where set_id = %s", (set_id,))
            return {"deleted": True}

    return router
