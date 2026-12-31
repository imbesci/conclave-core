"""Comments on a place in a document: replies, mentions, edit and delete your own, resolve and reopen.

A comment carries the labels of the file it is on and the epoch it was written in. People and agents see it only if they
can see both the comment and the version it was written on, and a reply only with the comment it answers.
"""

from __future__ import annotations

from typing import Any, Literal

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from session_svc.access.permissions import can
from session_svc.documents.anchors import anchor_json, normalize_anchor
from session_svc.files.stored_files import version_epoch
from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.live.hub.live_hub import hub
from session_svc.messages.mentions import parse_mentions, room_people, who_can_see
from session_svc.notifications.notify import notify

MAX_COMMENTS = 200
MAX_REPLIES = 100
MAX_ANCHOR_BYTES = 1024
_HIDDEN = ("label_ids", "parent_epoch", "parent_label_ids")


class ArtifactCommentIn(BaseModel):
    author: str = Field(min_length=1, max_length=120)
    body: str = Field(min_length=1, max_length=2000)
    anchor: dict[str, Any] = Field(default_factory=dict)
    reply_to: str | None = Field(default=None, max_length=120)


class ArtifactCommentPatchIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    status: Literal["open", "resolved"] | None = None
    body: str | None = Field(default=None, min_length=1, max_length=2000)


def load_comments(
    conn,
    space_id: str,
    series_ids: list[str],
    *,
    min_epoch: int,
    readers: list[set[int]],
    open_only: bool = False,
    limit: int = MAX_COMMENTS,
) -> list[dict]:
    """The newest ``limit`` comments that every set of labels in ``readers`` may see, oldest first, each with its replies.

    Rows keep their label columns so callers can work out what they revealed; ``public`` removes them.
    """
    rows = conn.execute(
        """
        select c.*, pa.epoch as parent_epoch, pa.label_ids as parent_label_ids, pa.version,
               coalesce(p.display_name, c.author) as author_name
        from artifact_comment c
        join artifact pa on pa.artifact_id = c.artifact_id
        left join principal p on p.principal_id = c.author
        where c.space_id = %s and c.series_id = any(%s) and c.epoch >= %s and pa.epoch >= %s and pa.deleted_at is null
        order by c.created_at, c.comment_id
        """,
        (space_id, series_ids, min_epoch, min_epoch),
    ).fetchall()
    roots: dict[str, dict] = {}
    for row in rows:
        if not all(
            label_set_readable(row["label_ids"], r) and label_set_readable(row["parent_label_ids"], r)
            for r in readers
        ):
            continue
        if row["parent_comment_id"] is None:
            roots[row["comment_id"]] = {**row, "replies": []}
        elif (root := roots.get(row["parent_comment_id"])) and row["deleted_at"] is None:
            root["replies"].append(row)
    kept = [
        c
        for c in roots.values()
        if (c["deleted_at"] is None or (c["replies"] and not open_only))
        and not (open_only and c["status"] != "open")
    ]
    return kept[-limit:]


def comment_labels(comments: list[dict]) -> set[int]:
    out: set[int] = set()
    for c in comments:
        out |= {*(c["label_ids"] or []), *(c["parent_label_ids"] or [])}
        for r in c["replies"]:
            out |= {*(r["label_ids"] or []), *(r["parent_label_ids"] or [])}
    return out


def public(comment: dict) -> dict:
    out = {k: v for k, v in comment.items() if k not in _HIDDEN}
    if out.get("deleted_at") is not None:
        out["body"], out["mentions"] = "", []
    if "replies" in out:
        out["replies"] = [public(r) for r in out["replies"]]
    return out


def for_agent(comment: dict) -> dict:
    """What an agent needs to act on a comment, replies included."""
    return {
        "comment_id": comment["comment_id"],
        "author": comment["author"],
        "author_name": comment["author_name"],
        "anchor": comment["anchor"],
        "body": comment["body"],
        **(
            {
                "replies": [
                    {"author_name": r["author_name"], "body": r["body"]} for r in comment["replies"][:10]
                ]
            }
            if comment["replies"]
            else {}
        ),
    }


def _one(conn, space: dict, art: dict, mem: dict, mine: set[int], comment_id: str) -> dict:
    """One comment or reply in this document that the person can see, as it is stored."""
    min_epoch = mem["joined_epoch"] if space["kind"] == "private" else 0
    for c in load_comments(
        conn, space["space_id"], [art["series_id"]], min_epoch=min_epoch, readers=[mine], limit=1_000_000
    ):
        for row in (c, *c["replies"]):
            if row["comment_id"] == comment_id and row["deleted_at"] is None:
                return row
    raise HTTPException(404, "unknown comment")


def _tell(conn, space: dict, art: dict, row: dict, people: list[str]) -> None:
    """Notify the people mentioned who can open the document. Nobody is told that someone else can't."""
    told = [p for p in people if p != row["author"]]
    where = conn.execute(
        """select least(c.epoch, a.epoch, coalesce(root.epoch, c.epoch)) as since,
                      c.label_ids || a.label_ids || coalesce(root.label_ids, '{}') as labels
               from artifact_comment c join artifact a on a.artifact_id = c.artifact_id
               left join artifact_comment root on root.comment_id = c.parent_comment_id
               where c.comment_id = %s and a.deleted_at is null""",
        (row["comment_id"],),
    ).fetchone()
    if not where:
        return
    seers = who_can_see(conn, space, told, epoch=where["since"], label_ids=where["labels"])
    if seers:
        from session_svc.notifications.delivery.composing import safe_outside_title

        who = conn.execute(
            "select display_name from principal where principal_id = %s", (row["author"],)
        ).fetchone()
        raw_safe = f"{who['display_name']} mentioned you in a comment in {space['name']}"
        safe_title = safe_outside_title(conn, {"space_id": space["space_id"], "safe_title": raw_safe})
        notify(
            conn,
            seers,
            kind="mention",
            title=f"{who['display_name']} mentioned you in a comment on {art.get('title') or art['name']}",
            safe_title=safe_title,
            body=f"{art.get('title') or art['name']}: {row['body']}",
            link=f"/spaces/{space['space_id']}/artifacts/{art['artifact_id']}?comment={row['parent_comment_id'] or row['comment_id']}",
            space_id=space["space_id"],
            epoch=where["since"],
            label_ids=sorted(set(where["labels"] or [])),
            source={
                "feature": "comment",
                "ref": row["comment_id"],
                "comment_id": row["comment_id"],
                "artifact_id": art["artifact_id"],
            },
            dedupe_key=f"mention:{row['comment_id']}",
        )


def _shown(conn, row: dict) -> dict:
    p = conn.execute(
        "select display_name from principal where principal_id = %s", (row["author"],)
    ).fetchone()
    return public({**row, "author_name": p["display_name"] if p else row["author"]})


def _list_comments(space_id: str, artifact_id: str, viewer: str, db: Database, viewer_artifact) -> list[dict]:
    with db.tx() as conn:
        space, mem, art, mine = viewer_artifact(conn, space_id, artifact_id, viewer)
        min_epoch = mem["joined_epoch"] if space["kind"] == "private" else 0
        return [
            public(c)
            for c in load_comments(conn, space_id, [art["series_id"]], min_epoch=min_epoch, readers=[mine])
        ]


def _add_comment(
    space_id: str,
    artifact_id: str,
    body: ArtifactCommentIn,
    db: Database,
    viewer_artifact,
    _has_visible_text,
    effective_render_mode,
    _validate_flat_anchor,
) -> dict:
    if not _has_visible_text(body.body):
        raise HTTPException(400, "comment body cannot be empty")
    with db.tx() as conn:
        space, mem, art, mine = viewer_artifact(conn, space_id, artifact_id, body.author)
        if space.get("archived_at") is not None:
            raise HTTPException(409, "this session is archived; unarchive it to comment")
        labels = set(art["label_ids"] or [])
        parent_id = None
        comment_epoch = version_epoch(space, int(art["epoch"]))
        if body.reply_to:
            parent = _one(conn, space, art, mem, mine, body.reply_to)
            parent_id = parent["parent_comment_id"] or parent["comment_id"]
            count = conn.execute(
                "select count(*)::int as n from artifact_comment where parent_comment_id = %s",
                (parent_id,),
            ).fetchone()["n"]
            if count >= MAX_REPLIES:
                raise HTTPException(409, "this comment has too many replies; start a new one")
            on = parent["artifact_id"]
            labels |= {*(parent["label_ids"] or []), *(parent["parent_label_ids"] or [])}
            if space["kind"] == "private":
                comment_epoch = min(comment_epoch, int(parent["epoch"]), int(parent["parent_epoch"]))
            stored = "{}"
        else:
            on = artifact_id
            mode = effective_render_mode(art.get("render_mode"), art["kind"], art["name"])
            typed = normalize_anchor(body.anchor, mode)
            if typed is None:
                _validate_flat_anchor(body.anchor)
            stored = anchor_json(typed if typed is not None else body.anchor)
            if typed is None and len(stored.encode("utf-8")) > MAX_ANCHOR_BYTES:
                raise HTTPException(400, "comment anchor metadata exceeds 1 KB limit")
        text = body.body.strip()
        people, _role = parse_mentions(text, room_people(conn, space_id))
        sorted_labels = classify_and_check_room_content(
            conn,
            space=space,
            actor=body.author,
            texts=[text],
            existing_label_ids=labels,
            epoch=comment_epoch,
            enforce_actor=True,
            enforce_epoch=True,
            enforce_epoch_on_existing=False,
            include_space_admission=False,
        )
        conn.execute("select set_config('conclave.actor', %s, true)", (body.author,))
        row = conn.execute(
            """
                insert into artifact_comment
                  (comment_id, artifact_id, series_id, space_id, epoch, label_ids, author, anchor, body, parent_comment_id, mentions)
                values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                returning *
                """,
            (
                new_id("cmt"),
                on,
                art["series_id"],
                space_id,
                comment_epoch,
                sorted_labels,
                body.author,
                stored,
                text,
                parent_id,
                people,
            ),
        ).fetchone()
        _tell(conn, space, art, row, people)
        hub.publish_space_event(
            space_id,
            "comment",
            epoch=comment_epoch,
            vis_epoch=comment_epoch,
            vis_labels=sorted_labels,
            conn=conn,
        )
        return _shown(conn, row)


def _patch_comment(
    space_id: str,
    artifact_id: str,
    comment_id: str,
    body: ArtifactCommentPatchIn,
    db: Database,
    viewer_artifact,
    _has_visible_text,
) -> dict:
    if (body.status is None) == (body.body is None):
        raise HTTPException(400, "send either a status or new text")
    if body.body is not None and not _has_visible_text(body.body):
        raise HTTPException(400, "comment body cannot be empty")
    with db.tx() as conn:
        space, mem, art, mine = viewer_artifact(conn, space_id, artifact_id, body.actor)
        c = _one(conn, space, art, mem, mine, comment_id)
        conn.execute("select set_config('conclave.actor', %s, true)", (body.actor,))
        if body.body is not None:
            if c["author"] != body.actor:
                raise HTTPException(403, "only the person who wrote this comment can change it")
            text = body.body.strip()
            edit_epoch = (
                min(version_epoch(space, int(art["epoch"])), int(c["epoch"]))
                if space["kind"] == "private"
                else int(space["current_epoch"])
            )
            updated_labels = classify_and_check_room_content(
                conn,
                space=space,
                actor=body.actor,
                texts=[text],
                existing_label_ids=set(c["label_ids"] or []) | set(art["label_ids"] or []),
                epoch=edit_epoch,
                enforce_actor=True,
                enforce_epoch=True,
                enforce_epoch_on_existing=False,
                include_space_admission=False,
            )
            people, _role = parse_mentions(text, room_people(conn, space_id))
            row = conn.execute(
                "update artifact_comment set body = %s, mentions = %s, label_ids = %s, edited_at = now() where comment_id = %s returning *",
                (text, people, updated_labels, comment_id),
            ).fetchone()
            _tell(conn, space, art, row, [p for p in people if p not in (c["mentions"] or [])])
        else:
            if c["parent_comment_id"]:
                raise HTTPException(400, "resolve the comment this reply belongs to")
            can_settle = (
                c["author"] == body.actor
                or space["kind"] == "private"
                or can(conn, body.actor, "content.moderate", space.get("division_id"))
            )
            if not can_settle:
                raise HTTPException(403, "only the comment author or an admin can update this comment")
            done = body.status == "resolved"
            row = conn.execute(
                """
                    update artifact_comment
                    set status = %s, resolved_by = %s, resolved_at = case when %s then now() end,
                        settled_by_artifact_id = case when %s then settled_by_artifact_id end
                    where comment_id = %s returning *
                    """,
                (body.status, body.actor if done else None, done, done, comment_id),
            ).fetchone()
        ev_epoch = (
            min(version_epoch(space, int(art["epoch"])), int(c["epoch"]))
            if space["kind"] == "private"
            else int(space["current_epoch"])
        )
        ev_labels = sorted(set(row["label_ids"] or []) | set(art["label_ids"] or []))
        hub.publish_space_event(
            space_id, "comment", epoch=ev_epoch, vis_epoch=ev_epoch, vis_labels=ev_labels, conn=conn
        )
        return _shown(conn, row)


def _delete_comment(
    space_id: str, artifact_id: str, comment_id: str, actor: str, db: Database, viewer_artifact
) -> dict:
    with db.tx() as conn:
        space, mem, art, mine = viewer_artifact(conn, space_id, artifact_id, actor)
        c = _one(conn, space, art, mem, mine, comment_id)
        if c["author"] != actor:
            raise HTTPException(403, "only the person who wrote this comment can delete it")
        conn.execute("select set_config('conclave.actor', %s, true)", (actor,))
        conn.execute(
            "update artifact_comment set deleted_at = now(), body = '', mentions = '{}' where comment_id = %s",
            (comment_id,),
        )
        conn.execute(
            "delete from notification where dedupe_key = %s and space_id = %s",
            (f"mention:{comment_id}", space_id),
        )
        ev_epoch = (
            min(version_epoch(space, int(art["epoch"])), int(c["epoch"]))
            if space["kind"] == "private"
            else int(space["current_epoch"])
        )
        ev_labels = sorted(set(c["label_ids"] or []) | set(art["label_ids"] or []))
        hub.publish_space_event(
            space_id, "comment", epoch=ev_epoch, vis_epoch=ev_epoch, vis_labels=ev_labels, conn=conn
        )
    return {"ok": True}


def build_comments_router(db: Database) -> APIRouter:
    from session_svc.documents.artifacts.content_validation import _has_visible_text, _validate_flat_anchor
    from session_svc.documents.artifacts.render_modes import effective_render_mode
    from session_svc.documents.artifacts.versions import viewer_artifact

    router = APIRouter()

    @router.get("/v1/spaces/{space_id}/artifacts/{artifact_id}/comments")
    def list_comments(space_id: str, artifact_id: str, viewer: str, _=EdgeOrCoreCaller) -> list[dict]:
        return _list_comments(space_id, artifact_id, viewer, db, viewer_artifact)

    @router.post("/v1/spaces/{space_id}/artifacts/{artifact_id}/comments", status_code=201)
    def add_comment(space_id: str, artifact_id: str, body: ArtifactCommentIn, _=EdgeOrCoreCaller) -> dict:
        return _add_comment(
            space_id,
            artifact_id,
            body,
            db,
            viewer_artifact,
            _has_visible_text,
            effective_render_mode,
            _validate_flat_anchor,
        )

    @router.patch("/v1/spaces/{space_id}/artifacts/{artifact_id}/comments/{comment_id}")
    def patch_comment(
        space_id: str, artifact_id: str, comment_id: str, body: ArtifactCommentPatchIn, _=EdgeOrCoreCaller
    ) -> dict:
        """Resolve or reopen a comment, or change the words of your own."""
        return _patch_comment(space_id, artifact_id, comment_id, body, db, viewer_artifact, _has_visible_text)

    @router.delete("/v1/spaces/{space_id}/artifacts/{artifact_id}/comments/{comment_id}")
    def delete_comment(
        space_id: str, artifact_id: str, comment_id: str, actor: str, _=EdgeOrCoreCaller
    ) -> dict:
        """Take back your own comment. Its replies stay, under a note that the comment was deleted."""
        return _delete_comment(space_id, artifact_id, comment_id, actor, db, viewer_artifact)

    return router
