"""Threads: replies under any message in any room.

A person can open or answer a thread only if they can see the message it hangs from, so somebody who joined a private
room later never learns that an older conversation exists, even when people keep replying to it.
"""

from __future__ import annotations

from typing import Any, Literal

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .helpers import _principal, _space
from .mentions import CHAT_ROLES, decide_audience


class AddressIn(BaseModel):
    author: str = Field(min_length=1, max_length=120)
    text: str = Field(min_length=1, max_length=16_500)
    to: Literal["people", "agent"] = "people"
    role: str | None = Field(default=None, max_length=40)
    thread_root_id: str | None = Field(default=None, max_length=120)


def require_thread(conn, space: dict, root_id: str, viewer: str | None) -> dict:
    """The message a thread hangs from, or 404. ``viewer`` is None only for work a service does on its own behalf."""
    root = conn.execute(
        """select message_id, epoch, author, kind, label_ids, thread_root_id from message
           where message_id = %s and space_id = %s""",
        (root_id, space["space_id"]),
    ).fetchone()
    if not root or root["thread_root_id"] is not None:
        raise HTTPException(404, "unknown thread")
    if viewer is not None:
        member = conn.execute(
            "select joined_epoch from space_member where space_id = %s and principal_id = %s",
            (space["space_id"], viewer),
        ).fetchone()
        if (
            not member
            or (space["kind"] == "private" and root["epoch"] < member["joined_epoch"])
            or not label_set_readable(root["label_ids"], viewer_permitted(conn, viewer))
        ):
            raise HTTPException(404, "unknown thread")
    return root


def add_thread_summaries(
    conn, space_id: str, rows: list[dict], *, min_epoch: int, readable: list[int], viewer: str | None = None
) -> list[dict]:
    """Give each message with replies its last reply (who and when), participants, and viewer's read position."""
    roots = [r["message_id"] for r in rows if r.get("reply_count")]
    if not roots:
        return rows
    found = {
        r["thread_root_id"]: r
        for r in conn.execute(
            """
            select r.thread_root_id, max(r.created_at) as last_reply_at,
                   (array_agg(r.author order by r.created_at desc))[1] as last_reply_by,
                   array_agg(distinct r.author) as reply_authors
            from message r
            where r.space_id = %s and r.thread_root_id = any(%s) and r.epoch >= %s and r.label_ids <@ %s::int[]
            group by r.thread_root_id
            """,
            (space_id, roots, min_epoch, readable),
        ).fetchall()
    }
    read_at: dict[str, Any] = {}
    if viewer:
        read_at = {
            r["thread_root_id"]: r["last_read_at"]
            for r in conn.execute(
                """select thread_root_id, last_read_at from thread_read
                   where principal_id = %s and space_id = %s and thread_root_id = any(%s)""",
                (viewer, space_id, roots),
            ).fetchall()
        }
    for row in rows:
        if s := found.get(row["message_id"]):
            row["last_reply_at"], row["last_reply_by"] = s["last_reply_at"], s["last_reply_by"]
            row["reply_authors"] = s["reply_authors"][:6]
            if viewer:
                row["thread_read_at"] = read_at.get(row["message_id"])
    return rows


def build_threads_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/spaces/{space_id}/address")
    def address(space_id: str, body: AddressIn, _=EdgeOrCoreCaller) -> dict:
        """Decide, before anything is sent, whether a message goes to the people in a room or starts the agent."""
        if "\x00" in body.text:
            raise HTTPException(400, "NUL bytes are not permitted in text fields")
        with db.tx() as conn:
            if not _principal(conn, body.author).get("active", True):
                raise HTTPException(403, "account is inactive")
            space = _space(conn, space_id)
            if not conn.execute(
                "select 1 from space_member where space_id = %s and principal_id = %s", (space_id, body.author)
            ).fetchone():
                raise HTTPException(404, "unknown space")
            if body.role is not None and body.role not in CHAT_ROLES:
                raise HTTPException(400, "unknown agent role")
            if body.thread_root_id:
                require_thread(conn, space, body.thread_root_id, body.author)
            return decide_audience(conn, space, body.text, body.to, body.role)

    return router
