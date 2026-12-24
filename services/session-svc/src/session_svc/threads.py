"""Threads: replies under any message in any room.

A person can open or answer a thread only if they can see the message it hangs from, so somebody who joined a private
room later never learns that an older conversation exists, even when people keep replying to it.
"""

from __future__ import annotations

from typing import Any, Literal

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .mentions import CHAT_ROLES, decide_audience
from .viewer_access import room_scope, visible_artifact, visible_thread


class AddressIn(BaseModel):
    author: str = Field(min_length=1, max_length=120)
    text: str = Field(default="", max_length=16_500)
    to: Literal["people", "agent"] = "people"
    role: str | None = Field(default=None, max_length=40)
    thread_root_id: str | None = Field(default=None, max_length=120)
    artifact_ids: list[str] = Field(default_factory=list, max_length=20)


def _format_people_names(names: list[str]) -> str:
    if len(names) == 1:
        return names[0]
    if len(names) == 2:
        return f"{names[0]} and {names[1]}"
    if len(names) == 3:
        return f"{names[0]}, {names[1]} and {names[2]}"
    rest = len(names) - 2
    return f"{names[0]}, {names[1]} and {rest} others"


def require_thread(conn, space: dict, root_id: str, viewer: str | None) -> dict:
    """The message a thread hangs from, or 404. ``viewer`` is None only for work a service does on its own behalf."""
    if viewer is not None:
        root, _space, _min_epoch, _mine = visible_thread(conn, space["space_id"], root_id, viewer)
        return root
    root = conn.execute(
        """select message_id, epoch, author, kind, label_ids, thread_root_id from message
           where message_id = %s and space_id = %s""",
        (root_id, space["space_id"]),
    ).fetchone()
    if not root or root["thread_root_id"] is not None:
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
        """Decide, before anything is sent, whether a message goes to the people in a room or starts the agent.

        When attaching pre-join files in a private room, also warns the sender which current members joined after
        those files so they know who won't see the message (without disclosing anything to those who can't read it).
        """
        if "\x00" in body.text or any("\x00" in aid for aid in body.artifact_ids):
            raise HTTPException(400, "NUL bytes are not permitted in text fields")
        with db.tx() as conn:
            space, _min_epoch, _mine = room_scope(conn, space_id, body.author)
            if body.role is not None and body.role not in CHAT_ROLES:
                raise HTTPException(400, "unknown agent role")
            if body.thread_root_id:
                require_thread(conn, space, body.thread_root_id, body.author)
            decision = decide_audience(conn, space, body.text, body.to, body.role)
            hidden_from: list[dict[str, str]] = []
            attachment_notice = ""
            if body.artifact_ids:
                unique_aids = list(dict.fromkeys(body.artifact_ids))
                min_art_epoch: int | None = None
                for aid in unique_aids:
                    art, _art_space, _art_mine = visible_artifact(conn, aid, body.author, space_id=space_id)
                    art_ep = int(art["epoch"])
                    min_art_epoch = art_ep if min_art_epoch is None else min(min_art_epoch, art_ep)
                if (
                    space["kind"] == "private"
                    and min_art_epoch is not None
                    and min_art_epoch < int(space["current_epoch"])
                ):
                    rows = conn.execute(
                        """select p.principal_id, p.display_name
                           from space_member m
                           join principal p using (principal_id)
                           where m.space_id = %s and m.principal_id <> %s
                             and p.active and not p.is_service
                             and m.joined_epoch > %s
                           order by p.display_name, p.principal_id""",
                        (space_id, body.author, min_art_epoch),
                    ).fetchall()
                    hidden_from = [
                        {"principal_id": r["principal_id"], "display_name": r["display_name"] or r["principal_id"]}
                        for r in rows
                    ]
                    if hidden_from:
                        who_str = _format_people_names([p["display_name"] for p in hidden_from])
                        file_noun = "the file is" if len(unique_aids) == 1 else "an attached file is"
                        if decision["to"] == "agent":
                            attachment_notice = (
                                f"The agent can't open this here, because {file_noun} from before {who_str} joined."
                            )
                        else:
                            attachment_notice = (
                                f"{who_str} won't see this message, because {file_noun} from before they joined."
                            )
                return {**decision, "hidden_from": hidden_from, "attachment_notice": attachment_notice}
            return decision

    return router
