"""Threads: replies under any message in any room.

A person can open or answer a thread only if they can see the message it hangs from, so somebody who joined a private
room later never learns that an older conversation exists, even when people keep replying to it.
"""

from __future__ import annotations

from typing import Any, Literal

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import who_cannot_read
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .epochs import epoch_info
from .mentions import CHAT_ROLES, decide_audience
from .viewer_access import room_scope, visible_artifact, visible_thread

MAX_NAMED = 100  # people named one by one; the notice says how many there are in all


class AddressIn(BaseModel):
    author: str = Field(min_length=1, max_length=120)
    text: str = Field(default="", max_length=16_500)
    to: Literal["people", "agent"] = "people"
    role: str | None = Field(default=None, max_length=40)
    thread_root_id: str | None = Field(default=None, max_length=120)
    artifact_ids: list[str] = Field(default_factory=list, max_length=50)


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
    conn,
    space_id: str,
    rows: list[dict],
    *,
    min_epoch: int,
    readable: list[int],
    viewer: str | None = None,
    compute_counts: bool = False,
) -> list[dict]:
    """Give each message with replies its reply count, last reply (who and when), participants, and viewer's read position."""
    roots = [r["message_id"] for r in rows] if compute_counts else [r["message_id"] for r in rows if r.get("reply_count")]
    if not roots:
        return rows
    found = {
        r["thread_root_id"]: r
        for r in conn.execute(
            """
            select r.thread_root_id,
                   count(*)::int as reply_count,
                   max(r.created_at) as last_reply_at,
                   (array_agg(r.author order by r.created_at desc))[1] as last_reply_by,
                   array_agg(distinct r.author) as reply_authors
            from message r
            where r.space_id = %s and r.thread_root_id = any(%s) and r.epoch >= %s and r.label_ids <@ %s::int[]
            group by r.thread_root_id
            """,
            (space_id, roots, min_epoch, readable),
        ).fetchall()
    }
    replied_roots = list(found.keys())
    read_at: dict[str, Any] = {}
    if viewer and replied_roots:
        read_at = {
            r["thread_root_id"]: r["last_read_at"]
            for r in conn.execute(
                """select thread_root_id, last_read_at from thread_read
                   where principal_id = %s and space_id = %s and thread_root_id = any(%s)""",
                (viewer, space_id, replied_roots),
            ).fetchall()
        }
    for row in rows:
        if s := found.get(row["message_id"]):
            if compute_counts:
                row["reply_count"] = int(s["reply_count"])
            row["last_reply_at"], row["last_reply_by"] = s["last_reply_at"], s["last_reply_by"]
            row["reply_authors"] = s["reply_authors"][:6]
            if viewer:
                row["thread_read_at"] = read_at.get(row["message_id"])
    return rows


def _room_other_members(conn, space_id: str, author: str) -> list[dict[str, Any]]:
    """Active non-service current members (besides ``author``) in ``space_id``."""
    rows = conn.execute(
        """select p.principal_id, p.display_name, m.joined_epoch
           from space_member m
           join principal p using (principal_id)
           where m.space_id = %s and m.principal_id <> %s
             and p.active and not p.is_service
           order by p.display_name, p.principal_id""",
        (space_id, author),
    ).fetchall()
    return [
        {
            "principal_id": r["principal_id"],
            "display_name": r["display_name"] or r["principal_id"],
            "joined_epoch": int(r["joined_epoch"]),
        }
        for r in rows
    ]


def _public_people(rows: list[dict[str, Any]]) -> list[dict[str, str]]:
    seen: set[str] = set()
    out: list[dict[str, str]] = []
    for r in rows:
        pid = r["principal_id"]
        if pid in seen:
            continue
        seen.add(pid)
        out.append({"principal_id": pid, "display_name": r["display_name"]})
    out.sort(key=lambda p: (p["display_name"], p["principal_id"]))
    return out


def build_threads_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/spaces/{space_id}/address")
    def address(space_id: str, body: AddressIn, _=EdgeOrCoreCaller) -> dict:
        """Decide, before anything is sent, whether a message goes to the people in a room or starts the agent.

        When replying in a thread or attaching files that some current room members cannot see (because they
        joined a private room later or lack the thread root's or file's labels), warns the sender who won't
        see the message or what the agent can't read (without disclosing anything to those who can't read it,
        and without naming any group or label).
        """
        if "\x00" in body.text or any("\x00" in aid for aid in body.artifact_ids):
            raise HTTPException(400, "NUL bytes are not permitted in text fields")
        with db.tx() as conn:
            space, _min_epoch, _mine = room_scope(conn, space_id, body.author)
            if body.role is not None and body.role not in CHAT_ROLES:
                raise HTTPException(400, "unknown agent role")
            root = require_thread(conn, space, body.thread_root_id, body.author) if body.thread_root_id else None
            unique_aids = list(dict.fromkeys(body.artifact_ids))
            min_art_epoch: int | None = None
            file_labels_set: set[int] = set()
            for aid in unique_aids:
                art, _art_space, _art_mine = visible_artifact(conn, aid, body.author, space_id=space_id)
                art_ep = int(art["epoch"])
                min_art_epoch = art_ep if min_art_epoch is None else min(min_art_epoch, art_ep)
                file_labels_set.update(int(x) for x in (art.get("label_ids") or []))

            decision = decide_audience(conn, space, body.text, body.to, body.role)
            if not unique_aids and root is None:
                return decision

            hidden_from: list[dict[str, str]] = []
            attachment_notice = ""
            if space["kind"] != "personal":
                is_private = space["kind"] == "private"
                current_epoch = int(space["current_epoch"])
                ep_info = epoch_info(conn, space_id, current_epoch)
                cur_permitted = set(ep_info["permitted_label_ids"]) if ep_info else set()
                others = _room_other_members(conn, space_id, body.author)

                thread_epoch = int(root["epoch"]) if root is not None else None
                thread_labels = sorted(set(root.get("label_ids") or [])) if root is not None else []
                file_labels = sorted(file_labels_set)

                everyone = [m["principal_id"] for m in others]
                cannot_read_thread = who_cannot_read(conn, everyone, thread_labels)
                cannot_read_files = who_cannot_read(conn, everyone, file_labels)

                thread_prejoin = is_private and thread_epoch is not None and thread_epoch < current_epoch
                file_prejoin = is_private and min_art_epoch is not None and min_art_epoch < current_epoch
                thread_agent_label_blocked = bool(thread_labels) and not label_set_readable(
                    thread_labels, cur_permitted
                )
                file_agent_label_blocked = bool(file_labels) and not label_set_readable(
                    file_labels, cur_permitted
                )

                thread_epoch_hidden = [
                    m for m in others if thread_prejoin and thread_epoch is not None and m["joined_epoch"] > thread_epoch
                ]
                file_epoch_hidden = [
                    m for m in others if file_prejoin and min_art_epoch is not None and m["joined_epoch"] > min_art_epoch
                ]
                thread_label_hidden = [m for m in others if m["principal_id"] in cannot_read_thread]
                file_label_hidden = [m for m in others if m["principal_id"] in cannot_read_files]

                thread_hidden = _public_people([*thread_epoch_hidden, *thread_label_hidden])
                file_hidden = _public_people([*file_epoch_hidden, *file_label_hidden])
                hidden_from = _public_people([*thread_hidden, *file_hidden])

                file_noun_is = "the file is" if len(unique_aids) == 1 else "an attached file is"
                file_noun = "the file" if len(unique_aids) == 1 else "an attached file"

                has_label_restriction = bool(
                    thread_label_hidden
                    or file_label_hidden
                    or thread_agent_label_blocked
                    or file_agent_label_blocked
                )

                if decision["to"] == "agent":
                    t_blocked = thread_prejoin or thread_agent_label_blocked
                    f_blocked = file_prejoin or file_agent_label_blocked
                    if not has_label_restriction:
                        if thread_hidden and file_hidden:
                            if [p["principal_id"] for p in thread_hidden] == [p["principal_id"] for p in file_hidden]:
                                who_str = _format_people_names([p["display_name"] for p in hidden_from])
                                attachment_notice = (
                                    f"The agent can't read the start of this thread or open {file_noun}, "
                                    f"because they're from before {who_str} joined. Include what it needs in your question."
                                )
                            else:
                                t_who = _format_people_names([p["display_name"] for p in thread_hidden])
                                f_who = _format_people_names([p["display_name"] for p in file_hidden])
                                attachment_notice = (
                                    f"The agent can't read the start of this thread, because it's from before {t_who} joined, "
                                    f"and can't open {file_noun}, because it's from before {f_who} joined. "
                                    "Include what it needs in your question."
                                )
                        elif thread_hidden:
                            who_str = _format_people_names([p["display_name"] for p in thread_hidden])
                            attachment_notice = (
                                f"The agent can't read the start of this thread, because it's from before {who_str} joined. "
                                "Include what it needs in your question."
                            )
                        elif file_hidden:
                            who_str = _format_people_names([p["display_name"] for p in file_hidden])
                            attachment_notice = (
                                f"The agent can't open this here, because {file_noun_is} from before {who_str} joined."
                            )
                        elif thread_prejoin:
                            attachment_notice = (
                                "The agent can't read the start of this thread, because room membership changed after it started. "
                                "Include what it needs in your question."
                            )
                    elif t_blocked and f_blocked:
                        attachment_notice = (
                            f"The agent can't read the start of this thread or open {file_noun}, "
                            "because not everyone in this room has access to them. Include what it needs in your question."
                        )
                    elif t_blocked:
                        attachment_notice = (
                            "The agent can't read the start of this thread, because not everyone in this room has access "
                            "to what it's based on. Include what it needs in your question."
                        )
                    elif f_blocked:
                        attachment_notice = (
                            f"The agent can't open {file_noun} here, because not everyone in this room has access to it."
                        )
                else:
                    if not has_label_restriction:
                        if thread_hidden and file_hidden:
                            if [p["principal_id"] for p in thread_hidden] == [p["principal_id"] for p in file_hidden]:
                                who_str = _format_people_names([p["display_name"] for p in hidden_from])
                                attachment_notice = (
                                    f"{who_str} won't see this reply, because this thread and {file_noun} are from before they joined."
                                )
                            elif min_art_epoch is not None and thread_epoch is not None and min_art_epoch < thread_epoch:
                                who_str = _format_people_names([p["display_name"] for p in file_hidden])
                                attachment_notice = (
                                    f"{who_str} won't see this reply, because {file_noun_is} from before they joined."
                                )
                            else:
                                who_str = _format_people_names([p["display_name"] for p in thread_hidden])
                                attachment_notice = (
                                    f"{who_str} won't see this reply, because this thread started before they joined."
                                )
                        elif thread_hidden:
                            who_str = _format_people_names([p["display_name"] for p in thread_hidden])
                            attachment_notice = (
                                f"{who_str} won't see this reply, because this thread started before they joined."
                            )
                        elif file_hidden:
                            who_str = _format_people_names([p["display_name"] for p in file_hidden])
                            attachment_notice = (
                                f"{who_str} won't see this message, because {file_noun_is} from before they joined."
                            )
                    elif hidden_from:
                        who_str = _format_people_names([p["display_name"] for p in hidden_from])
                        reply_word = "reply" if root is not None else "message"
                        if thread_hidden and file_hidden:
                            attachment_notice = (
                                f"{who_str} won't see this {reply_word}, because they don't have access to this thread or {file_noun}."
                            )
                        elif thread_hidden:
                            attachment_notice = (
                                f"{who_str} won't see this {reply_word}, because they don't have access to what this thread is based on."
                            )
                        elif file_hidden:
                            attachment_notice = (
                                f"{who_str} won't see this {reply_word}, because they don't have access to {file_noun}."
                            )

            return {
                **decision,
                "hidden_from": hidden_from[:MAX_NAMED],
                "hidden_count": len(hidden_from),
                "attachment_notice": attachment_notice,
            }

    return router
