"""Turns what happened (``events.py``) into notifications: mentions, replies, comments, approvals and finished work.

Features with their own idea of news (monitors, grids, reviews) call ``notify`` themselves. Everything here re-reads the
thing it is about and checks each person against its labels before telling them; ``notify`` checks room and epoch.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted

log = logging.getLogger("conclave.notifications")


MAX_DECIDERS = 200


KINDS = {
    "message.posted",
    "comment.created",
    "approval.requested",
    "approval.advanced",
    "approval.decided",
    "task.finished",
}


_ACTIONS = {
    "actions.email_send": "send an email",
    "store1.export": "export records",
    "docs.export": "export a document",
    "conclave.start_session": "start a private session",
    "conclave.copy_to_room": "copy something to another room",
    "conclave.create_grid": "set up a review grid",
    "conclave.post_to_room": "post to another room",
    "conclave.save_draft": "save a draft",
}


def action_words(tool: str) -> str:
    """What the agent wants to do, in plain words. Never an argument: those may be confidential."""
    if tool in _ACTIONS:
        return _ACTIONS[tool]
    name = tool.rpartition(".")[2].replace("_", " ").strip()
    return f"use “{name}”" if name else "take an action"


def principal_name(conn, principal_id: str) -> str:
    row = conn.execute(
        "select display_name from principal where principal_id = %s", (principal_id,)
    ).fetchone()
    return row["display_name"] if row else "Someone"


_name = principal_name


def _can_read(conn, people: Iterable[str], label_ids: Iterable[int]) -> list[str]:
    ids = list(label_ids)
    return [p for p in dict.fromkeys(people) if not ids or label_set_readable(ids, viewer_permitted(conn, p))]


def mentioned(text: str, people: list[dict]) -> list[str]:
    """Who ``@name`` or ``@id`` in ``text`` means. Where two names fit the same spot, the longer one wins."""
    if "@" not in text:
        return []
    low = text.lower()
    hits: dict[int, tuple[int, set[str]]] = {}
    for p in people:
        for target in {p["principal_id"], (p["display_name"] or "").strip()}:
            if not target or f"@{target.lower()}" not in low:
                continue
            for m in re.finditer(
                rf"(?<![\w.+@-])@{re.escape(target)}(?![\w@]|[.+@-]\w)", text, re.IGNORECASE
            ):
                size, who = hits.get(m.start(), (0, set()))
                if len(target) > size:
                    hits[m.start()] = (len(target), {p["principal_id"]})
                elif len(target) == size:
                    who.add(p["principal_id"])
    return sorted({pid for _, who in hits.values() for pid in who})
