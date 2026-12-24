"""Who a message or comment is addressed to: people in the room, or the agent.

This is the one place that decides whether something a person writes starts an agent. The browser shows the same choice
before sending, but the edge acts only on what ``decide_audience`` returns.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Literal

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted

CHAT_ROLES = ("lead", "analyst", "researcher", "reviewer")
_AGENT_WORDS = {"agent": "lead", "agents": "lead", "assistant": "lead", **{r: r for r in CHAT_ROLES}}
_CODE_RE = re.compile(r"```.*?(?:```|\Z)|`[^`\n]*`", re.DOTALL)
_BEFORE = r"(?<![\w.+@/-])@"
_AFTER = r"(?![\w@]|[.+@-]\w)"


def room_people(conn, space_id: str) -> list[dict]:
    """Active people in the room, never service accounts."""
    return conn.execute(
        """select p.principal_id, p.display_name from space_member m join principal p using (principal_id)
           where m.space_id = %s and p.active and not p.is_service order by p.principal_id""",
        (space_id,),
    ).fetchall()


def parse_mentions(text: str, people: Iterable[dict]) -> tuple[list[str], str | None]:
    """``(people mentioned, agent role called)`` in ``text``. Names inside code are ignored, and people win over roles."""
    names: dict[str, str] = {}
    for p in people:
        for name in (p["principal_id"], (p["display_name"] or "").strip()):
            if name:
                names.setdefault(name.lower(), p["principal_id"])
    words = sorted({*names, *_AGENT_WORDS}, key=len, reverse=True)
    pattern = re.compile(_BEFORE + "(" + "|".join(re.escape(w) for w in words) + ")" + _AFTER, re.IGNORECASE)
    found: dict[str, None] = {}
    role: str | None = None
    for m in pattern.finditer(_CODE_RE.sub(" ", text)):
        word = m[1].lower()
        if word in names:
            found[names[word]] = None
        elif role is None:
            role = _AGENT_WORDS[word]
    return list(found), role


def decide_audience(conn, space: dict, text: str, to: Literal["people", "agent"], role: str | None) -> dict:
    """Who a new message goes to. A personal space always asks the agent; in a room, calling the agent by name does."""
    mentions, called = parse_mentions(text, room_people(conn, space["space_id"]))
    if space["kind"] == "personal" or called:
        to = "agent"
    if to == "people":
        return {"to": "people", "role": None, "mentions": mentions}
    # The role picked in the box counts, unless it's just the default and the text names another one.
    return {"to": "agent", "role": called if called and role in (None, "lead") else role or "lead", "mentions": mentions}


def who_can_see(conn, space: dict, people: Iterable[str], *, epoch: int, label_ids: Iterable[int]) -> list[str]:
    """Those of ``people`` who are members, were there at ``epoch``, and can read ``label_ids``."""
    labels = list(label_ids)
    out = []
    for pid in people:
        member = conn.execute(
            "select joined_epoch from space_member where space_id = %s and principal_id = %s", (space["space_id"], pid)
        ).fetchone()
        if not member or (space["kind"] == "private" and epoch < member["joined_epoch"]):
            continue
        if label_set_readable(labels, viewer_permitted(conn, pid)):
            out.append(pid)
    return out
