from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from typing import Any

from conclave_policy import viewer_permitted

from session_svc.approvals.policy_matching import expire_pending_approvals
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings
from session_svc.notifications.morning_brief.sections import _SECTIONS, MAX_LINES, Line, Reader
from session_svc.notifications.preferences import preferences, public_url, zone

log = logging.getLogger("conclave.brief")


def _gather(
    conn, principal_id: str, now: datetime, only: tuple[str, ...] | None
) -> tuple[Reader, list[tuple[str, str, list[Line]]], bool]:
    """Who reads, (section, title, lines), and whether a section failed and is missing."""
    expire_wall_crossings(conn, principal_id=principal_id)
    expire_pending_approvals(conn)
    pref = preferences(conn, principal_id)
    half_a_day_ago = now - timedelta(hours=12)
    last = next(
        (at for at in (pref["brief_last_sent_at"], pref["brief_prev_sent_at"]) if at and at < half_a_day_ago),
        None,
    )
    since = last if last and last > now - timedelta(days=4) else now - timedelta(days=1)
    reader = Reader(principal_id, viewer_permitted(conn, principal_id), now, since, zone(pref))
    sections, failed = [], False
    for name, (_, title, fn) in sorted(_SECTIONS.items(), key=lambda kv: kv[1][0]):
        if only is not None and name not in only:
            continue
        try:
            with conn.transaction():
                lines = fn(conn, reader)
        except Exception:
            log.exception("brief section %s failed", name)
            failed = True
            continue
        if lines:
            sections.append((name, title, lines))
    return reader, sections, failed


def brief_lines(
    conn, principal_id: str, *, only: tuple[str, ...]
) -> tuple[datetime, list[tuple[str, str, list[Line]]], bool]:
    """Since when, and (section, title, lines) of the sections in ``only``, and whether one is missing."""
    reader, sections, failed = _gather(conn, principal_id, datetime.now(UTC), only)
    return reader.since, sections, failed


def build_brief(conn, principal_id: str, *, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    reader, found, _ = _gather(conn, principal_id, now, None)
    sections = [
        {
            "id": name,
            "title": title,
            "total": len(lines),
            "lines": [
                {"text": x.text, "safe": x.safe or x.text, "link": x.link, "at": x.at}
                for x in lines[:MAX_LINES]
            ],
        }
        for name, title, lines in found
    ]
    local = now.astimezone(reader.tz)
    return {
        "date": local.date().isoformat(),
        "since": reader.since,
        "sections": sections,
        "headline": _headline(sections),
    }


def _headline(sections: list[dict]) -> str:
    if not sections:
        return "Nothing needs you this morning."
    words = {
        "waiting": ("approval waiting", "approvals waiting"),
        "alerts": ("alert", "alerts"),
        "mentions": ("unread mention", "unread mentions"),
        "finished": ("piece of finished work", "pieces of finished work"),
        "monitors": ("monitor that needs attention", "monitors that need attention"),
        "grids": ("data room with updates", "data rooms with updates"),
        "today": ("thing scheduled today", "things scheduled today"),
    }
    parts = []
    for s in sections:
        one, many = words.get(s["id"], (s["title"].lower(), s["title"].lower()))
        parts.append(f"{s['total']} {one if s['total'] == 1 else many}")
    return (", ".join(parts[:-1]) + " and " + parts[-1] if len(parts) > 1 else parts[0]) + "."


def outside_brief(conn, brief: dict, allow_body: bool) -> dict[str, Any]:
    """The brief as another app may show it: counts, and each line in its safe wording. ``allow_body`` changes nothing
    here, because a brief gathers from private rooms too."""
    return {
        "title": f"Your morning brief: {brief['headline']}",
        "body": "",
        "label": "Morning brief",
        "path": "/notifications/brief",
        "link": public_url("/notifications/brief"),
        "urgent": False,
        "kind": "brief",
        "source": {},
        "items": [
            {"title": x["safe"], "link": public_url(x["link"])} for s in brief["sections"] for x in s["lines"]
        ][:10],
        "sections": [
            {
                "title": s["title"],
                "items": [{"title": x["safe"], "link": public_url(x["link"])} for x in s["lines"]],
            }
            for s in brief["sections"]
        ],
    }
