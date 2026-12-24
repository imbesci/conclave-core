"""Tell people things. Every feature calls ``notify``; the notifications API owns reading, preferences and channels."""

from __future__ import annotations

import json
from collections.abc import Iterable
from typing import Any, Literal

from conclave_policy import viewer_permitted
from conclave_service import new_id

from .live import hub

Severity = Literal["info", "action", "alert"]


def user_channel(principal_id: str) -> str:
    """The live channel for one person, next to the per-space ones."""
    return f"user:{principal_id}"


def notify(
    conn,
    recipients: Iterable[str],
    *,
    kind: str,
    title: str,
    body: str = "",
    link: str = "",
    severity: Severity = "info",
    space_id: str | None = None,
    epoch: int | None = None,
    label_ids: Iterable[int] = (),
    source: dict[str, Any] | None = None,
    dedupe_key: str | None = None,
) -> list[str]:
    """Write one notification per person who may see it. Returns the people notified.

    Inactive people and service accounts are skipped, and so is anyone outside the space or, in a private room, anyone
    who joined after ``epoch``. ``title`` must be safe for any member of the space to read. ``body`` may quote content:
    it is kept only for people who can read every label in ``label_ids``. Readers must be checked again on display.
    """
    labels = sorted(set(label_ids))
    told: list[str] = []
    for pid in dict.fromkeys(recipients):
        person = conn.execute(
            "select active, is_service from principal where principal_id = %s", (pid,)
        ).fetchone()
        if not person or not person["active"] or person["is_service"]:
            continue
        if space_id:
            member = conn.execute(
                """select m.joined_epoch, s.kind from space_member m join space s using (space_id)
                   where m.space_id = %s and m.principal_id = %s""",
                (space_id, pid),
            ).fetchone()
            if not member or (member["kind"] == "private" and epoch is not None and epoch < member["joined_epoch"]):
                continue
        readable = not labels or set(labels) <= viewer_permitted(conn, pid)
        row = conn.execute(
            """insert into notification
                 (notification_id, principal_id, kind, severity, title, body, link, space_id, epoch, label_ids, source, dedupe_key)
               values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
               on conflict (principal_id, dedupe_key) where dedupe_key is not null do nothing
               returning notification_id""",
            (
                new_id("ntf"),
                pid,
                kind,
                severity,
                title[:300],
                body[:2000] if readable else "",
                link,
                space_id,
                epoch,
                labels,
                json.dumps(source or {}, default=str),
                dedupe_key,
            ),
        ).fetchone()
        if row:
            told.append(pid)
            hub.publish_space_event(user_channel(pid), "notification", conn=conn)
    return told
