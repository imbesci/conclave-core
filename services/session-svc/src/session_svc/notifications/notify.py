"""Tell people things. Every feature calls ``notify``; the notifications API owns reading, preferences and channels."""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Literal

from conclave_policy import viewer_permitted
from conclave_service import new_id

from session_svc.live.hub.live_hub import hub

Severity = Literal["info", "action", "alert"]

GROUP_HOURS = 6
GROUP_ITEMS = 50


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
    safe_title: str = "",
    group_key: str | None = None,
    group_title: str = "",
) -> list[str]:
    """Write one notification per person who may see it. Returns the people notified.

    See ``_tell`` for who is skipped and how bursts are gathered.
    """
    return list(
        _tell(
            conn,
            recipients,
            kind=kind,
            title=title,
            body=body,
            link=link,
            severity=severity,
            space_id=space_id,
            epoch=epoch,
            label_ids=label_ids,
            source=source,
            dedupe_key=dedupe_key,
            safe_title=safe_title,
            group_key=group_key,
            group_title=group_title,
        )
    )


def notify_one(conn, principal_id: str, *, dedupe_key: str | None = None, **what: Any) -> str | None:
    """``notify`` for one person, giving the id of their notification, for something that hangs on it (the deliveries
    of a morning brief). With a ``dedupe_key`` that was used before, that is the notification already there. ``None``
    when they were not told."""
    told = _tell(conn, [principal_id], dedupe_key=dedupe_key, **what)
    if principal_id in told or not dedupe_key:
        return told.get(principal_id)
    row = conn.execute(
        "select notification_id from notification where principal_id = %s and dedupe_key = %s",
        (principal_id, dedupe_key),
    ).fetchone()
    return row["notification_id"] if row else None


@dataclass(frozen=True)
class _Notice:
    kind: str
    title: str
    body: str
    link: str
    severity: Severity
    space_id: str | None
    epoch: int | None
    labels: list[int]
    source: dict[str, Any] | None
    dedupe_key: str | None
    safe_title: str
    group_key: str | None
    group_title: str


def _tell_one(conn, pid: str, notice: _Notice) -> str | None:
    person = conn.execute(
        "select active, is_service from principal where principal_id = %s", (pid,)
    ).fetchone()
    if not person or not person["active"] or person["is_service"]:
        return None
    if notice.space_id:
        from session_svc.governance.compliance.wall_crossings import expire_wall_crossings

        expire_wall_crossings(conn, space_id=notice.space_id, principal_id=pid)
        member = conn.execute(
            """select m.joined_epoch, s.kind from space_member m join space s using (space_id)
               where m.space_id = %s and m.principal_id = %s""",
            (notice.space_id, pid),
        ).fetchone()
        if not member or (
            member["kind"] == "private" and notice.epoch is not None and notice.epoch < member["joined_epoch"]
        ):
            return None
    readable = not notice.labels or set(notice.labels) <= viewer_permitted(conn, pid)
    if not readable:
        return None
    kept_body = notice.body[:2000] if readable else ""
    grown = (
        _add_to_group(
            conn,
            pid,
            notice.group_key,
            notice.group_title,
            title=notice.title,
            safe_title=notice.safe_title,
            body=kept_body,
            link=notice.link,
            epoch=notice.epoch,
            labels=notice.labels,
            source=notice.source or {},
            dedupe_key=notice.dedupe_key,
        )
        if notice.group_key and notice.severity != "alert"
        else None
    )
    if grown:
        hub.publish_space_event(user_channel(pid), "notification", conn=conn)
        return grown
    row = conn.execute(
        """insert into notification
             (notification_id, principal_id, kind, severity, title, safe_title, body, link, space_id, epoch,
              label_ids, source, dedupe_key, group_key)
           values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
           on conflict (principal_id, dedupe_key) where dedupe_key is not null do nothing
           returning notification_id""",
        (
            new_id("ntf"),
            pid,
            notice.kind,
            notice.severity,
            notice.title[:300],
            notice.safe_title[:300],
            kept_body,
            notice.link,
            notice.space_id,
            notice.epoch,
            notice.labels,
            json.dumps(notice.source or {}, default=str),
            notice.dedupe_key,
            notice.group_key,
        ),
    ).fetchone()
    if not row:
        return None
    hub.publish_space_event(user_channel(pid), "notification", conn=conn)
    return row["notification_id"]


def _tell(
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
    safe_title: str = "",
    group_key: str | None = None,
    group_title: str = "",
) -> dict[str, str]:
    """Write one notification per person who may see it. Returns the people notified, each with their notification.

    Inactive people and service accounts are skipped, and so is anyone outside the space, anyone in a private room who
    joined after ``epoch``, or anyone who cannot read every label in ``label_ids``. Readers are checked again on display
    and right before external delivery.

    To name something that should not leave the app when message bodies are off (a labelled file or room item), put the
    full text in ``title`` and give a ``safe_title`` without it so email, push and Teams get the safe one.

    To gather a burst into one line, give a ``group_key`` and a ``group_title`` with ``{n}``, e.g. "{n} new comments on
    Q4 memo". While the person hasn't read it, later ones add to the count instead of adding a row.
    """
    notice = _Notice(
        kind=kind,
        title=title,
        body=body,
        link=link,
        severity=severity,
        space_id=space_id,
        epoch=epoch,
        labels=sorted(set(label_ids)),
        source=source,
        dedupe_key=dedupe_key,
        safe_title=safe_title,
        group_key=group_key,
        group_title=group_title,
    )
    told: dict[str, str] = {}
    for pid in dict.fromkeys(recipients):
        if notification_id := _tell_one(conn, pid, notice):
            told[pid] = notification_id
    return told


def _add_to_group(
    conn,
    pid: str,
    group_key: str,
    group_title: str,
    *,
    title: str,
    safe_title: str,
    body: str,
    link: str,
    epoch: int | None,
    labels: list[int],
    source: dict[str, Any],
    dedupe_key: str | None,
) -> str | None:
    """Count one more thing on the person's unread notification for this group while it hasn't been fanned out yet, and
    say which notification that is. None when there is none to add to, so grouping folds bursts before delivery without
    swallowing later news."""
    row = conn.execute(
        """select notification_id, group_count, label_ids, source, dedupe_key from notification
           where principal_id = %s and group_key = %s and read_at is null and cleared_at is null and settled = ''
             and fanned_out_at is null and created_at > now() - make_interval(hours => %s)
           order by created_at desc limit 1 for update""",
        (pid, group_key, GROUP_HOURS),
    ).fetchone()
    if not row:
        return None
    seen = list(row["source"].get("grouped") or [])
    if dedupe_key and (dedupe_key == row["dedupe_key"] or dedupe_key in seen):
        return row["notification_id"]
    n = row["group_count"] + 1
    merged = {
        **row["source"],
        **source,
        "grouped": (seen + ([dedupe_key] if dedupe_key else []))[-GROUP_ITEMS:],
    }
    conn.execute(
        """update notification set group_count = %s, title = %s, safe_title = %s, body = %s, link = %s, label_ids = %s,
                  source = %s, epoch = least(epoch, %s), updated_at = now() where notification_id = %s""",
        (
            n,
            (group_title.replace("{n}", str(n)) or title)[:300],
            safe_title[:300],
            body,
            link,
            sorted(set(row["label_ids"]) | set(labels)),
            json.dumps(merged, default=str),
            epoch,
            row["notification_id"],
        ),
    )
    return row["notification_id"]
