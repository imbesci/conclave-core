"""Who wants to hear about what, where: a person's choices on top of the firm's rules for each channel."""

from __future__ import annotations

import os
from datetime import UTC, datetime, time, timedelta
from typing import Any
from zoneinfo import ZoneInfo

from . import mailer, webpush

OUTSIDE = ("push", "email", "slack", "teams")

# (id, name shown in settings, channels on by default)
CATEGORIES: list[tuple[str, str, set[str]]] = [
    ("approvals", "Approvals waiting for you", {"push", "slack", "teams"}),
    ("alerts", "Alerts", {"push", "slack", "teams"}),
    ("mentions", "Mentions", set()),
    ("replies", "Replies and comments", set()),
    ("finished", "Finished work", set()),
    ("decisions", "Decisions on your requests", set()),
    ("other", "Everything else", set()),
]
_DEFAULTS = {c: on for c, _, on in CATEGORIES}
CHAT_STALE_SECONDS = 300


def category_of(kind: str, severity: str) -> str:
    """Kinds from any feature land in one of the rows above, so a new feature needs no change here."""
    if severity == "alert":
        return "alerts"
    if kind == "approval.decided":
        return "decisions"
    if severity == "action":
        return "approvals"
    if kind == "mention" or kind.endswith(".mention"):
        return "mentions"
    if kind == "review" or kind.startswith(("reply", "comment", "review.", "citation.")):
        return "replies"
    if kind.startswith("task.") or kind.endswith((".finished", ".failed", ".done", ".ready")):
        return "finished"
    return "other"


def public_url(path: str = "") -> str:
    """An absolute link into the app, or '' when the firm hasn't set ``CONCLAVE_PUBLIC_URL``."""
    base = os.environ.get("CONCLAVE_PUBLIC_URL", "").strip().rstrip("/")
    if not base.startswith(("https://", "http://localhost", "http://127.0.0.1")):
        return ""
    return base + (path if path.startswith("/") and not path.startswith("//") else "/")


# What a person chose about notifications, out of their one row of `user_preference`. That row also holds how the app
# looks for them (see ``preferences_api``), which nothing here reads or writes. Use it as `select {PREF_COLUMNS} from
# user_preference up`.
PREF_COLUMNS = (
    "up.principal_id, up.notify_channels as channels, up.time_zone, up.quiet_enabled, up.quiet_start, up.quiet_end,"
    " up.urgent_in_quiet, up.brief_enabled, up.brief_time, up.brief_days, up.brief_channels, up.brief_when_empty,"
    " up.next_brief_at, up.brief_last_for_date, up.brief_last_sent_at, up.brief_prev_sent_at"
)


def preferences(conn, principal_id: str, *, for_update: bool = False) -> dict[str, Any]:
    """A person's notification choices. ``for_update`` makes their row first if there is none, and locks it."""
    if for_update:
        conn.execute("insert into user_preference (principal_id) values (%s) on conflict do nothing", (principal_id,))
    row = conn.execute(
        f"select {PREF_COLUMNS} from user_preference up where up.principal_id = %s" + (" for update" if for_update else ""),
        (principal_id,),
    ).fetchone()
    if row:
        return row
    return {
        "principal_id": principal_id, "channels": {}, "time_zone": "", "quiet_enabled": False,
        "quiet_start": time(19), "quiet_end": time(7), "urgent_in_quiet": False, "brief_enabled": False,
        "brief_time": time(8), "brief_days": [1, 2, 3, 4, 5], "brief_channels": [], "brief_when_empty": "short",
        "next_brief_at": None, "brief_last_for_date": None, "brief_last_sent_at": None, "brief_prev_sent_at": None,
    }


def wants(pref: dict, category: str, channel: str) -> bool:
    chosen = (pref["channels"].get(category) or {}).get(channel)
    return chosen if isinstance(chosen, bool) else channel in _DEFAULTS[category]


def firm_channels(conn) -> dict[str, dict]:
    """Per channel: is it set up on this installation, did the admin leave it on, and what may it carry."""
    rows = {
        r["channel"]: r
        for r in conn.execute(
            "select *, conn_seen_at > now() - make_interval(secs => %s) as fresh from notification_channel",
            (CHAT_STALE_SECONDS,),
        ).fetchall()
    }
    # What the chat adapter last reported for Slack and Teams, kept on the channel's row. Nothing until it has.
    chats = {
        ch: {
            "provider": ch, "workspace_id": r["workspace_id"], "workspace_name": r["workspace_name"],
            "bot_name": r["bot_name"], "state": r["conn_state"], "detail": r["conn_detail"],
            "seen_at": r["conn_seen_at"], "fresh": bool(r["fresh"]),
        }
        for ch, r in rows.items()
        if ch in ("slack", "teams") and r["conn_seen_at"] is not None
    }
    out = {}
    for ch in OUTSIDE:
        if ch == "push":
            ready = webpush.public_key() is not None
        elif ch == "email":
            ready = mailer.configured() and bool(public_url())
        else:
            ready = bool(ch in chats and chats[ch]["state"] == "ok" and chats[ch]["fresh"] and public_url())
        row = rows[ch]
        out[ch] = {
            "configured": ready, "enabled": row["enabled"], "allow_body": row["allow_body"],
            "allow_decisions": row["allow_decisions"], "usable": ready and row["enabled"], "chat": chats.get(ch),
        }
    return out


def reachable(conn, principal_id: str) -> dict[str, bool]:
    """Which channels have somewhere to send to for this person."""
    person = conn.execute("select * from principal where principal_id = %s", (principal_id,)).fetchone()
    linked = {
        r["provider"]
        for r in conn.execute(
            "select provider from chat_account where principal_id = %s and unlinked_at is null", (principal_id,)
        ).fetchall()
    }
    devices = conn.execute(
        "select 1 from push_subscription where principal_id = %s limit 1", (principal_id,)
    ).fetchone()
    return {
        "push": bool(devices), "email": bool(person and mailer.address_of(person)),
        "slack": "slack" in linked, "teams": "teams" in linked,
    }


def zone(pref: dict) -> ZoneInfo:
    try:
        return ZoneInfo(pref["time_zone"] or "UTC")
    except (KeyError, ValueError, OSError):
        return ZoneInfo("UTC")


def quiet_until(pref: dict, now: datetime) -> datetime | None:
    """When the person's quiet hours end, if ``now`` falls inside them. A window may cross midnight."""
    if not pref["quiet_enabled"] or pref["quiet_start"] == pref["quiet_end"]:
        return None
    tz = zone(pref)
    local = now.astimezone(tz)
    start, end, t = pref["quiet_start"], pref["quiet_end"], local.time()
    if start < end:
        if not start <= t < end:
            return None
        day = local.date()
    elif t >= start:
        day = local.date() + timedelta(days=1)
    elif t < end:
        day = local.date()
    else:
        return None
    return datetime.combine(day, end, tzinfo=tz).astimezone(UTC)


def next_brief(pref: dict, now: datetime, *, after: datetime | None = None) -> datetime | None:
    """The next chosen weekday and wall-clock time, as an instant. Clock changes move the instant, not the wall time."""
    if not pref["brief_enabled"] or not pref["brief_days"]:
        return None
    tz = zone(pref)
    day = now.astimezone(tz).date()
    for i in range(9):
        d = day + timedelta(days=i)
        if d.isoweekday() not in pref["brief_days"]:
            continue
        # fold=0 takes the first of a repeated hour; a skipped hour lands just after the change.
        at = datetime.combine(d, pref["brief_time"], tzinfo=tz).astimezone(UTC)
        if at > (after or now):
            return at
    return None
