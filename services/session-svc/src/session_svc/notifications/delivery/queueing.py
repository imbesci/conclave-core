"""Everything that leaves the app: which channels a notification goes to, when, and sending it once.

A row in ``notification_delivery`` is one send of one thing to one address. Replicas claim rows with ``for update skip
locked`` and a lease, send outside the transaction, and record the result against the attempt they claimed. Push and
email are sent from here, and so are rooms' channel webhooks; other Teams rows are claimed by the chat adapter through ``teams.chat``. What may leave is
decided at claim time, right before sending: the person's access, the firm's channel rules, and whether they have
already read it in the app.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta

from conclave_service import new_id

from session_svc.automation.jobs import periodic
from session_svc.live.hub.live_hub import hub
from session_svc.notifications.preferences import (
    CATEGORIES,
    OUTSIDE,
    category_of,
    firm_channels,
    preferences,
    quiet_until,
    reachable,
    wants,
)

log = logging.getLogger("conclave.notifications")


LEASE_SECONDS = 90


MAX_ATTEMPTS = 6


STALE_HOURS = 24


WATCHING_GRACE = 45


EMAIL_GATHER = 120


GATHER_AT = 4


_NAMES = {c: name for c, name, _ in CATEGORIES}


@periodic("notification-fanout", seconds=1)
def fan_out(conn) -> int:
    from session_svc.features.evaluation import is_feature_enabled, is_firm_feature_enabled

    if not is_firm_feature_enabled(conn, "external_notifications"):
        return 0
    rows = conn.execute(
        """select *, extract(epoch from now() - created_at) as age from notification
           where fanned_out_at is null order by created_at limit 200 for update skip locked"""
    ).fetchall()
    if not rows:
        return 0
    firm = firm_channels(conn)
    made = 0
    for n in rows:
        pid = n["principal_id"]
        watching = n["space_id"] and any(v["principal_id"] == pid for v in hub.active_presence(n["space_id"]))
        if watching and n["age"] < WATCHING_GRACE and n["read_at"] is None:
            continue
        conn.execute(
            "update notification set fanned_out_at = now() where notification_id = %s",
            (n["notification_id"],),
        )
        if n["read_at"] or n["cleared_at"] or n["age"] > STALE_HOURS * 3600 or n["kind"] == "brief":
            continue
        if not is_feature_enabled(conn, "external_notifications", pid, space_id=n.get("space_id")):
            continue
        pref, reach = preferences(conn, pid), reachable(conn, pid)
        for ch in OUTSIDE:
            if ch == "teams" and not is_feature_enabled(
                conn, "microsoft_teams", pid, space_id=n.get("space_id")
            ):
                continue
            if firm[ch]["usable"] and reach[ch] and _chosen(conn, n, pref, ch):
                made += _queue(conn, n, ch, _not_before(n, pref, ch))
    return made


def _chosen(conn, n: dict, pref: dict, channel: str) -> bool:
    if (n["source"].get("chat") or {}).get("provider") == channel:
        return True
    category = category_of(n["kind"], n["severity"])
    if not wants(pref, category, channel):
        return False
    if category in ("replies", "other") and n["space_id"]:
        muted = conn.execute(
            "select muted from space_read where principal_id = %s and space_id = %s",
            (n["principal_id"], n["space_id"]),
        ).fetchone()
        return not (muted and muted["muted"])
    return True


def _not_before(n: dict, pref: dict, channel: str) -> datetime:
    now = datetime.now(UTC)
    if (n["source"].get("chat") or {}).get("provider") == channel:
        return now
    urgent = n["severity"] == "alert"
    if not (urgent and pref["urgent_in_quiet"]):
        end = quiet_until(pref, now)
        if end:
            return end
    return now + timedelta(seconds=EMAIL_GATHER) if channel == "email" and n["severity"] == "info" else now


def _queue(conn, n: dict, channel: str, at: datetime) -> int:
    targets = [""]
    if channel == "push":
        targets = [
            r["subscription_id"]
            for r in conn.execute(
                "select subscription_id from push_subscription where principal_id = %s", (n["principal_id"],)
            ).fetchall()
        ]
    for target in targets:
        conn.execute(
            """insert into notification_delivery
                 (delivery_id, kind, channel, principal_id, notification_id, target, next_attempt_at)
               values (%s, 'notification', %s, %s, %s, %s, %s) on conflict do nothing""",
            (new_id("ndl"), channel, n["principal_id"], n["notification_id"], target, at),
        )
    return len(targets)


def queue_brief(conn, notification_id: str, principal_id: str, channels: list[str]) -> None:
    """Send a morning brief to the channels its reader chose. ``notification_id`` is the brief's own notification:
    ``fan_out`` leaves that one alone, so these are its only deliveries."""
    from session_svc.features.evaluation import is_feature_enabled

    if not is_feature_enabled(conn, "external_notifications", principal_id):
        return
    firm, reach = firm_channels(conn), reachable(conn, principal_id)
    for ch in channels:
        if ch == "teams" and not is_feature_enabled(conn, "microsoft_teams", principal_id):
            continue
        if ch not in firm or not firm[ch]["usable"] or not reach[ch]:
            continue
        targets = [""]
        if ch == "push":
            targets = [
                r["subscription_id"]
                for r in conn.execute(
                    "select subscription_id from push_subscription where principal_id = %s", (principal_id,)
                ).fetchall()
            ]
        for target in targets:
            conn.execute(
                """insert into notification_delivery (delivery_id, kind, channel, principal_id, notification_id, target)
                   values (%s, 'brief', %s, %s, %s, %s) on conflict do nothing""",
                (new_id("ndl"), ch, principal_id, notification_id, target),
            )
