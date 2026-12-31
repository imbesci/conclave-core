from __future__ import annotations

import hashlib
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

from session_svc.notifications import mailer
from session_svc.notifications.delivery.queueing import _NAMES, GATHER_AT, LEASE_SECONDS, STALE_HOURS, _chosen
from session_svc.notifications.delivery.visibility import visible
from session_svc.notifications.preferences import category_of, public_url


def _skip_reason(conn, n: dict | None, pref: dict, ch: str) -> str | None:
    """Why a notification should not be delivered now, or ``None`` if it may go out."""
    if not n or n["read_at"] or n["cleared_at"]:
        return "read"
    if n["created_at"] < datetime.now(UTC) - timedelta(hours=STALE_HOURS * 2):
        return "too old"
    if not _chosen(conn, n, pref, ch):
        return "not wanted"
    if not visible(conn, n):
        return "no access"
    return None


def safe_outside_title(conn, n: dict) -> str:
    """Title allowed to leave the app when message bodies are off: never exposes a personal workspace's auto-title."""
    raw = str(n.get("safe_title") or n.get("title") or "")
    space_id = n.get("space_id")
    if space_id and raw:
        s = conn.execute("select kind, name from space where space_id = %s", (space_id,)).fetchone()
        if s and s["kind"] == "personal" and s["name"] and s["name"] in raw:
            name = s["name"]
            for needle in (f" in {name}", f" ({name})", f": {name}"):
                if needle in raw:
                    raw = raw.replace(needle, "")
            if name in raw:
                raw = raw.replace(name, "your workspace")
    return raw.strip() or "New Conclave notification"


def _restricted(conn, label_ids: list[int]) -> bool:
    """Any label that asks something of its reader. A label we can't find counts as one."""
    if not label_ids:
        return False
    rows = conn.execute(
        "select all_of, any_of, none_of from label where label_id = any(%s)", (label_ids,)
    ).fetchall()
    return len(rows) != len(set(label_ids)) or any(
        x["all_of"] or x["any_of"] or x.get("none_of") for x in rows
    )


def body_may_leave(conn, space_id: str | None, label_ids: list[int], allow_body: bool) -> bool:
    if not allow_body or _restricted(conn, label_ids):
        return False
    if not space_id:
        return True
    s = conn.execute("select kind from space where space_id = %s", (space_id,)).fetchone()
    return bool(s and s["kind"] == "division")


def outside_message(conn, n: dict, allow_body: bool) -> dict[str, Any]:
    full = body_may_leave(conn, n["space_id"], n["label_ids"], allow_body)
    if full and isinstance(n.get("source"), dict) and n["source"].get("message_id"):
        from session_svc.verification.send_gate.provenance import message_egress_block

        msg = conn.execute(
            "select * from message where message_id = %s", (n["source"]["message_id"],)
        ).fetchone()
        if msg and message_egress_block(conn, msg):
            full = False
    return {
        "title": n["title"] if full else safe_outside_title(conn, n),
        "body": n["body"][:600] if full else "",
        "label": _NAMES[category_of(n["kind"], n["severity"])],
        "path": n["link"] or "/notifications",
        "link": public_url(n["link"] or "/notifications"),
        "urgent": n["severity"] == "alert",
        "kind": n["kind"],
        "source": n["source"],
        "items": [],
    }


def _gather(conn, r: dict, pref: dict, gathered: set[str]) -> dict | None:
    """After quiet hours or a busy minute, send one "12 new notifications" instead of twelve messages.

    Alerts, chat replies, and pending approvals are never folded (approvals keep their buttons). Every candidate
    sibling goes through the same staleness, preference, and visibility checks as the lead, and siblings stay leased
    under ``gathered_into`` until the send actually succeeds so failures or crashes never drop them.
    """
    rows = conn.execute(
        """select d.delivery_id, n.* from notification_delivery d join notification n using (notification_id)
           where d.principal_id = %s and d.channel = %s and d.target = %s and d.status = 'queued'
             and d.gathered_into is null and d.kind = 'notification' and d.next_attempt_at <= now()
             and n.read_at is null and n.cleared_at is null and n.severity <> 'alert'
             and n.kind <> 'approval.waiting' and not n.source ? 'chat'
           order by n.created_at desc limit 200 for update of d skip locked""",
        (r["principal_id"], r["channel"], r["target"]),
    ).fetchall()
    if len(rows) < GATHER_AT:
        return None
    shown: list[dict] = []
    for row in rows:
        reason = _skip_reason(conn, row, pref, r["channel"])
        if reason is not None:
            if row["delivery_id"] != r["delivery_id"]:
                conn.execute(
                    "update notification_delivery set status = 'skipped', error = %s where delivery_id = %s",
                    (reason, row["delivery_id"]),
                )
                gathered.add(row["delivery_id"])
            continue
        shown.append(row)
    shown_ids = {x["delivery_id"] for x in shown}
    if len(shown) < GATHER_AT or r["delivery_id"] not in shown_ids:
        return None
    siblings = [x["delivery_id"] for x in shown if x["delivery_id"] != r["delivery_id"]]
    conn.execute(
        """update notification_delivery
           set status = 'sending', gathered_into = %s,
               lease_until = now() + make_interval(secs => %s), error = ''
           where delivery_id = any(%s)""",
        (r["delivery_id"], LEASE_SECONDS, siblings),
    )
    gathered.update(siblings)
    return {
        "title": f"{len(shown)} new notifications",
        "body": "",
        "label": "",
        "path": "/notifications",
        "link": public_url("/notifications"),
        "urgent": False,
        "kind": "summary",
        "source": {},
        "items": [
            {"title": safe_outside_title(conn, n), "link": public_url(n["link"] or "/notifications")}
            for n in shown[:8]
        ],
    }


def _address(conn, person: dict, r: dict) -> dict[str, Any]:
    if r["channel"] == "push":
        return (
            conn.execute(
                "select endpoint, p256dh, auth from push_subscription where subscription_id = %s",
                (r["target"],),
            ).fetchone()
            or {}
        )
    if r["channel"] == "email":
        what = "brief" if r["kind"] == "brief" else "email"
        return {
            "email": mailer.address_of(person),
            "unsubscribe": unsubscribe_link(conn, person["principal_id"], what),
        }
    return {}


def unsubscribe_link(conn, principal_id: str, what: str) -> str:
    token = secrets.token_urlsafe(32)
    conn.execute(
        """insert into ephemeral_token (kind, token_key, principal_id, payload, expires_at)
           values ('notify_unsubscribe', %s, %s, jsonb_build_object('what', %s::text), now() + interval '90 days')""",
        (hashlib.sha256(token.encode()).hexdigest(), principal_id, what),
    )
    return public_url(f"/api/notifications/unsubscribe?t={token}")
