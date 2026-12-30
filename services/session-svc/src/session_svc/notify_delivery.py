"""Everything that leaves the app: which channels a notification goes to, when, and sending it once.

A row in ``notification_delivery`` is one send of one thing to one address. Replicas claim rows with ``for update skip
locked`` and a lease, send outside the transaction, and record the result against the attempt they claimed. Push and
email are sent from here, and so are rooms' channel webhooks; other Teams rows are claimed by the chat adapter through ``chat_api``. What may leave is
decided at claim time, right before sending: the person's access, the firm's channel rules, and whether they have
already read it in the app.
"""

from __future__ import annotations

import hashlib
import logging
import secrets
import smtplib
import threading
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from html import escape
from typing import Any

from conclave_db import Database, after_commit
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import new_id

from . import mailer, webpush
from .config_common import latest_platform_config
from .jobs import periodic
from .live import hub
from .notify_prefs import (
    CATEGORIES,
    OUTSIDE,
    category_of,
    firm_channels,
    preferences,
    public_url,
    quiet_until,
    reachable,
    wants,
)

log = logging.getLogger("conclave.notifications")

LEASE_SECONDS = 90
MAX_ATTEMPTS = 6
STALE_HOURS = 24
WATCHING_GRACE = 45  # seconds to let somebody who has the room open read it there first
EMAIL_GATHER = 120  # seconds a non-urgent email waits, so a burst becomes one mail and a quick read cancels it
GATHER_AT = 4  # this many due at once for one person and channel become a single message
_NAMES = {c: name for c, name, _ in CATEGORIES}


# ---------------------------------------------------------------------------------------------- who, where, when
@periodic("notification-fanout", seconds=1)
def fan_out(conn) -> int:
    from .features import is_feature_enabled, is_firm_feature_enabled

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
        conn.execute("update notification set fanned_out_at = now() where notification_id = %s", (n["notification_id"],))
        if n["read_at"] or n["cleared_at"] or n["age"] > STALE_HOURS * 3600 or n["kind"] == "brief":
            continue  # the brief goes out by its own choice of channels, see queue_brief
        if not is_feature_enabled(conn, "external_notifications", pid, space_id=n.get("space_id")):
            continue
        pref, reach = preferences(conn, pid), reachable(conn, pid)
        for ch in OUTSIDE:
            if ch == "teams" and not is_feature_enabled(conn, "microsoft_teams", pid, space_id=n.get("space_id")):
                continue
            if firm[ch]["usable"] and reach[ch] and _chosen(conn, n, pref, ch):
                made += _queue(conn, n, ch, _not_before(n, pref, ch))
    return made


def _chosen(conn, n: dict, pref: dict, channel: str) -> bool:
    if (n["source"].get("chat") or {}).get("provider") == channel:
        return True  # they asked from there, so that is where the news goes
    category = category_of(n["kind"], n["severity"])
    if not wants(pref, category, channel):
        return False
    if category in ("replies", "other") and n["space_id"]:
        muted = conn.execute(
            "select muted from space_read where principal_id = %s and space_id = %s", (n["principal_id"], n["space_id"])
        ).fetchone()
        return not (muted and muted["muted"])
    return True


def _not_before(n: dict, pref: dict, channel: str) -> datetime:
    now = datetime.now(UTC)
    if (n["source"].get("chat") or {}).get("provider") == channel:
        return now  # an answer to what they just asked there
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
    from .features import is_feature_enabled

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


# ---------------------------------------------------------------------------------------------- claiming
def frozen(conn) -> bool:
    """The platform's stop switch holds everything that leaves the app, not only what agents send."""
    pc = latest_platform_config(conn)
    return bool(pc.get("actions_frozen") or "notifications" in (pc.get("disabled_servers") or []))


def claim(conn, channels: list[str], limit: int, prepare_room=None) -> list[dict]:
    """Take due rows and work out exactly what each may say now. The caller sends them after this commits."""
    # A sender that died mid-send: release the lead and any siblings gathered under it atomically so a recovered
    # worker sends everything once and never drops or duplicates gathered siblings. A brief is not retried automatically.
    conn.execute(
        """with expired_leads as (
             update notification_delivery
             set lease_until = null, error = 'interrupted',
                 status = case when kind = 'brief' or attempts >= %s then 'failed' else 'queued' end
             where status = 'sending' and gathered_into is null and lease_until < now()
             returning delivery_id
           )
           update notification_delivery
           set lease_until = null, gathered_into = null, error = 'interrupted',
               attempts = attempts + 1,
               status = case when attempts + 1 >= %s then 'failed' else 'queued' end
           where status = 'sending' and gathered_into is not null
             and (gathered_into in (select delivery_id from expired_leads) or lease_until < now())""",
        (MAX_ATTEMPTS, MAX_ATTEMPTS),
    )
    if limit <= 0 or frozen(conn):
        return []
    rows = conn.execute(
        """select * from notification_delivery
           where status = 'queued' and gathered_into is null and channel = any(%s) and next_attempt_at <= now()
           order by next_attempt_at limit %s for update skip locked""",
        (channels, limit),
    ).fetchall()
    firm = firm_channels(conn)
    out, gathered = [], set()
    for r in rows:
        if r["delivery_id"] in gathered:
            continue
        if r["kind"] == "room":
            message, why = prepare_room(conn, r) if prepare_room else (None, "no sender")
        else:
            message, why = _prepare(conn, r, firm, gathered)
        if message is None:
            conn.execute(
                "update notification_delivery set status = 'skipped', error = %s where delivery_id = %s",
                (why, r["delivery_id"]),
            )
            continue
        conn.execute(
            """update notification_delivery set status = 'sending', attempts = attempts + 1,
                      lease_until = now() + make_interval(secs => %s) where delivery_id = %s""",
            (LEASE_SECONDS, r["delivery_id"]),
        )
        out.append({**r, "attempt": r["attempts"] + 1, "message": message})
    return out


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


def _prepare(conn, r: dict, firm: dict, gathered: set[str]) -> tuple[dict | None, str]:
    from .features import is_feature_enabled

    pid, ch = r["principal_id"], r["channel"]
    person = conn.execute("select * from principal where principal_id = %s", (pid,)).fetchone()
    if not person or not person["active"]:
        return None, "inactive"
    n = (
        conn.execute("select * from notification where notification_id = %s", (r["notification_id"],)).fetchone()
        if r["kind"] != "brief" and r.get("notification_id")
        else None
    )
    space_id = n.get("space_id") if n else None
    if not is_feature_enabled(conn, "external_notifications", pid, space_id=space_id):
        return None, "feature off"
    if ch == "teams" and not is_feature_enabled(conn, "microsoft_teams", pid, space_id=space_id):
        return None, "feature off"
    if not firm[ch]["usable"]:
        return None, "channel off"
    if not reachable(conn, pid)[ch]:
        return None, "no address"
    if r["kind"] == "brief":
        from .brief import build_brief, outside_brief

        message = outside_brief(conn, build_brief(conn, pid), firm[ch]["allow_body"])
        # A brief whose notification is gone (0054 left such deliveries without one) is still named by something.
        return {**message, "id": r["notification_id"] or r["delivery_id"], "to": _address(conn, person, r)}, ""
    pref = preferences(conn, pid)
    why = _skip_reason(conn, n, pref, ch)
    if why is not None:
        return None, why
    can_gather = (
        n["severity"] != "alert"
        and n["kind"] != "approval.waiting"
        and not (isinstance(n.get("source"), dict) and "chat" in n["source"])
    )
    message = (_gather(conn, r, pref, gathered) if can_gather else None) or outside_message(conn, n, firm[ch]["allow_body"])
    return {**message, "id": n["notification_id"], "to": _address(conn, person, r)}, ""


APPROVAL_REQUEST_KINDS = frozenset({
    "approval.waiting",
    "feature.approval_requested",
    "calculator.approval_requested",
    "page.approval_requested",
    "widget.approval_requested",
})


def _stage_matches(source: dict[str, Any], expected_stage: int) -> bool:
    stage = source.get("stage")
    if stage is None:
        return True
    try:
        return int(stage) == expected_stage
    except (TypeError, ValueError):
        return True


def approval_notification_visible(
    conn,
    n: dict,
    *,
    for_delivery: bool = False,
    cache: dict[tuple[Any, ...], bool] | None = None,
) -> bool:
    """An approval-request notification is shown and sent only while the person can still decide that stage
    (or, once settled in-app, only if they requested or decided a stage)."""
    kind = n["kind"]
    if kind not in APPROVAL_REQUEST_KINDS:
        return True
    source = n.get("source") if isinstance(n.get("source"), dict) else {}
    pid = n["principal_id"]
    settled = bool(n.get("settled"))
    ref_key = {
        "approval.waiting": "approval_id",
        "feature.approval_requested": "feature_request_id",
        "calculator.approval_requested": "calculator_promotion_id",
        "page.approval_requested": "page_share_id",
        "widget.approval_requested": "widget_share_id",
    }[kind]
    ref_id = str(source.get(ref_key) or "")
    if not ref_id:
        return True

    stage_val = source.get("stage")
    cache_key = (kind, ref_id, str(stage_val) if stage_val is not None else None, settled, pid, for_delivery)
    if cache is not None and cache_key in cache:
        return cache[cache_key]

    result = _eval_approval_notification_visible(conn, kind, ref_id, source, pid, settled, for_delivery=for_delivery)
    if cache is not None:
        cache[cache_key] = result
    return result


def _eval_approval_notification_visible(
    conn,
    kind: str,
    ref_id: str,
    source: dict[str, Any],
    pid: str,
    settled: bool,
    *,
    for_delivery: bool,
) -> bool:
    if kind == "approval.waiting":
        from .approval_engine import can_decide_approval_stage
        from .notify_events import load_approval

        a = load_approval(conn, ref_id)
        if not a:
            return False
        if for_delivery or not settled:
            return (
                not settled
                and a["status"] == "pending"
                and a["task_status"] == "running"
                and _stage_matches(source, int(a.get("current_stage") or 0))
                and can_decide_approval_stage(conn, a, pid)[0]
            )
        stages = a.get("stages") or []
        if any(isinstance(s, dict) and s.get("decided_by") == pid for s in stages):
            return True
        return a["approver"] == pid

    if kind == "feature.approval_requested":
        from .features import can_decide_feature_stage

        req = conn.execute(
            "select * from feature_change_request where request_id = %s",
            (ref_id,),
        ).fetchone()
        if not req:
            return False
        if for_delivery or not settled:
            if settled or req["status"] != "pending" or not _stage_matches(source, int(req.get("current_stage") or 0) + 1):
                return False
            flag = conn.execute(
                "select * from feature_flag where feature_key = %s",
                (req["feature_key"],),
            ).fetchone()
            return bool(flag and can_decide_feature_stage(conn, req, flag, pid)[0])
        stages = req.get("stages") or []
        if any(isinstance(s, dict) and s.get("decided_by") == pid for s in stages):
            return True
        return req["requested_by"] == pid

    if kind == "page.approval_requested":
        from .pages_api import can_decide_page_share

        share = conn.execute("select * from shared_page_share where share_id = %s", (ref_id,)).fetchone()
        if not share:
            return False
        if for_delivery or not settled:
            return not settled and share["status"] == "pending" and can_decide_page_share(conn, dict(share), pid)[0]
        return pid in (share["decided_by"], share["requested_by"])

    if kind == "widget.approval_requested":
        from .widget_shares import can_decide_widget_share

        share = conn.execute("select * from widget_share where share_id = %s", (ref_id,)).fetchone()
        if not share:
            return False
        if for_delivery or not settled:
            return not settled and share["status"] == "pending" and can_decide_widget_share(conn, dict(share), pid)[0]
        return pid in (share["decided_by"], share["requested_by"])

    from .calculator_library import can_decide_promotion_stage
    from .features import is_feature_enabled

    req = conn.execute(
        """select request_id, target_scope, target_space_id, target_group_id, target_division_id,
                  requested_by, stages, current_stage, allow_self_approve, status
           from calculator_promotion_request where request_id = %s""",
        (ref_id,),
    ).fetchone()
    if not req:
        return False
    if for_delivery or not settled:
        return (
            not settled
            and req["status"] == "pending"
            and _stage_matches(source, int(req.get("current_stage") or 0) + 1)
            and is_feature_enabled(conn, "calculators", pid)
            and can_decide_promotion_stage(conn, dict(req), pid)[0]
        )
    stages = req.get("stages") or []
    if any(isinstance(s, dict) and s.get("decided_by") == pid for s in stages):
        return True
    return req["requested_by"] == pid


def visible(conn, n: dict) -> bool:
    """The same rule as ``read_state.VISIBLE_SQL``, for one row right before external delivery."""
    if n["space_id"]:
        from .compliance import expire_wall_crossings

        expire_wall_crossings(conn, space_id=n["space_id"], principal_id=n["principal_id"])
        m = conn.execute(
            """select m.joined_epoch, s.kind from space_member m join space s using (space_id)
               where m.space_id = %s and m.principal_id = %s""",
            (n["space_id"], n["principal_id"]),
        ).fetchone()
        if not m or (m["kind"] == "private" and n["epoch"] is not None and n["epoch"] < m["joined_epoch"]):
            return False
    if not label_set_readable(n["label_ids"], viewer_permitted(conn, n["principal_id"])):
        return False
    return approval_notification_visible(conn, n, for_delivery=True)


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
    rows = conn.execute("select all_of, any_of, none_of from label where label_id = any(%s)", (label_ids,)).fetchall()
    return len(rows) != len(set(label_ids)) or any(x["all_of"] or x["any_of"] or x.get("none_of") for x in rows)


def body_may_leave(conn, space_id: str | None, label_ids: list[int], allow_body: bool) -> bool:
    if not allow_body or _restricted(conn, label_ids):
        return False
    if not space_id:
        return True
    s = conn.execute("select kind from space where space_id = %s", (space_id,)).fetchone()
    return bool(s and s["kind"] == "division")  # private rooms and personal workspaces never


def outside_message(conn, n: dict, allow_body: bool) -> dict[str, Any]:
    full = body_may_leave(conn, n["space_id"], n["label_ids"], allow_body)
    if full and isinstance(n.get("source"), dict) and n["source"].get("message_id"):
        from .send_gate import message_egress_block

        msg = conn.execute("select * from message where message_id = %s", (n["source"]["message_id"],)).fetchone()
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
        "title": f"{len(shown)} new notifications", "body": "", "label": "", "path": "/notifications",
        "link": public_url("/notifications"), "urgent": False, "kind": "summary", "source": {},
        "items": [
            {"title": safe_outside_title(conn, n), "link": public_url(n["link"] or "/notifications")} for n in shown[:8]
        ],
    }


def _address(conn, person: dict, r: dict) -> dict[str, Any]:
    if r["channel"] == "push":
        return conn.execute(
            "select endpoint, p256dh, auth from push_subscription where subscription_id = %s", (r["target"],)
        ).fetchone() or {}
    if r["channel"] == "email":
        what = "brief" if r["kind"] == "brief" else "email"
        return {"email": mailer.address_of(person), "unsubscribe": unsubscribe_link(conn, person["principal_id"], what)}
    return {}


def unsubscribe_link(conn, principal_id: str, what: str) -> str:
    token = secrets.token_urlsafe(32)
    conn.execute(
        """insert into ephemeral_token (kind, token_key, principal_id, payload, expires_at)
           values ('notify_unsubscribe', %s, %s, jsonb_build_object('what', %s::text), now() + interval '90 days')""",
        (hashlib.sha256(token.encode()).hexdigest(), principal_id, what),
    )
    return public_url(f"/api/notifications/unsubscribe?t={token}")


# ---------------------------------------------------------------------------------------------- results
def record_result(
    conn, delivery_id: str, attempt: int, *, ok: bool, error: str = "", retry_after: float | None = None,
    gone: bool = False, provider_ref: str = "",
) -> str | None:
    """Close or reschedule one attempt. A late answer for an attempt somebody else took over is ignored."""
    r = conn.execute(
        """select * from notification_delivery
           where delivery_id = %s and status = 'sending' and gathered_into is null and attempts = %s
           for update""",
        (delivery_id, attempt),
    ).fetchone()
    if not r:
        return None
    if ok:
        status, at = "sent", None
    elif gone or attempt >= MAX_ATTEMPTS:
        status, at = "failed", None
    else:
        status = "queued"
        at = datetime.now(UTC) + timedelta(seconds=min(3600, retry_after or 15 * 4 ** (attempt - 1)))
    conn.execute(
        """update notification_delivery set status = %s, error = %s, provider_ref = %s, lease_until = null,
                  next_attempt_at = coalesce(%s, next_attempt_at), sent_at = case when %s then now() end
           where delivery_id = %s""",
        (status, "" if ok else error[:200], provider_ref[:200], at, ok, delivery_id),
    )
    if ok:
        conn.execute(
            """update notification_delivery
               set status = 'skipped', error = 'sent with others', lease_until = null, sent_at = now()
               where gathered_into = %s and status = 'sending'""",
            (delivery_id,),
        )
    elif gone:
        conn.execute(
            """update notification_delivery
               set status = 'failed', error = %s, gathered_into = null, lease_until = null
               where gathered_into = %s and status = 'sending'""",
            (error[:200], delivery_id),
        )
    else:
        conn.execute(
            """update notification_delivery
               set gathered_into = null, lease_until = null, attempts = attempts + 1,
                   status = case when attempts + 1 >= %s then 'failed' else 'queued' end,
                   next_attempt_at = coalesce(%s, next_attempt_at),
                   error = case when attempts + 1 >= %s then %s else '' end
               where gathered_into = %s and status = 'sending'""",
            (MAX_ATTEMPTS, at, MAX_ATTEMPTS, error[:200], delivery_id),
        )
    if r["channel"] == "push":
        if gone:
            conn.execute("delete from push_subscription where subscription_id = %s", (r["target"],))
        elif ok:
            conn.execute("update push_subscription set last_ok_at = now() where subscription_id = %s", (r["target"],))
    return status


# ---------------------------------------------------------------------------------------------- sending push and email
_db: Database | None = None
_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="conclave-send")
_busy: set[Future] = set()
_busy_lock = threading.Lock()
_MAX_BUSY = 16


def use_database(db: Database) -> None:
    global _db
    _db = db


@periodic("notification-send", seconds=1)
def send_due(conn) -> int:
    with _busy_lock:
        room = _MAX_BUSY - len(_busy)
    from .chat_api import _prepare_room

    claimed = claim(conn, ["push", "email", "webhook"], room, prepare_room=_prepare_room)
    for c in claimed:
        after_commit(conn, lambda c=c: _start(c))
    return len(claimed)


def _start(c: dict) -> None:
    f = _pool.submit(_send, c)
    with _busy_lock:
        _busy.add(f)
    f.add_done_callback(_finished)


def _finished(f: Future) -> None:
    with _busy_lock:
        _busy.discard(f)


def wait_for_sends(timeout: float = 10) -> None:
    """For tests and shutdown: let the sends that have started finish."""
    with _busy_lock:
        running = list(_busy)
    for f in running:
        f.result(timeout)


def _send(c: dict) -> None:
    from conclave_telemetry import start_span

    from .bridge import WebhookGone, post_webhook
    from .chat_api import room_sent

    parent_carrier = {"traceparent": c["traceparent"]} if c.get("traceparent") else None
    with start_span(
        f"notification.send.{c['channel']}",
        parent_carrier=parent_carrier,
        delivery_id=c["delivery_id"],
        kind=c["kind"],
    ):
        outcome: dict[str, Any] = {"ok": True}
        try:
            if c["channel"] == "webhook":
                post_webhook(c["message"]["webhook_url"], c["message"]["card"])
            elif c["channel"] == "push":
                _send_push(c)
            else:
                _send_email(c)
        except WebhookGone as exc:
            outcome = {"ok": False, "gone": True, "error": str(exc)}
        except webpush.PushGone:
            outcome = {"ok": False, "gone": True, "error": "this device stopped accepting notifications"}
        except smtplib.SMTPRecipientsRefused:
            outcome = {"ok": False, "gone": True, "error": "the mail server refused the address"}
        except Exception as exc:  # noqa: BLE001 - retried with back-off; the name only, messages can carry addresses
            log.warning("sending %s by %s failed: %s", c["delivery_id"], c["channel"], type(exc).__name__)
            outcome = {"ok": False, "error": str(exc)[:120] if isinstance(exc, RuntimeError) else type(exc).__name__}
        try:
            assert _db is not None
            with _db.tx() as conn:
                status = record_result(conn, c["delivery_id"], c["attempt"], **outcome)
                room_sent(conn, c["room_delivery_id"], status, outcome.get("error", ""))
        except Exception:
            log.exception("could not record the result of %s", c["delivery_id"])


def _send_push(c: dict) -> None:
    m, to = c["message"], c["message"]["to"]
    if not to:
        raise webpush.PushGone
    webpush.send(
        to["endpoint"], to["p256dh"], to["auth"],
        {"title": m["title"], "body": m["body"] or (m["items"][0]["title"] if m["items"] else ""), "link": m["path"],
         "tag": m["id"], "urgent": m["urgent"]},
        topic=c["delivery_id"].replace("_", "-"), urgent=m["urgent"] or m["kind"] == "approval.waiting",
    )


def _send_email(c: dict) -> None:
    m, to = c["message"], c["message"]["to"]
    if not to.get("email"):
        raise RuntimeError("no address")
    text, html = render_email(m, to["unsubscribe"], brief=c["kind"] == "brief")
    mailer.send(to["email"], m["title"], text, html, message_id=c["delivery_id"], unsubscribe_url=to["unsubscribe"] or None)


def render_email(m: dict, unsubscribe: str, *, brief: bool = False) -> tuple[str, str]:
    """The same content twice, as plain text and as HTML that needs no images or styles from elsewhere."""
    settings = public_url("/notifications/settings")
    stop = "Stop the morning brief" if brief else "Stop notification emails"
    lines = [m["title"], ""]
    if m["body"]:
        lines += [m["body"], ""]
    for s in m.get("sections") or ([{"title": "", "items": m["items"]}] if m["items"] else []):
        lines += [s["title"]] if s["title"] else []
        lines += [f"- {i['title']}" + (f"\n  {i['link']}" if i["link"] else "") for i in s["items"]] + [""]
    lines += [f"Open Conclave: {m['link']}", "", f"{stop}: {unsubscribe}", f"Notification settings: {settings}"]
    link = 'style="color:#1d4ed8;text-decoration:underline"'
    parts = [f'<h1 style="font-size:18px;line-height:1.35;margin:0 0 12px">{escape(m["title"])}</h1>']
    if m["body"]:
        parts.append(f'<p style="margin:0 0 16px;white-space:pre-wrap">{escape(m["body"])}</p>')
    for s in m.get("sections") or ([{"title": "", "items": m["items"]}] if m["items"] else []):
        if s["title"]:
            parts.append(f'<h2 style="font-size:14px;margin:18px 0 6px">{escape(s["title"])}</h2>')
        rows = "".join(
            f'<li style="margin:0 0 6px"><a href="{escape(i["link"])}" {link}>{escape(i["title"])}</a></li>' if i["link"]
            else f'<li style="margin:0 0 6px">{escape(i["title"])}</li>'
            for i in s["items"]
        )
        parts.append(f'<ul style="margin:0 0 12px;padding-left:20px">{rows}</ul>')
    parts.append(
        f'<p style="margin:20px 0"><a href="{escape(m["link"])}" style="background:#1d4ed8;color:#ffffff;padding:10px 16px;'
        f'border-radius:6px;text-decoration:none;display:inline-block">Open in Conclave</a></p>'
        f'<p style="margin:24px 0 0;font-size:12px;color:#52606d"><a href="{escape(unsubscribe)}" {link}>{stop}</a>'
        f' · <a href="{escape(settings)}" {link}>Notification settings</a></p>'
    )
    html = (
        '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
        f'<title>{escape(m["title"])}</title></head><body style="margin:0;padding:24px;font:15px/1.5 -apple-system,'
        'Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#1f2933;background:#ffffff"><div style="max-width:560px;margin:0 auto">'
        + "".join(parts) + "</div></body></html>"
    )
    return "\n".join(lines) + "\n", html


@periodic("notification-prune", seconds=3600)
def prune(conn) -> int:
    # Unsubscribe links (good for 90 days), requests to link a chat account, and sign-ins to a file source on their way
    # back. None is of any use once it has run out. They go a day after that, as requests to link always did.
    conn.execute("delete from ephemeral_token where expires_at < now() - interval '1 day'")
    # Callbacks and chat events already seen, once they are too old to come again.
    conn.execute("delete from replay_guard where expires_at < now()")
    # Only approvals: a settled question's wake is never dropped for its age (see questions_api.claim_wakes).
    conn.execute("delete from run_wake where kind = 'approval' and created_at < now() - interval '7 days'")
    return conn.execute("delete from notification where updated_at < now() - interval '90 days'").rowcount
