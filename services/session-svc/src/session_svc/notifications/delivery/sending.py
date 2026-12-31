from __future__ import annotations

import logging
import smtplib
import threading
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Any

from conclave_db import Database, after_commit

from session_svc.automation.jobs import periodic
from session_svc.notifications import mailer, webpush
from session_svc.notifications.delivery.claiming import claim
from session_svc.notifications.delivery.rendering import render_email
from session_svc.notifications.delivery.results import record_result

log = logging.getLogger("conclave.notifications")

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
    from session_svc.teams.chat.room_delivery import _prepare_room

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

    from session_svc.teams.bridge.outbound import WebhookGone, post_webhook
    from session_svc.teams.chat.room_delivery import room_sent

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
        except Exception as exc:
            log.warning("sending %s by %s failed: %s", c["delivery_id"], c["channel"], type(exc).__name__)
            outcome = {
                "ok": False,
                "error": str(exc)[:120] if isinstance(exc, RuntimeError) else type(exc).__name__,
            }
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
        to["endpoint"],
        to["p256dh"],
        to["auth"],
        {
            "title": m["title"],
            "body": m["body"] or (m["items"][0]["title"] if m["items"] else ""),
            "link": m["path"],
            "tag": m["id"],
            "urgent": m["urgent"],
        },
        topic=c["delivery_id"].replace("_", "-"),
        urgent=m["urgent"] or m["kind"] == "approval.waiting",
    )


def _send_email(c: dict) -> None:
    m, to = c["message"], c["message"]["to"]
    if not to.get("email"):
        raise RuntimeError("no address")
    text, html = render_email(m, to["unsubscribe"], brief=c["kind"] == "brief")
    mailer.send(
        to["email"],
        m["title"],
        text,
        html,
        message_id=c["delivery_id"],
        unsubscribe_url=to["unsubscribe"] or None,
    )
