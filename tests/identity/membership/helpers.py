"""What the December 2026 audit found in identity, membership and what may be seen or sent, each as a test."""

from __future__ import annotations

import json

WEBHOOK = "https://firm.webhook.office.com/webhookb2/T000/"


def _posts(monkeypatch, *outcomes):
    """Stand in for Teams: each post is recorded and answered with the next outcome, then with success."""
    from session_svc.teams.bridge import outbound

    sent, answers = [], list(outcomes)

    def post(url, card):
        sent.append((url, json.dumps(card)))
        if answers:
            raise answers.pop(0)

    monkeypatch.setattr(outbound, "post_webhook", post)
    return sent


def _send_now(delivery_id: str) -> dict:
    """Run the sender for one room post, whenever it was due."""
    from session_svc.app import db
    from session_svc.notifications.delivery import sending

    sending.use_database(db)
    with db.tx() as conn:
        conn.execute(
            "update notification_delivery set next_attempt_at = now() + interval '1 day' where status = 'queued'"
        )
        conn.execute(
            "update notification_delivery set next_attempt_at = now() where room_delivery_id = %s",
            (delivery_id,),
        )
    with db.tx() as conn:
        sending.send_due(conn)
    sending.wait_for_sends()
    return db.one("select * from channel_delivery where delivery_id = %s", delivery_id)
