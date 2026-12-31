from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

import httpx
from fastapi import HTTPException

from session_svc.teams.bridge.webhook_hosts import _resolve_pinned_public_ip


def _may_read_delivered(conn, delivery: dict, viewer: str) -> bool:
    """Whether ``viewer`` may open the message or approval a channel was told about."""
    from session_svc.access.viewer_access.approvals import viewer_may_read_approval
    from session_svc.access.viewer_access.messages import visible_message

    if not delivery["card_payload"]:
        return True
    if delivery["kind"] in ("approval_card", "approval_update"):
        approval = conn.execute(
            "select * from approval where approval_id = %s", (delivery["reference_id"],)
        ).fetchone()
        return bool(approval) and viewer_may_read_approval(conn, approval, viewer)
    try:
        visible_message(conn, delivery["reference_id"], viewer)
    except HTTPException:
        return False
    return True


def post_webhook(webhook_url: str, card_payload: dict[str, Any]) -> None:
    """One SSRF-safe POST: public address only and pinned, no redirects, five seconds. Raises when it did not arrive."""
    parsed = urlparse(webhook_url)
    host = (parsed.hostname or "").lower().rstrip(".")
    port = parsed.port or 443
    pinned_ip = _resolve_pinned_public_ip(host, port)
    ip_host = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    with httpx.Client(timeout=5.0, follow_redirects=False) as client:
        resp = client.post(
            f"https://{ip_host}:{port}{path}",
            json=card_payload,
            headers={"Host": host, "Content-Type": "application/json", "User-Agent": "Conclave-Bridge/1.0"},
            extensions={"sni_hostname": host},
        )
    if resp.status_code in (404, 410):
        raise WebhookGone(f"the channel's webhook answered {resp.status_code}")
    if not resp.is_success:
        raise RuntimeError(f"the channel's webhook answered {resp.status_code}")


class WebhookGone(Exception):
    """The address no longer exists, so trying again is pointless."""
