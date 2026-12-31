from __future__ import annotations

from typing import Any

from session_svc.notifications.preferences import firm_channels
from session_svc.teams.chat.service_urls import NAMES


def connection_summary(conn) -> list[dict[str, Any]]:
    """For the admin page: which channels are set up, whether they work, and what is stuck."""
    firm = firm_channels(conn)
    stuck = {
        r["channel"]: r
        for r in conn.execute(
            """select channel, count(*) filter (where status = 'queued' and attempts > 0)::int as retrying,
                      count(*) filter (where status = 'failed')::int as failed,
                      max(sent_at) as last_sent_at
               from notification_delivery where created_at > now() - interval '1 day' group by channel"""
        ).fetchall()
    }
    linked = {
        r["provider"]: r["n"]
        for r in conn.execute(
            "select provider, count(*)::int as n from chat_account where unlinked_at is null group by provider"
        ).fetchall()
    }
    out = []
    for ch, f in firm.items():
        chat, s = f["chat"], stuck.get(ch) or {}
        state = "ready" if f["configured"] else "off"
        detail = ""
        if ch in NAMES and chat and not f["configured"]:
            state = "problem"
            detail = chat["detail"] or (
                "The adapter has stopped reporting."
                if not chat["fresh"]
                else "Set the web address of Conclave."
            )
        out.append(
            {
                "channel": ch,
                "state": state,
                "detail": detail,
                "enabled": f["enabled"],
                "allow_body": f["allow_body"],
                "allow_decisions": f["allow_decisions"],
                "workspace_name": chat["workspace_name"] if chat else "",
                "bot_name": chat["bot_name"] if chat else "",
                "linked_people": linked.get(ch, 0),
                "retrying": s.get("retrying", 0),
                "failed": s.get("failed", 0),
                "last_sent_at": s.get("last_sent_at"),
            }
        )
    return out
