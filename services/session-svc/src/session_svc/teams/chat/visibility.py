from __future__ import annotations

from typing import Any

from session_svc.notifications.delivery.claiming import frozen
from session_svc.notifications.preferences import firm_channels
from session_svc.verification.send_gate.requesting import approval_requires_in_app_check


def outside_block_reason(
    conn, provider: str, a: dict, *, in_channel: bool, firm: dict | None = None
) -> tuple[int, Any] | None:
    """Why this approval must be decided in Conclave, or ``None`` if it may be decided from ``provider``.

    Shared by the chat adapter and the legacy bridge callback; fails closed unless the channel is enabled,
    outside decisions are turned on, verification does not require in-app review, and every governing policy
    explicitly opted in.
    """
    ch = (firm or firm_channels(conn)).get(provider) or {}
    if not ch.get("enabled") or frozen(conn):
        return 403, "outside-app decisions are switched off for this channel"
    if approval_requires_in_app_check(conn, a, a["space_id"]):
        return 409, {
            "error": "check_required",
            "reason": "This must be checked in Conclave before it can be approved.",
        }
    if not ch.get("allow_decisions"):
        return 403, "outside-app decisions are not enabled for this channel"
    stages, i = a.get("stages") or [], int(a.get("current_stage") or 0)
    role = stages[i].get("role", "requester") if i < len(stages) else "requester"
    if in_channel and a.get("space_kind") == "private" and role != "requester":
        return 403, "non-requester policy stages on private rooms must be decided in Conclave"
    names = [str(n) for n in (a.get("summary") or {}).get("matched_policies") or []]
    policy_id = a.get("policy_id")
    if not policy_id and not names:
        return 403, "approvals without an opted-in policy must be decided in Conclave"
    rows = conn.execute(
        "select policy_id, name, enabled, decide_outside_app from approval_policy where policy_id = %s or name = any(%s)",
        (policy_id, names),
    ).fetchall()
    if not rows:
        return 403, "governing approval policy no longer permits outside-app decisions"
    if policy_id and not any(r["policy_id"] == policy_id for r in rows):
        return 403, "governing approval policy no longer permits outside-app decisions"
    if not set(names) <= {r["name"] for r in rows}:
        return 403, "governing approval policy no longer permits outside-app decisions"
    if not all(r["enabled"] and r["decide_outside_app"] for r in rows):
        return 403, "governing approval policy requires deciding in Conclave"
    return None


def outside_block(conn, provider: str, a: dict, *, in_channel: bool, firm: dict | None = None) -> bool:
    """True when this approval has to be decided in the app."""
    return outside_block_reason(conn, provider, a, in_channel=in_channel, firm=firm) is not None
