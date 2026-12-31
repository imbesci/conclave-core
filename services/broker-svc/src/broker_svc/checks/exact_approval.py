from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from conclave_contracts import TaskTokenRequest

from broker_svc.denials import Denied


@dataclass(frozen=True)
class ApprovedCall:
    """What the token is tied to, so it only fits the call that was approved."""

    args_digest: str | None = None
    call_id: str | None = None

    def claims(self) -> dict[str, str]:
        claims = {"args_digest": self.args_digest, "call_id": self.call_id}
        return {name: value for name, value in claims.items() if value}


def use_exact_approval(conn, request: TaskTokenRequest, task: dict[str, Any], jti: str) -> ApprovedCall:
    """Check that a person approved exactly this call, and mark that approval as used by this token."""
    tool = request.tool
    if not request.approval_id:
        raise Denied(f"{tool} requires approval before running")
    approval = conn.execute(
        """select approval_id, status, args_digest, stages, summary, decided_at, created_at from approval
           where approval_id = %s and task_id = %s and tool = %s and status = 'approved'
           for update""",
        (request.approval_id, task["task_id"], tool),
    ).fetchone()
    summary = (approval.get("summary") or {}) if approval else {}
    if not approval or summary.get("auto_approved_unpromoted"):
        raise Denied(f"{tool} requires human approval before running")
    _check_still_usable(tool, approval, summary)
    call_id = _check_same_call(request, approval, summary)
    used = {"broker_minted_at": datetime.now(UTC).isoformat(), "broker_minted_jti": jti}
    conn.execute(
        """update approval
              set summary = coalesce(summary, '{}'::jsonb) || %s::jsonb
            where approval_id = %s""",
        (json.dumps(used), approval["approval_id"]),
    )
    return ApprovedCall(str(approval["args_digest"]), call_id or None)


def _check_still_usable(tool: str, approval: dict[str, Any], summary: dict[str, Any]) -> None:
    max_age = max(60, int(os.environ.get("CONCLAVE_APPROVAL_MAX_AGE_SECONDS", "86400")))
    decided_at = approval.get("decided_at") or approval.get("created_at")
    if decided_at is not None and (datetime.now(UTC) - decided_at).total_seconds() > max_age:
        raise Denied(f"{tool} approval has expired")
    if summary.get("broker_minted_at") or summary.get("consumed_at"):
        raise Denied(f"{tool} approval has already been used")
    if any(
        stage.get("status") != "approved" or not stage.get("decided_by")
        for stage in approval.get("stages") or []
    ):
        raise Denied(f"{tool} has unapproved approval stages")


def _check_same_call(request: TaskTokenRequest, approval: dict[str, Any], summary: dict[str, Any]) -> str:
    call_id = str(request.call_id or "").strip()
    if str(summary.get("call_id") or "").strip() != call_id:
        raise Denied(f"{request.tool} approval call_id does not match this invocation")
    if request.args is None:
        raise Denied(f"{request.tool} requires exact approved arguments when promoted")
    asked = {"call_id": call_id, "args": request.args} if call_id else request.args
    if _digest(asked) != approval.get("args_digest"):
        raise Denied(f"{request.tool} arguments do not match the approved call")
    return call_id


def _digest(call: dict[str, Any]) -> str:
    text = json.dumps(call, sort_keys=True, default=str, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()
