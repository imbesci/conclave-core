from __future__ import annotations

from fastapi import HTTPException

from session_svc.claims.model import PASSING
from session_svc.claims.splitting import split_claims
from session_svc.verification.checks.agent_results import _CONTENT
from session_svc.verification.checks.recipients import approval_recipients
from session_svc.verification.checks.settings import current_check
from session_svc.verification.send_gate.source_labels import _claims_rest_on_unreadable_sources


def _problem(conn, kind: str, subject_id: str, sha: str) -> tuple[str, str] | None:
    """Why this content may not go out yet, as a state and a sentence for the approver, or ``None`` if it passed."""
    check = current_check(conn, kind, subject_id)
    if not check or check["content_sha256"] != sha:
        return "waiting", "This hasn't been checked yet. The check starts by itself in a few seconds."
    if check["status"] in ("queued", "checking"):
        return "waiting", "This is still being checked against its sources."
    if check["status"] == "failed":
        return "failed", check["error"] or "The check couldn't be finished. Try again."
    open_ = conn.execute(
        """select count(*)::int as n from content_claim c
           where c.check_id = %s and c.verdict <> all(%s) and c.accepted_at is null""",
        (check["check_id"], list(PASSING)),
    ).fetchone()["n"]
    if open_:
        what = "1 claim isn't" if open_ == 1 else f"{open_} claims aren't"
        return "needs_look", f"{what} backed by a source. Accept each one with a reason, or send it back."
    if kind in ("approval", "release") and check["claims_total"] == 0:
        content = _CONTENT[kind](conn, subject_id)
        if content and split_claims(content[0], include_fenced=True):
            return (
                "waiting",
                "The checking rules changed since this was checked. Check it again before approving.",
            )
    if kind == "approval":
        recipients = approval_recipients(conn, subject_id)
        if recipients and _claims_rest_on_unreadable_sources(conn, check, recipients):
            return "needs_look", "This relies on sources that not all recipients are allowed to read."
    return None


def _blocked(state: str, why: str) -> HTTPException:
    return HTTPException(409, {"error": "check_required", "state": state, "reason": why})
