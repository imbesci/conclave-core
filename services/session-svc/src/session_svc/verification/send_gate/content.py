"""Nothing leaves until it is checked, where the room or the firm asks for that.

Covers every tool that sends something out (``actions.*``) and releases of an answer into another room. The check is
bound to the approval's own digest, so it is about exactly the words that will be sent. The gate sits inside the one
function that records a decision, so the web app and Teams both pass through it.
"""

from __future__ import annotations

from typing import Any

from conclave_contracts import server_of_tool

from session_svc.config.tool_arguments import canonical_tool_args
from session_svc.verification.checks.settings import text_digest
from session_svc.verification.checks.starting import content_reader


def leaves_firm(tool: str) -> bool:
    return server_of_tool(tool) == "actions"


def _outgoing(approval: dict) -> tuple[str, list[str]] | None:
    """The words an approval would send, and the names of any files with them. ``None`` if the approval's digest isn't
    the digest of that content: then nobody can say what would be sent."""
    from session_svc.approvals.policy_matching import _args_digest

    summary = approval["summary"] if isinstance(approval["summary"], dict) else {}
    args = summary.get("args") if isinstance(summary.get("args"), dict) else summary
    canon = canonical_tool_args(approval["tool"], args)
    if _args_digest(canon) != approval["args_digest"]:
        return None
    files = canon.pop("attachments", None) or []
    names = [
        str(f.get("name") or f.get("artifact_id") or "file") if isinstance(f, dict) else str(f) for f in files
    ]
    if approval["tool"] == "actions.email_send":
        return f"{canon['subject']}\n\n{canon['body']}", names
    return "\n\n".join(_strings(canon)), names


def _strings(value: Any) -> list[str]:
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return [str(value)] if value not in (None, "", True, False) else []


@content_reader("approval")
def _approval_content(conn, approval_id: str) -> tuple[str, str, list[str]] | None:
    row = conn.execute("select * from approval where approval_id = %s", (approval_id,)).fetchone()
    out = _outgoing(row) if row else None
    return (out[0], row["args_digest"], out[1]) if out else None


@content_reader("release")
def _release_content(conn, release_id: str) -> tuple[str, str, list[str]] | None:
    row = conn.execute(
        "select redacted_text from release_request where release_id = %s", (release_id,)
    ).fetchone()
    return (row["redacted_text"], text_digest(row["redacted_text"]), []) if row else None
