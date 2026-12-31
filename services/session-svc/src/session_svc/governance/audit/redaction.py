from __future__ import annotations

from typing import Any

from session_svc.governance.audit.safe_fields.common import (
    _DEFAULT_SAFE_FIELDS,
    _GLOBAL_GOVERNANCE_STREAMS,
    _SAFE_MESSAGE_BODY_FIELDS,
)
from session_svc.governance.audit.safe_fields.every_stream import _SAFE_FIELDS


def _is_non_private_audit_record(
    stream: str,
    record: dict[str, Any],
    *,
    division_spaces: set[str],
    division_check_ids: set[str],
    division_task_ids: set[str],
    released_msg_ids: set[str],
) -> bool:
    """True only when the record provably belongs to firm governance or a division (non-personal/private) space."""
    if stream in _GLOBAL_GOVERNANCE_STREAMS:
        return True
    if stream == "skill":
        return record.get("scope") in ("division", "global")
    if stream in ("approval_policy", "playbook"):
        sid = str(record.get("space_id") or "")
        return (not sid) or (sid in division_spaces)
    if stream == "message":
        mid = str(record.get("message_id") or "")
        if mid and mid in released_msg_ids:
            return True
    if stream in ("content_claim", "claim_acceptance"):
        cid = str(record.get("check_id") or "")
        return bool(cid and cid in division_check_ids)
    if stream in ("approval", "read_log"):
        tid = str(record.get("task_id") or "")
        return bool(tid and tid in division_task_ids)
    sid = str(record.get("space_id") or "")
    return bool(sid and sid in division_spaces)


def _sanitize_audit_record(
    stream: str,
    record: Any,
    *,
    division_spaces: set[str],
    division_check_ids: set[str],
    division_task_ids: set[str],
    released_msg_ids: set[str],
) -> Any:
    """Fail-closed allow-list sanitizer for Compliance Investigation queries (zero personal/private god-mode)."""
    if not isinstance(record, dict):
        return record
    if _is_non_private_audit_record(
        stream,
        record,
        division_spaces=division_spaces,
        division_check_ids=division_check_ids,
        division_task_ids=division_task_ids,
        released_msg_ids=released_msg_ids,
    ):
        out = dict(record)
        out.pop("signing_secret", None)
        out.pop("webhook_url", None)
        return out

    allowed = _SAFE_FIELDS.get(stream, _DEFAULT_SAFE_FIELDS) | {"_trace_id", "trace_id"}
    out = {k: v for k, v in record.items() if k in allowed and k != "signing_secret"}
    if stream == "message" and isinstance(record.get("body"), dict):
        redacted_body = {k: v for k, v in record["body"].items() if k in _SAFE_MESSAGE_BODY_FIELDS}
        redacted_body["_redacted"] = True
        out["body"] = redacted_body
    else:
        out["_redacted"] = True
    return out
