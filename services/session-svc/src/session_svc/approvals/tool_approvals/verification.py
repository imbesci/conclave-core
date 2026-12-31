from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from typing import Any

from fastapi import HTTPException

from session_svc.approvals.tool_approvals.modes import requires_default_approval
from session_svc.approvals.tool_approvals.request_context import (
    CURRENT_APPROVAL_ID,
    CURRENT_CALL_ID,
    CURRENT_CONSUMED_APPROVALS,
    CURRENT_REQUEST_BODY,
    CURRENT_REQUEST_BODY_ERROR,
    CURRENT_REQUEST_SCOPE,
)


def _coerce_query_value(val: str, expected: Any) -> Any:
    if isinstance(expected, bool):
        low = val.strip().lower()
        if low in ("true", "1", "yes"):
            return True
        if low in ("false", "0", "no"):
            return False
    if isinstance(expected, int) and not isinstance(expected, bool):
        try:
            return int(val)
        except ValueError:
            return val
    if isinstance(expected, float):
        try:
            return float(val)
        except ValueError:
            return val
    return val


def _extract_actual_request_args_strict() -> tuple[dict[str, Any], str | None]:
    """Assemble actual arguments from path, query, and JSON body WITHOUT allowing later sources to overwrite path params (Pass 3 #4).

    Returns ``(args, error)`` — failing closed if any key appears across sources (or repeatedly in query) with conflicting values.
    """
    from urllib.parse import parse_qsl

    path_args: dict[str, Any] = {}
    query_args: dict[str, Any] = {}
    body_args: dict[str, Any] = {}

    scope = CURRENT_REQUEST_SCOPE.get()
    if isinstance(scope, dict):
        for k, v in (scope.get("path_params") or {}).items():
            ks = str(k)
            if ks != "task_id":
                path_args[ks] = v
        raw_qs = scope.get("query_string") or b""
        if raw_qs:
            qs_str = raw_qs.decode("latin-1") if isinstance(raw_qs, (bytes, bytearray)) else str(raw_qs)
            for k, v in parse_qsl(qs_str, keep_blank_values=True):
                if k == "call_id":
                    continue
                if k in query_args and query_args[k] != v:
                    return {}, f"conflicting repeated query parameter {k!r}"
                query_args[k] = v

    body = CURRENT_REQUEST_BODY.get()
    if isinstance(body, dict):
        for k, v in body.items():
            ks = str(k)
            if ks != "call_id":
                body_args[ks] = v

    def _same_param(a: Any, b: Any) -> bool:
        if a == b:
            return True
        if isinstance(a, str) and not isinstance(b, str):
            return _coerce_query_value(a, b) == b
        if isinstance(b, str) and not isinstance(a, str):
            return _coerce_query_value(b, a) == a
        return str(a) == str(b)

    for k, pv in path_args.items():
        if k in query_args and not _same_param(pv, query_args[k]):
            return {}, f"conflicting parameter {k!r} between path and query"
        if k in body_args and not _same_param(pv, body_args[k]):
            return {}, f"conflicting parameter {k!r} between path and body"
    for k, qv in query_args.items():
        if k in body_args and not _same_param(qv, body_args[k]):
            return {}, f"conflicting parameter {k!r} between query and body"

    merged: dict[str, Any] = {}
    merged.update(body_args)
    merged.update(query_args)
    merged.update(path_args)
    return merged, None


def _args_match_approved(tool: str, actual_args: dict[str, Any], approved_args: dict[str, Any]) -> bool:
    """Strictly check that the executing HTTP request's arguments match the approved tool arguments (H-7/Pass3-#8)."""
    from session_svc.config.tool_arguments import canonical_tool_args

    approved_canon = canonical_tool_args(tool, approved_args)
    coerced_actual: dict[str, Any] = {}
    for k, v in actual_args.items():
        if isinstance(v, str) and k in approved_canon:
            coerced_actual[k] = _coerce_query_value(v, approved_canon[k])
        else:
            coerced_actual[k] = v
    actual_canon = canonical_tool_args(tool, coerced_actual)

    def _is_empty(val: Any) -> bool:
        return val is None or val == "" or val == [] or val == {}

    all_keys = set(approved_canon.keys()) | set(actual_canon.keys())
    for k in all_keys:
        if k == "call_id":
            continue
        av = approved_canon.get(k)
        rv = actual_canon.get(k)
        if av == rv:
            continue
        if _is_empty(av) and _is_empty(rv):
            continue
        return False
    return True


def approval_max_age_seconds() -> int:
    return max(60, int(os.environ.get("CONCLAVE_APPROVAL_MAX_AGE_SECONDS", "86400")))


def promoted_tool_approval_denial(conn, task: dict, tool: str) -> str | None:
    """Return a denial message when a non-maker tool has been promoted to ``required`` without a valid matching approval (H1/H-6/H-7/Pass3-#4,#6,#7).

    Strictly binds to ``X-Conclave-Approval-Id``, ``X-Conclave-Call-Id``, the row's ``args_digest``,
    the actual HTTP request arguments (rejecting cross-source key smuggling & unparseable/oversized bodies),
    enforces approval expiry, and atomically consumes each approval on first execution so it cannot be replayed.
    """
    if not requires_default_approval(conn, tool):
        return None
    approval_id = CURRENT_APPROVAL_ID.get().strip()
    call_id = CURRENT_CALL_ID.get().strip()
    if not approval_id:
        return f"{tool} requires approval before running"
    consumed_in_req = CURRENT_CONSUMED_APPROVALS.get()
    if consumed_in_req is not None and approval_id in consumed_in_req:
        return None
    body_err = CURRENT_REQUEST_BODY_ERROR.get()
    if body_err:
        return f"{tool} request body could not be verified against approval ({body_err})"

    row = conn.execute(
        """select approval_id, status, approver, args_digest, stages, summary, decided_at, created_at from approval
           where approval_id = %s and task_id = %s and tool = %s and status = 'approved'
           for update""",
        (approval_id, task["task_id"], tool),
    ).fetchone()
    if not row:
        return f"{tool} requires approval before running"
    summary = row.get("summary") if isinstance(row.get("summary"), dict) else {}
    if summary.get("auto_approved_unpromoted"):
        return f"{tool} requires human approval before running"
    ref_ts = row.get("decided_at") or row.get("created_at")
    if ref_ts is not None and (datetime.now(UTC) - ref_ts).total_seconds() > approval_max_age_seconds():
        return f"{tool} approval has expired"
    if summary.get("consumed_at"):
        return f"{tool} approval has already been used"
    stages = row.get("stages") or []
    if stages and any(s.get("status") != "approved" or not s.get("decided_by") for s in stages):
        return f"{tool} has unapproved approval stages"

    from session_svc.approvals.policy_matching import _args_digest, call_digest
    from session_svc.config.tool_arguments import canonical_tool_args

    approved_args = summary.get("args")
    if not isinstance(approved_args, dict):
        return f"{tool} approval is missing bound arguments"
    approved_call_id = str(summary.get("call_id") or "").strip()
    if approved_call_id != call_id:
        return f"{tool} approval call_id does not match this invocation"
    canon_approved = canonical_tool_args(tool, approved_args)
    expected_digest = (
        call_digest(canon_approved, approved_call_id) if approved_call_id else _args_digest(canon_approved)
    )
    if row.get("args_digest") != expected_digest:
        return f"{tool} approval digest does not match bound arguments"
    if CURRENT_REQUEST_SCOPE.get() is not None:
        actual_args, conflict_err = _extract_actual_request_args_strict()
        if conflict_err:
            return f"{tool} request rejected ({conflict_err})"
        if not _args_match_approved(tool, actual_args, approved_args):
            return f"{tool} request arguments do not match the approved call"

    conn.execute(
        """update approval
              set summary = coalesce(summary, '{}'::jsonb) || %s::jsonb
            where approval_id = %s""",
        (json.dumps({"consumed_at": datetime.now(UTC).isoformat()}), approval_id),
    )
    if consumed_in_req is not None:
        consumed_in_req.add(approval_id)
    return None


def require_promoted_tool_approval(conn, task: dict, tool: str) -> None:
    """Enforce approval server-side when a read/draft tool has been promoted to ``required`` (H1/H-6/H-7)."""
    denial = promoted_tool_approval_denial(conn, task, tool)
    if denial is not None:
        raise HTTPException(403, denial)
