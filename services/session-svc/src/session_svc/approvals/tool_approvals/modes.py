from __future__ import annotations

from typing import Any

import psycopg
from conclave_contracts import server_of_tool
from fastapi import HTTPException

from session_svc.approvals.tool_approvals.defaults import (
    TOOL_APPROVAL_DEFAULTS,
    ApprovalMode,
    default_tool_approval_mode,
)


def get_tool_approval_override(conn, tool: str) -> dict[str, Any] | None:
    try:
        row = conn.execute(
            "select tool, mode, updated_by, reason, updated_at from tool_approval_override where tool = %s",
            (tool,),
        ).fetchone()
    except psycopg.errors.UndefinedTable:
        return None
    except Exception:
        return {
            "tool": tool,
            "mode": "required",
            "updated_by": None,
            "reason": "fail-closed on override lookup error",
            "updated_at": None,
        }
    return dict(row) if row else None


def effective_tool_approval_mode(conn, tool: str) -> ApprovalMode:
    override = get_tool_approval_override(conn, tool)
    if override and override.get("mode") in ("required", "none"):
        return override["mode"]
    return default_tool_approval_mode(tool)


def requires_default_approval(conn, tool: str) -> bool:
    """True when ``tool`` requires human confirmation via Temporal (either by default or admin promotion)."""
    return effective_tool_approval_mode(conn, tool) == "required"


def _validate_tool_name(conn, tool: str) -> str:
    cleaned = tool.strip()
    try:
        server_of_tool(cleaned)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    if cleaned in TOOL_APPROVAL_DEFAULTS:
        return cleaned
    from session_svc.agents.tool_catalog import tool_catalog

    known = {t["name"] for s in tool_catalog(conn) for t in s["tools"]}
    if cleaned not in known:
        raise HTTPException(404, f"unknown tool {cleaned!r}")
    return cleaned
