from __future__ import annotations

import os
from typing import Any

import httpx
from conclave_db.service_auth import outbound_headers
from fastapi import HTTPException

from session_svc.access.permissions import can_any, permission_scopes
from session_svc.config.tool_policy import check_tool_policy_allowed
from session_svc.files.room_files import active_task
from session_svc.platform_tools.task_access import check_person, is_alone

ALL_BRIEF_SECTIONS = ("waiting", "alerts", "mentions", "finished", "monitors", "grids", "today")


MAX_READ_ITEM_CHARS = 16_000


def _edge_url() -> str:
    return os.environ.get("CONCLAVE_EDGE_URL", "").strip().rstrip("/")


def _edge_headers() -> dict[str, str]:
    return outbound_headers("conclave-core")


def _call_edge(
    method: str, path: str, *, payload: dict[str, Any] | None = None, timeout: float = 30.0
) -> dict | None:
    base = _edge_url()
    if not base:
        return None
    try:
        r = httpx.request(method, f"{base}{path}", headers=_edge_headers(), json=payload, timeout=timeout)
        if r.status_code >= 400:
            detail = ""
            try:
                body = r.json()
                detail = str(body.get("detail") or body)
            except (ValueError, AttributeError):
                detail = r.text[:300]
            raise HTTPException(r.status_code, detail or f"edge error {r.status_code}")
        return r.json()
    except HTTPException:
        raise
    except httpx.HTTPError as exc:
        raise HTTPException(502, f"edge service unreachable: {exc}") from exc


def _require_task_tool(conn, task_id: str, tool: str) -> tuple[dict, dict, int, set[int]]:
    task, space, min_epoch, permitted = active_task(conn, task_id)
    blocked = check_tool_policy_allowed(conn, task, space, tool)
    if blocked is not None:
        raise HTTPException(403, blocked)
    from session_svc.approvals.tool_approvals.verification import require_promoted_tool_approval

    require_promoted_tool_approval(conn, task, tool)
    return task, space, min_epoch, permitted


def _require_operator_task(conn, task_id: str, tool: str, *perms: str) -> tuple[dict, dict, str]:
    """Operator/compliance tools require an active human principal in a private personal session + RBAC permission."""
    task, space, _min_ep, _permitted = _require_task_tool(conn, task_id, tool)
    who = check_person(conn, task, space, tool)
    if not is_alone(conn, space):
        raise HTTPException(
            403,
            "Platform admin and compliance tools only work in your private personal session so privileged data cannot leak into shared rooms.",
        )
    if perms and not can_any(conn, who.principal_id, *perms):
        has_scoped = any(bool(permission_scopes(conn, who.principal_id, p)) for p in perms)
        if not has_scoped:
            raise HTTPException(403, f"you lack the required permission ({', '.join(perms)}) for {tool}")
    return task, space, who.principal_id
