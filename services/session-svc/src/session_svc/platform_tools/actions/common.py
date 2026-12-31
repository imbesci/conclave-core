from __future__ import annotations

import os
from typing import Annotated, Any

import httpx
from conclave_db.service_auth import outbound_headers
from fastapi import HTTPException
from pydantic import StringConstraints

from session_svc.access.permissions import permission_scopes
from session_svc.approvals.tool_approvals.defaults import TOOL_REQUIRED_PERMISSIONS
from session_svc.platform_tools.task_access import is_alone

_MAX_FOLDER_IMPORT_BYTES = 25 * 1024 * 1024


ShortStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)]


OptShort = Annotated[str, StringConstraints(strip_whitespace=True, max_length=120)]


def _require_operator_tool(conn, task: dict, space: dict, tool: str) -> None:
    """Enforce private personal session + RBAC permission for admin.* and compliance.* action tools."""
    if not is_alone(conn, space):
        raise HTTPException(
            403,
            "Admin and compliance tools only work in your private personal session so privileged data cannot leak into shared rooms.",
        )
    perms = TOOL_REQUIRED_PERMISSIONS.get(tool) or ()
    person = task["requested_by"]
    if perms and not any(permission_scopes(conn, person, perm) for perm in perms):
        raise HTTPException(403, f"you lack the required permission to use {tool}")


def _edge_internal_post(path: str, payload: dict[str, Any]) -> dict[str, Any] | None:
    edge_url = os.environ.get("CONCLAVE_EDGE_URL", "").strip().rstrip("/")
    if not edge_url:
        return None
    headers = outbound_headers("conclave-core")
    try:
        resp = httpx.post(f"{edge_url}{path}", json=payload, headers=headers, timeout=45.0)
    except httpx.HTTPError as exc:
        raise HTTPException(502, f"edge file-source helper unavailable: {exc}") from exc
    if resp.status_code >= 400:
        detail: Any
        try:
            detail = resp.json().get("detail", resp.text)
        except (ValueError, AttributeError):
            detail = resp.text
        raise HTTPException(resp.status_code, detail)
    return resp.json()
