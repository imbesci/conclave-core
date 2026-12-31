from __future__ import annotations

import json
from typing import Any, Literal

from session_svc.access.permissions import can_any
from session_svc.approvals.tool_approvals.defaults import (
    TOOL_APPROVAL_DEFAULTS,
    TOOL_REQUIRED_PERMISSIONS,
    ApprovalMode,
    default_tool_approval_mode,
)
from session_svc.approvals.tool_approvals.modes import get_tool_approval_override


def _apply_override_in_tx(
    conn,
    *,
    tool: str,
    mode: Literal["required", "none", "default"],
    actor: str,
    reason: str = "",
) -> dict[str, Any]:
    default_mode = default_tool_approval_mode(tool)
    clean_reason = reason.replace("\x00", "").strip()[:400]
    conn.execute("select set_config('conclave.actor', %s, true)", (actor,))
    if mode == "default" or mode == default_mode:
        existed = conn.execute(
            "delete from tool_approval_override where tool = %s returning mode",
            (tool,),
        ).fetchone()
        if existed:
            conn.execute(
                """insert into audit_event (stream, record_id, op, record)
                   values ('tool_approval', %s, 'reset', %s)""",
                (
                    tool,
                    json.dumps(
                        {
                            "actor": actor,
                            "tool": tool,
                            "previous_mode": existed["mode"],
                            "effective_mode": default_mode,
                            "reason": clean_reason,
                        }
                    ),
                ),
            )
        return {
            "tool": tool,
            "default_mode": default_mode,
            "override_mode": None,
            "effective_mode": default_mode,
            "overridden": False,
            "reason": "",
            "updated_by": None,
            "updated_at": None,
        }
    prev = get_tool_approval_override(conn, tool)
    prev_mode = prev["mode"] if prev else default_mode
    row = conn.execute(
        """insert into tool_approval_override (tool, mode, updated_by, reason, updated_at)
           values (%s, %s, %s, %s, now())
           on conflict (tool) do update
             set mode = excluded.mode,
                 updated_by = excluded.updated_by,
                 reason = excluded.reason,
                 updated_at = now()
           returning *""",
        (tool, mode, actor, clean_reason),
    ).fetchone()
    op = "promote" if mode == "required" else "unpromote"
    conn.execute(
        """insert into audit_event (stream, record_id, op, record)
           values ('tool_approval', %s, %s, %s)""",
        (
            tool,
            op,
            json.dumps(
                {
                    "actor": actor,
                    "tool": tool,
                    "previous_mode": prev_mode,
                    "effective_mode": mode,
                    "default_mode": default_mode,
                    "reason": clean_reason,
                }
            ),
        ),
    )
    return {
        "tool": tool,
        "default_mode": default_mode,
        "override_mode": row["mode"],
        "effective_mode": row["mode"],
        "overridden": True,
        "reason": row["reason"],
        "updated_by": row["updated_by"],
        "updated_at": row["updated_at"],
    }


def list_tool_approval_modes(conn, viewer: str) -> list[dict[str, Any]]:
    from session_svc.agents.agent_tools_api import AGENT_TOOLS_MANIFEST
    from session_svc.agents.tool_catalog import tool_catalog

    manifest_desc = {t["name"]: t.get("description", "") for t in AGENT_TOOLS_MANIFEST}
    overrides = {
        r["tool"]: dict(r)
        for r in conn.execute(
            "select tool, mode, updated_by, reason, updated_at from tool_approval_override"
        ).fetchall()
    }
    can_manage = can_any(conn, viewer, "policies.platform", "policies.compliance")
    items: list[dict[str, Any]] = []
    seen: set[str] = set()
    for srv in tool_catalog(conn):
        for t in srv["tools"]:
            name = t["name"]
            if name in seen:
                continue
            seen.add(name)
            default_mode = default_tool_approval_mode(name)
            ov = overrides.get(name)
            eff_mode: ApprovalMode = ov["mode"] if ov else default_mode
            items.append(
                {
                    "tool": name,
                    "server_id": srv["server_id"],
                    "server_label": srv["label"],
                    "label": t["label"],
                    "description": manifest_desc.get(name, srv.get("about", "")),
                    "default_mode": default_mode,
                    "override_mode": ov["mode"] if ov else None,
                    "effective_mode": eff_mode,
                    "overridden": ov is not None,
                    "uses_temporal": eff_mode == "required",
                    "reason": ov["reason"] if ov else "",
                    "updated_by": ov["updated_by"] if ov else None,
                    "updated_at": ov["updated_at"] if ov else None,
                    "can_toggle": can_manage,
                    "required_permissions": list(TOOL_REQUIRED_PERMISSIONS.get(name, ())),
                }
            )
    _EXTRA_SERVER_LABELS = {"digest": "Daily Digest"}
    for name, default_mode in TOOL_APPROVAL_DEFAULTS.items():
        if name in seen:
            continue
        seen.add(name)
        srv_id, leaf = name.split(".", 1)
        ov = overrides.get(name)
        eff_mode = ov["mode"] if ov else default_mode
        items.append(
            {
                "tool": name,
                "server_id": srv_id,
                "server_label": _EXTRA_SERVER_LABELS.get(srv_id, srv_id.replace("_", " ").capitalize()),
                "label": leaf.replace("_", " ").capitalize(),
                "description": manifest_desc.get(name, ""),
                "default_mode": default_mode,
                "override_mode": ov["mode"] if ov else None,
                "effective_mode": eff_mode,
                "overridden": ov is not None,
                "uses_temporal": eff_mode == "required",
                "reason": ov["reason"] if ov else "",
                "updated_by": ov["updated_by"] if ov else None,
                "updated_at": ov["updated_at"] if ov else None,
                "can_toggle": can_manage,
                "required_permissions": list(TOOL_REQUIRED_PERMISSIONS.get(name, ())),
            }
        )
    return items
