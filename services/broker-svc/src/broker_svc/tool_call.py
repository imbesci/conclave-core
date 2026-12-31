from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import psycopg
from conclave_contracts import TaskTokenRequest

_WRITING_TOOLS = ("crm.create_note", "docs.publish")

_APPROVED_BY_THEIR_SERVER = frozenset(
    {
        "sandbox.export",
        "sandbox.snapshot",
        "sandbox.office_preview_slides",
        "sandbox.office_create",
        "sandbox.office_mutate",
        "sandbox.render_deliverable",
        *_WRITING_TOOLS,
    }
)


@dataclass(frozen=True)
class ToolCall:
    """The call a token is asked for, with what it may change and whether a person must approve it."""

    request: TaskTokenRequest
    server: str
    connector: dict[str, Any] | None
    approval_mode: str | None

    @property
    def tool(self) -> str:
        return self.request.tool

    @property
    def leaf(self) -> str:
        return self.tool.split(".", 1)[-1]

    @property
    def needs_approval(self) -> bool:
        if self.approval_mode in ("required", "none"):
            return self.approval_mode == "required"
        return self._always_writes

    @property
    def writes(self) -> bool:
        if self._always_writes:
            return True
        if not self.connector or self.connector.get("access_mode") != "read_write":
            return False
        safe_tools = self.connector.get("replay_safe_tools") or []
        return self.tool not in safe_tools and self.leaf not in safe_tools

    @property
    def checks_approval_here(self) -> bool:
        """Whether the broker itself checks the approval, for tools whose own server doesn't."""
        return (
            self.approval_mode == "required"
            and self.server != "actions"
            and self.tool not in _APPROVED_BY_THEIR_SERVER
        )

    @property
    def _always_writes(self) -> bool:
        return self.server == "actions" or self.tool in _WRITING_TOOLS


def load_approval_mode(conn, tool: str) -> str | None:
    """The administrator's rule for this tool, "required" when it can't be read."""
    try:
        row = conn.execute(
            "select mode from tool_approval_override where tool = %s",
            (tool,),
        ).fetchone()
    except psycopg.errors.UndefinedTable:
        return None
    except Exception:
        return "required"
    return row["mode"] if row else None
