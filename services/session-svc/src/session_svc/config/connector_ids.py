"""Shared validation, RBAC role helpers, platform config lookup, and static/live tool policy checks."""

from __future__ import annotations

import re

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,48}$")


_SERVER_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{1,23}$")


_BUILTIN_MCP_SERVERS = frozenset({"store1", "docs", "crm", "actions", "sandbox"})


_RESERVED_CONNECTOR_IDS = frozenset(
    {
        "conclave",
        "room_files",
        "grids",
        "question_sets",
        "scenarios",
        "calculators",
        "diagrams",
        "pages",
        "widgets",
        "monitors",
        "artifacts",
        "history",
        "skills",
        "workflows",
        "playbooks",
        "memory",
        "diffs",
        "comments",
        "reviews",
        "verification",
        "signoff",
        "file_sources",
        "notifications",
        "admin",
        "compliance",
        "delegate",
        "tool_search",
        "codemode",
        "workflow_state",
        "digest",
        "events",
    }
)
