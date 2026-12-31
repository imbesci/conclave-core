from __future__ import annotations

import re

_DIVISION_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_]{1,48}$")


_SPACE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,60}$")


_TOOL_PATTERN_RE = re.compile(r"^[a-z0-9_-]+\.(\*|[a-z0-9_-]+)$")


_VALID_AGENT_ROLES = {"lead", "subagent", "analyst", "researcher", "reviewer"}


_PROMPT_ROLES = {
    "lead",
    "subagent",
    "researcher",
    "reviewer",
    "analyst",
    "extractor",
    "checker",
    "watcher",
    "mode_sandbox",
    "mode_research",
    "mode_audit",
}


_MAX_SYSTEM_PROMPT_CHARS = 32_000


_VALID_BARRIERS = {"public", "private"}


_BARRIER_RE = re.compile(r"^[a-z0-9][a-z0-9:_-]{0,63}$")


def is_valid_barrier(value: str | None) -> bool:
    if value is None:
        return True
    cleaned = value.strip().lower()
    return bool(cleaned) and cleaned != "none" and bool(_BARRIER_RE.fullmatch(cleaned))
