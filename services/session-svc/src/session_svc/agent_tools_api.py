"""Canonical manifest of core-served agent feature tools (consumed by conclave-agents).

Serves a single source of truth for the 21 feature tools answered directly by session-svc
(`scenarios.*`, `diagrams.*`, `grids.*`, `monitors.*`, `workflow_state.*`, `digest.*`, `events.emit`)
so the agent harness does not duplicate JSON schemas and REST endpoint glue per tool.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from conclave_service import AppCaller
from fastapi import APIRouter

_MANIFEST_PATH = Path(__file__).with_name("agent_tools_manifest.json")
AGENT_TOOLS_MANIFEST: list[dict[str, Any]] = json.loads(_MANIFEST_PATH.read_text(encoding="utf-8"))


def build_agent_tools_router() -> APIRouter:
    router = APIRouter()

    @router.get("/v1/agent-tools/manifest")
    def agent_tools_manifest(_=AppCaller) -> dict[str, Any]:
        return {"version": 1, "tools": AGENT_TOOLS_MANIFEST}

    return router
