"""Integration tests for the 71 internal platform/MCP tools and promote/unpromote tool approval overrides."""

from __future__ import annotations

from tests.conftest import ok


def _register_full_lead(s, role: str) -> str:
    """Register an isolated expanded lead agent definition carrying all internal platform tools."""
    ok(
        s.post(
            "/v1/agent-definitions",
            json={
                "role": role,
                "version": 1,
                "description": "Full platform lead",
                "tools": [
                    "store1.*",
                    "docs.*",
                    "crm.*",
                    "actions.*",
                    "room_files.*",
                    "artifacts.*",
                    "history.*",
                    "grids.*",
                    "question_sets.*",
                    "monitors.*",
                    "scenarios.*",
                    "calculators.*",
                    "diagrams.*",
                    "workflows.*",
                    "skills.*",
                    "playbooks.*",
                    "memory.*",
                    "diffs.*",
                    "comments.*",
                    "reviews.*",
                    "verification.*",
                    "signoff.*",
                    "file_sources.*",
                    "digest.*",
                    "notifications.*",
                    "conclave.*",
                    "admin.*",
                    "compliance.*",
                    "sandbox.*",
                ],
                "delegates": ["subagent"],
                "model_tier": "lead",
                "instructions": "test",
                "max_turns": 20,
            },
        )
    )
    return role
