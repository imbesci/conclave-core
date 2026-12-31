"""Tests for multi-session Personal Workspace (working/needs_input/idle), encrypted write-only provider secrets,
live model_provider switching, and Microsoft Entra ID + ACG group atomic sync."""

from __future__ import annotations

from tests.conftest import ok


def _prompt(s, sid: str, author: str, prompt: str, task_id: str | None = None):
    body: dict = {"author": author, "kind": "task", "body": {"prompt": prompt}}
    if task_id:
        body["task_id"] = task_id
    return ok(s.post(f"/v1/spaces/{sid}/messages", json=body))
