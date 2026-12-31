"""Comprehensive tests for Phases 0-4 of the Autonomous Agent Memory system.

Covers all 10 locked architectural decisions, Phase 0 same-session foundations,
IFC / zero-god-mode / Teams-bridge / private_to_owner privacy boundaries,
MINJA anti-poisoning, N=2 salience graduation, hybrid FTS+trgm+vector recall,
live version-pinned sharing, 4-eyes room directives, division publication,
WORM hash-only audit for personal/session memories, retroactive reclassification,
and hygiene expiry.
"""

from __future__ import annotations

from tests.conftest import ok


def _create_message(
    s,
    space_id: str,
    author: str,
    text: str,
    *,
    thread_root_id: str | None = None,
    kind: str = "chat",
    task_id: str | None = None,
) -> dict:
    payload: dict = {
        "author": author,
        "kind": kind,
        "body": {"prompt": text} if kind == "task" else {"text": text},
    }
    if thread_root_id:
        payload["thread_root_id"] = thread_root_id
    if task_id:
        payload["task_id"] = task_id
    return ok(s.post(f"/v1/spaces/{space_id}/messages", json=payload), (200, 201))
