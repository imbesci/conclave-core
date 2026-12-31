"""Tests for Live Presence/Typing, Pinned Room Context/Memory, Skills & Templates, and Document/Playbook Diffs."""

from __future__ import annotations

from contextlib import contextmanager

from tests.conftest import ok


@contextmanager
def _platform_override(s, **overrides):
    ok(s.post("/v1/config/platform", json={"actor": "rex_l", "reason": "test override", **overrides}))
    try:
        yield
    finally:
        ok(
            s.post(
                "/v1/config/platform",
                json={"actor": "rex_l", "reason": "restore", **{k: [] for k in overrides}},
            )
        )
