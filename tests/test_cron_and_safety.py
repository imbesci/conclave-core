"""Unit tests for unified cron semantics (N/step, DST fall-back, leap day) and JSON safety middleware."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime

import pytest


@pytest.mark.parametrize(
    ("expr", "tz", "after", "expected"),
    [
        (
            "5/15 * * * *",
            "UTC",
            datetime(2026, 6, 1, 12, 6, tzinfo=UTC),
            datetime(2026, 6, 1, 12, 20, tzinfo=UTC),
        ),
        (
            "0 9/4 * * *",
            "UTC",
            datetime(2026, 6, 1, 9, 1, tzinfo=UTC),
            datetime(2026, 6, 1, 13, 0, tzinfo=UTC),
        ),
        (
            "*/10 * * * *",
            "America/New_York",
            datetime(2026, 11, 1, 6, 30, tzinfo=UTC),
            datetime(2026, 11, 1, 7, 0, tzinfo=UTC),
        ),
        (
            "0 0 29 2 *",
            "UTC",
            datetime(2026, 1, 1, 0, 0, tzinfo=UTC),
            datetime(2028, 2, 29, 0, 0, tzinfo=UTC),
        ),
    ],
)
def test_cron_edge_cases(expr: str, tz: str, after: datetime, expected: datetime):
    from session_svc.automation.cron import next_cron_time, validate_cron

    validate_cron(expr)
    got = next_cron_time(expr, tz, after=after)
    assert got == expected


def test_json_safety_middleware_rejects_duplicate_content_type_nul_smuggling(apps):
    """L1: duplicate Content-Type headers cannot bypass _JsonSafetyMiddleware NUL-byte rejection."""
    from conclave_service import _JsonSafetyMiddleware

    called = False

    async def inner(_scope, _receive, send):
        nonlocal called
        called = True
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})

    mw = _JsonSafetyMiddleware(inner)
    sent: list[dict] = []

    async def run():
        body_sent = False

        async def receive():
            nonlocal body_sent
            if not body_sent:
                body_sent = True
                return {"type": "http.request", "body": b'{"text":"bad\\u0000text"}', "more_body": False}
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(msg):
            sent.append(msg)

        scope = {
            "type": "http",
            "method": "POST",
            "path": "/v1/spaces/sp_1/comments",
            "query_string": b"",
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-type", b"text/plain"),
            ],
        }
        await mw(scope, receive, send)

    asyncio.run(run())
    assert called is False
    assert sent[0]["status"] == 400
