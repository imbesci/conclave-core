from __future__ import annotations

import logging
import zlib
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal

from conclave_service import require_caller_roles

from session_svc.automation.events import settings as events_settings

log = logging.getLogger("conclave.launches")


AgentsCaller = require_caller_roles(
    "agents:conclave-agents-worker", "agents:conclave-agents-api", "core:conclave-core"
)


RECLAIM_SECONDS = 120


MAX_ATTEMPTS = 3


START_WINDOW_SECONDS = 24 * 3600


MAX_START_DELAY_SECONDS = 300


MAX_HANDLE_ATTEMPTS = events_settings.MAX_EVENT_ATTEMPTS


MAX_SCHEMA_BYTES = 40_000


MAX_RESULT_BYTES = 400_000


_CLAIM_LOCK_KEY = zlib.crc32(b"conclave.launches.claim")


@dataclass(frozen=True)
class Outcome:
    """How one background run ended. ``result`` is set only when ``status`` is ``done``."""

    purpose: str
    purpose_ref: str
    status: Literal["done", "failed", "cancelled"]
    space_id: str
    requested_by: str
    task_id: str | None = None
    launch_id: str | None = None
    epoch: int | None = None
    result: Any = None
    error: str | None = None
    label_ids: list[int] = field(default_factory=list)
    usage: dict[str, Any] = field(default_factory=dict)


_HANDLERS: dict[str, Callable[[Any, Outcome], None]] = {}


def on_result(purpose: str) -> Callable:
    """Register ``fn(conn, outcome)`` for a purpose. It must be safe to call twice for the same outcome."""

    def register(fn: Callable[[Any, Outcome], None]) -> Callable[[Any, Outcome], None]:
        _HANDLERS[purpose] = fn
        return fn

    return register


def _handle(conn, outcome: Outcome) -> None:
    fn = _HANDLERS.get(outcome.purpose)
    if fn is None:
        log.error("no result handler for purpose %s (%s)", outcome.purpose, outcome.purpose_ref)
        return
    fn(conn, outcome)
