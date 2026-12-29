"""Work that Temporal looks after until it is over: approvals with reminders and deadlines, and jobs made of agent runs.

Core keeps the state and makes every change in its own transaction. When to look again is up to a workflow, one per piece
of work. A feature says with ``supervise`` what is still open; the agents service reads that list and sees to it that each
item has its workflow. The rows themselves are therefore the queue: a start that failed, a signal that got lost or a
workflow that died is made good the next time the list is read, and nothing has to be written down twice.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from conclave_db import Database
from conclave_service import require_caller_roles
from fastapi import APIRouter, HTTPException

AgentsCaller = require_caller_roles("agents:conclave-agents-worker", "agents:conclave-agents-api", "core:conclave-core")
MIN_SECONDS = 5.0  # between two looks at the same job


@dataclass(frozen=True)
class Kind:
    # The open items, as rows of ``id`` and ``rev``. A new ``rev`` wakes the item's workflow.
    open: Callable[[Any], list[dict]]
    # Ends what ran out of time. Returns the seconds until the next look, or None when the item is over.
    tend: Callable[[Any, str], float | None] | None = None


_KINDS: dict[str, Kind] = {}


def supervise(kind: str, *, open: Callable, tend: Callable | None = None) -> None:
    _KINDS[kind] = Kind(open, tend)


def open_work(conn) -> list[dict]:
    return [{"kind": name, "id": r["id"], "rev": r["rev"]} for name, kind in _KINDS.items() for r in kind.open(conn)]


def tend(conn, kind: str, item_id: str) -> float | None:
    known = _KINDS.get(kind)
    if known is None or known.tend is None:
        raise HTTPException(404, "unknown kind of work")
    seconds = known.tend(conn, item_id)
    return None if seconds is None else max(MIN_SECONDS, float(seconds))


def build_supervised_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/supervised")
    def list_open(_=AgentsCaller) -> list[dict]:
        with db.tx() as conn:
            return open_work(conn)

    @router.post("/v1/supervised/{kind}/{item_id}/tend")
    def tend_item(kind: str, item_id: str, _=AgentsCaller) -> dict:
        with db.tx() as conn:
            return {"again_in": tend(conn, kind, item_id)}

    return router
