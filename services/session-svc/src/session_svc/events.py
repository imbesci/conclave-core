"""The one stream of "something happened" that features react to.

Database triggers write ``domain_event`` for files, artifacts, messages, comments, approvals and finished tasks (see
migration 0018), so no code path can forget to. Events carry ids and labels, never content: a consumer re-reads what it
needs under its own permission checks. Data services report warehouse and document changes through ``POST /v1/events``.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from typing import Any

from conclave_db import Database
from conclave_service import ServiceCaller
from fastapi import APIRouter
from pydantic import BaseModel, Field

RETENTION_DAYS = 30
EXTERNAL_KINDS = {"data.changed", "document.added", "document.changed"}


def emit(
    conn,
    kind: str,
    *,
    ref_id: str = "",
    space_id: str | None = None,
    epoch: int | None = None,
    actor: str | None = None,
    label_ids: Iterable[int] = (),
    payload: dict[str, Any] | None = None,
) -> int:
    """Record an event the triggers don't cover. Ids and labels only: never put content in ``payload``."""
    row = conn.execute(
        """insert into domain_event (kind, space_id, epoch, actor, ref_id, label_ids, payload)
           values (%s, %s, %s, %s, %s, %s, %s) returning event_id""",
        (kind, space_id, epoch, actor, ref_id, sorted(set(label_ids)), json.dumps(payload or {}, default=str)),
    ).fetchone()
    return int(row["event_id"])


def drain(
    conn,
    consumer: str,
    *,
    kinds: Iterable[str] | None = None,
    payload_eq: dict[str, Any] | None = None,
    limit: int = 200,
) -> list[dict]:
    """Return the next events for ``consumer`` and move its cursor, all in the caller's transaction.

    Handle them in the same transaction: if it rolls back, the cursor rolls back too, so nothing is lost. Ordering by
    transaction id and stopping at the oldest open transaction means a slow writer's event is never skipped. A new
    consumer starts at the present. Returns nothing if another replica is draining for the same consumer.
    """
    xmin = conn.execute("select pg_snapshot_xmin(pg_current_snapshot())::text as x").fetchone()["x"]
    conn.execute(
        """insert into domain_event_cursor (consumer, last_txid)
           values (%s, %s::xid8) on conflict (consumer) do nothing""",
        (consumer, xmin),
    )
    cur = conn.execute(
        "select last_txid::text as last_txid, last_event from domain_event_cursor where consumer = %s for update skip locked",
        (consumer,),
    ).fetchone()
    if not cur:
        return []
    wanted = sorted(set(kinds)) if kinds is not None else None
    if wanted is None and not payload_eq:
        rows = conn.execute(
            """
            select event_id, txid::text as txid, kind, space_id, epoch, actor, ref_id, label_ids, payload, created_at
            from domain_event
            where (txid, event_id) > (%s::xid8, %s) and txid < %s::xid8
            order by txid, event_id
            limit %s
            """,
            (cur["last_txid"], cur["last_event"], xmin, limit),
        ).fetchall()
        end = (rows[-1]["txid"], rows[-1]["event_id"]) if rows else None
    else:
        clauses = ["(txid, event_id) > (%s::xid8, %s)", "txid < %s::xid8"]
        params: list[Any] = [cur["last_txid"], cur["last_event"], xmin]
        if wanted is not None:
            clauses.append("kind = any(%s)")
            params.append(wanted)
        if payload_eq:
            clauses.append("payload @> %s::jsonb")
            params.append(json.dumps(payload_eq))
        params.append(limit)
        rows = conn.execute(
            f"""
            select event_id, txid::text as txid, kind, space_id, epoch, actor, ref_id, label_ids, payload, created_at
            from domain_event
            where {" and ".join(clauses)}
            order by txid, event_id
            limit %s
            """,
            tuple(params),
        ).fetchall()
        if len(rows) == limit:
            end = (rows[-1]["txid"], rows[-1]["event_id"])
        else:
            tail = conn.execute(
                """
                select txid::text as txid, event_id from domain_event
                where (txid, event_id) > (%s::xid8, %s) and txid < %s::xid8
                order by txid desc, event_id desc limit 1
                """,
                (cur["last_txid"], cur["last_event"], xmin),
            ).fetchone()
            end = (tail["txid"], tail["event_id"]) if tail else None
    if end:
        conn.execute(
            "update domain_event_cursor set last_txid = %s::xid8, last_event = %s, updated_at = now() where consumer = %s",
            (end[0], end[1], consumer),
        )
    return rows


def prune(conn) -> int:
    return conn.execute(
        "delete from domain_event where created_at < now() - make_interval(days => %s)", (RETENTION_DAYS,)
    ).rowcount


class ExternalEvent(BaseModel):
    kind: str
    ref_id: str = Field(max_length=300)
    label_ids: list[int] = Field(default_factory=list, max_length=200)
    payload: dict[str, Any] = Field(default_factory=dict)


class ExternalEvents(BaseModel):
    events: list[ExternalEvent] = Field(max_length=500)


def build_events_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/events", status_code=202)
    def record_external_events(body: ExternalEvents, _=ServiceCaller) -> dict:
        """Data services say which records or documents changed, so monitors can react. Unknown kinds are ignored."""
        taken = 0
        with db.tx() as conn:
            for e in body.events:
                if e.kind in EXTERNAL_KINDS:
                    emit(conn, e.kind, ref_id=e.ref_id, label_ids=e.label_ids, payload=e.payload)
                    taken += 1
        return {"recorded": taken}

    return router
