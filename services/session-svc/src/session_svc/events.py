"""The one stream of "something happened" that features react to.

Database triggers write ``domain_event`` for files, artifacts, messages, comments, approvals and finished tasks (see
migration 0018), so no code path can forget to. Events carry ids and labels, never content: a consumer re-reads what it
needs under its own permission checks. Data services report warehouse and document changes through ``POST /v1/events``.

What workflows react to is in the same stream (migration 0061): a finished workflow is one more kind, and what comes
from outside (a webhook, an event a running agent emits) is kind ``bus.external`` with a ``source_id`` other than
``internal`` and the sender's own type in ``bus_event_type``. Those rows do carry a payload, so ``drain`` leaves them
out unless it is asked for them, and only ``session_svc.event_bus`` asks.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Iterable
from typing import Any

from conclave_db import Database
from conclave_service import ServiceCaller
from fastapi import APIRouter
from pydantic import BaseModel, Field

from .jobs import periodic

log = logging.getLogger("conclave.events")

RETENTION_DAYS = 30
MAX_EVENT_ATTEMPTS = 4
RETRY_AFTER_SECONDS = (10, 60, 300)  # long enough apart to outlast a restart or a passing lock
EXTERNAL_KINDS = {"data.changed", "document.added", "document.changed"}

# What a reader is given of each event; ``e`` is ``domain_event``. The columns from ``bus_event_id`` on are the
# workflow bus's (see ``session_svc.event_bus.as_bus_event``).
_COLUMNS = """e.event_id, e.txid::text as txid, e.kind, e.space_id, e.epoch, e.actor, e.ref_id, e.label_ids, e.payload,
              e.created_at, e.bus_event_id, e.source_id, e.bus_event_type, e.subject_ref, e.principal_id,
              e.trust_level, e.idempotency_key, e.causation_id, e.chain_depth, e.occurred_at"""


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
    idempotency_key: str = "",
) -> int:
    """Record an event the triggers don't cover. Ids and labels only: never put content in ``payload``.

    It is the platform's own event (``source_id`` stays ``internal``), and says so: the column's default is the
    cautious ``external_untrusted``. When ``idempotency_key`` is provided, duplicates on the same
    ``(source_id, space_id, idempotency_key)`` are ignored and ``0`` is returned.
    """
    if idempotency_key:
        row = conn.execute(
            """insert into domain_event (kind, space_id, epoch, actor, ref_id, label_ids, payload, trust_level, idempotency_key)
               values (%s, %s, %s, %s, %s, %s, %s, 'internal_verified', %s)
               on conflict (source_id, coalesce(space_id, ''), idempotency_key) where idempotency_key <> '' do nothing
               returning event_id""",
            (
                kind,
                space_id,
                epoch,
                actor,
                ref_id,
                sorted(set(label_ids)),
                json.dumps(payload or {}, default=str),
                idempotency_key[:200],
            ),
        ).fetchone()
        return int(row["event_id"]) if row else 0
    row = conn.execute(
        """insert into domain_event (kind, space_id, epoch, actor, ref_id, label_ids, payload, trust_level)
           values (%s, %s, %s, %s, %s, %s, %s, 'internal_verified') returning event_id""",
        (kind, space_id, epoch, actor, ref_id, sorted(set(label_ids)), json.dumps(payload or {}, default=str)),
    ).fetchone()
    return int(row["event_id"])


def _horizon(conn) -> str:
    """Every transaction below this one that could have written an event has ended.

    The server's own oldest transaction is not used as it is: sessions of the other databases on the instance can't
    write here, and one of them left open would hold up every event. ``pg_locks`` shows which database an open
    transaction belongs to; one it doesn't show (just ended, or prepared) counts as ours.
    """
    return conn.execute(
        """
        with s as materialized (select pg_current_snapshot() as snap),
        elsewhere as materialized (
          select l.transactionid::text as xid from pg_locks l join pg_stat_activity a using (pid)
          where l.locktype = 'transactionid' and l.mode = 'ExclusiveLock' and l.granted
            and a.datid <> (select oid from pg_database where datname = current_database())
        )
        select least(
                 (select min(x::text::numeric) from s, pg_snapshot_xip(s.snap) x
                  where not exists (select 1 from elsewhere e where e.xid = x::xid::text)),
                 pg_snapshot_xmax(s.snap)::text::numeric,
                 pg_current_xact_id_if_assigned()::text::numeric
               )::text as x
        from s
        """
    ).fetchone()["x"]


def drain(
    conn,
    consumer: str,
    *,
    kinds: Iterable[str] | None = None,
    payload_eq: dict[str, Any] | None = None,
    limit: int = 200,
    include_external: bool = False,
) -> list[dict]:
    """Return the next events for ``consumer`` and move its cursor, all in the caller's transaction.

    Handle them in the same transaction: if it rolls back, the cursor rolls back too, so nothing is lost. Ordering by
    transaction id and stopping at the oldest open transaction of this database means a slow writer's event is never
    skipped. A new consumer starts at the present. Returns nothing if another replica is draining for the same consumer.

    Only the platform's own events are returned (``source_id = 'internal'``) unless ``include_external`` is set: what
    a webhook or an agent sent is passed over, whatever it calls itself.
    """
    # Fast path for idle polling ticks: if this consumer already has a cursor and no newer event is visible in
    # domain_event_order_idx, avoid hitting pg_locks/pg_stat_activity, INSERT ON CONFLICT, and FOR UPDATE locks.
    existing_cur = conn.execute(
        "select last_txid::text as last_txid, last_event from domain_event_cursor where consumer = %s",
        (consumer,),
    ).fetchone()
    if existing_cur is not None and not conn.execute(
        "select 1 from domain_event where (txid, event_id) > (%s::xid8, %s) limit 1",
        (existing_cur["last_txid"], existing_cur["last_event"]),
    ).fetchone():
        return []

    xmin = _horizon(conn)
    if existing_cur is None:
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
    clauses = ["(e.txid, e.event_id) > (%s::xid8, %s)", "e.txid < %s::xid8"]
    params: list[Any] = [cur["last_txid"], cur["last_event"], xmin]
    if not include_external:
        clauses.append("e.source_id = 'internal'")
    if wanted is not None:
        clauses.append("e.kind = any(%s)")
        params.append(wanted)
    if payload_eq:
        clauses.append("e.payload @> %s::jsonb")
        params.append(json.dumps(payload_eq))
    passes_over = len(clauses) > 2  # some events in the range are not returned, and the cursor moves past them too
    rows = conn.execute(
        f"""
        select {_COLUMNS}
        from domain_event e
        where {" and ".join(clauses)}
        order by e.txid, e.event_id
        limit %s
        """,
        (*params, limit),
    ).fetchall()
    if rows and (len(rows) == limit or not passes_over):
        end = (rows[-1]["txid"], rows[-1]["event_id"])
    elif passes_over:
        tail = conn.execute(
            """
            select txid::text as txid, event_id from domain_event
            where (txid, event_id) > (%s::xid8, %s) and txid < %s::xid8
            order by txid desc, event_id desc limit 1
            """,
            (cur["last_txid"], cur["last_event"], xmin),
        ).fetchone()
        end = (tail["txid"], tail["event_id"]) if tail else None
    else:
        end = None
    if end:
        conn.execute(
            "update domain_event_cursor set last_txid = %s::xid8, last_event = %s, updated_at = now() where consumer = %s",
            (end[0], end[1], consumer),
        )
    return rows


def record_failure(
    conn,
    consumer: str,
    event_id: int,
    exc: BaseException,
    *,
    max_attempts: int = MAX_EVENT_ATTEMPTS,
) -> tuple[int, str]:
    """Record one failed attempt to handle ``event_id`` for ``consumer`` and when to try next. Returns ``(attempts, status)``."""
    err = f"{type(exc).__name__}: {exc}"[:500]
    row = conn.execute(
        """
        insert into domain_event_failure (consumer, event_id, attempts, status, next_try_at, last_error, updated_at)
        values (%s, %s, 1, case when 1 >= %s then 'failed' else 'retry' end, now() + make_interval(secs => %s), %s, now())
        on conflict (consumer, event_id) do update
          set attempts = domain_event_failure.attempts + 1,
              status = case when domain_event_failure.attempts + 1 >= %s then 'failed' else 'retry' end,
              next_try_at = now() + make_interval(secs => (%s::int[])[least(domain_event_failure.attempts + 1, %s)]),
              last_error = excluded.last_error,
              updated_at = now()
        returning attempts, status
        """,
        (
            consumer, event_id, max_attempts, RETRY_AFTER_SECONDS[0], err, max_attempts,
            list(RETRY_AFTER_SECONDS), len(RETRY_AFTER_SECONDS),
        ),
    ).fetchone()
    return int(row["attempts"]), str(row["status"])


def consume(
    conn,
    consumer: str,
    handle: Callable[[Any, dict], Any],
    *,
    kinds: Iterable[str] | None = None,
    payload_eq: dict[str, Any] | None = None,
    limit: int = 200,
    max_attempts: int = MAX_EVENT_ATTEMPTS,
    on_give_up: Callable[[Any, dict, BaseException], None] | None = None,
    finish: Callable[[Any], dict[int, BaseException]] | None = None,
    include_external: bool = False,
) -> int:
    """Drain and retry events for ``consumer`` with a savepoint per event.

    One raising event rolls back only itself, is logged with its ids, and is retried up to ``max_attempts`` times, a
    little later each time, before staying recorded as ``failed`` (and optionally calling ``on_give_up``). Events after
    it are never blocked. ``finish`` does what is left once for all events together and returns the ids of events to
    try again because it couldn't. Returns the number of events attempted (including retries).
    """
    retries = conn.execute(
        f"""
        select {_COLUMNS}
        from domain_event_failure f
        join domain_event e using (event_id)
        where f.consumer = %s and f.status = 'retry' and f.next_try_at <= now()
          and (%s or e.source_id = 'internal')
        order by f.next_try_at, f.event_id
        limit %s
        for update of f skip locked
        """,
        (consumer, include_external, limit),
    ).fetchall()
    narrowing: dict[str, Any] = {} if payload_eq is None else {"payload_eq": payload_eq}
    if include_external:
        narrowing["include_external"] = True
    fresh = drain(conn, consumer, kinds=kinds, limit=limit, **narrowing)
    tracked: set[int] = set()
    if fresh:
        tracked = {
            int(r["event_id"])
            for r in conn.execute(
                "select event_id from domain_event_failure where consumer = %s and event_id = any(%s)",
                (consumer, [int(e["event_id"]) for e in fresh]),
            ).fetchall()
        }
    work: list[tuple[dict, bool]] = [({**r, "_retry": True}, True) for r in retries] + [
        (r, False) for r in fresh if int(r["event_id"]) not in tracked
    ]

    def failed(e: dict, exc: BaseException) -> None:
        attempts, status = record_failure(conn, consumer, int(e["event_id"]), exc, max_attempts=max_attempts)
        log.error(
            "consumer %s failed on event %s (%s ref=%s space=%s, attempt %d/%d -> %s)",
            consumer, e["event_id"], e["kind"], e["ref_id"], e["space_id"], attempts, max_attempts, status,
            exc_info=exc,
        )  # fmt: skip
        if status == "failed" and on_give_up is not None:
            try:
                with conn.transaction():
                    on_give_up(conn, e, exc)
            except Exception:
                log.exception(
                    "consumer %s give-up handler failed on event %s (%s ref=%s space=%s)",
                    consumer, e["event_id"], e["kind"], e["ref_id"], e["space_id"],
                )

    handled: list[tuple[dict, bool]] = []
    for e, is_retry in work:
        try:
            with conn.transaction():
                handle(conn, e)
        except Exception as exc:  # noqa: BLE001 - recorded, and tried again
            failed(e, exc)
        else:
            handled.append((e, is_retry))
    late = finish(conn) if finish is not None and handled else {}
    for e, is_retry in handled:
        if int(e["event_id"]) in late:
            failed(e, late[int(e["event_id"])])
        elif is_retry:
            conn.execute(
                "delete from domain_event_failure where consumer = %s and event_id = %s",
                (consumer, int(e["event_id"])),
            )
    return len(work)


def prune(conn) -> int:
    """Remove events older than the retention period. One that a workflow run names (``bus_event_id``) stays: what
    came from outside, a finished workflow, and an event of the room that a trigger matched."""
    return conn.execute(
        "delete from domain_event where created_at < now() - make_interval(days => %s) and bus_event_id is null",
        (RETENTION_DAYS,),
    ).rowcount


LATE_AFTER_SECONDS = 60


@periodic("events-late", seconds=60)
def warn_when_late(conn) -> int:
    """Notifications, checks and monitors all wait behind the oldest open transaction here, so say when one holds them up."""
    late = conn.execute(
        """select count(*)::int as n, coalesce(extract(epoch from now() - min(created_at)), 0)::int as seconds
           from domain_event where txid >= %s::xid8 and created_at < now() - make_interval(secs => %s)""",
        (_horizon(conn), LATE_AFTER_SECONDS),
    ).fetchone()
    if late["n"]:
        pids = conn.execute(
            """select array_agg(pid order by xact_start) as pids from pg_stat_activity
               where datname = current_database() and pid <> pg_backend_pid()
                 and xact_start < now() - make_interval(secs => %s)""",
            (LATE_AFTER_SECONDS,),
        ).fetchone()["pids"]
        log.warning(
            "%d events have waited up to %d s behind an open transaction (Postgres sessions %s)", late["n"], late["seconds"], pids
        )
    return late["n"]


class ExternalEvent(BaseModel):
    kind: str
    ref_id: str = Field(max_length=300)
    label_ids: list[int] = Field(default_factory=list, max_length=200)
    payload: dict[str, Any] = Field(default_factory=dict)
    idempotency_key: str = Field(default="", max_length=200)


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
                if e.kind in EXTERNAL_KINDS and emit(
                    conn,
                    e.kind,
                    ref_id=e.ref_id,
                    label_ids=e.label_ids,
                    payload=e.payload,
                    idempotency_key=e.idempotency_key,
                ):
                    taken += 1
        return {"recorded": taken}

    return router
