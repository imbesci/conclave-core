from __future__ import annotations

import json
import logging
from collections.abc import Callable, Iterable
from typing import Any

from session_svc.automation.events.settings import _COLUMNS, MAX_EVENT_ATTEMPTS, RETRY_AFTER_SECONDS

log = logging.getLogger("conclave.events")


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
    existing_cur = conn.execute(
        "select last_txid::text as last_txid, last_event from domain_event_cursor where consumer = %s",
        (consumer,),
    ).fetchone()
    if (
        existing_cur is not None
        and not conn.execute(
            "select 1 from domain_event where (txid, event_id) > (%s::xid8, %s) limit 1",
            (existing_cur["last_txid"], existing_cur["last_event"]),
        ).fetchone()
    ):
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
    passes_over = len(clauses) > 2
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
            consumer,
            event_id,
            max_attempts,
            RETRY_AFTER_SECONDS[0],
            err,
            max_attempts,
            list(RETRY_AFTER_SECONDS),
            len(RETRY_AFTER_SECONDS),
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
            consumer,
            e["event_id"],
            e["kind"],
            e["ref_id"],
            e["space_id"],
            attempts,
            max_attempts,
            status,
            exc_info=exc,
        )
        if status == "failed" and on_give_up is not None:
            try:
                with conn.transaction():
                    on_give_up(conn, e, exc)
            except Exception:
                log.exception(
                    "consumer %s give-up handler failed on event %s (%s ref=%s space=%s)",
                    consumer,
                    e["event_id"],
                    e["kind"],
                    e["ref_id"],
                    e["space_id"],
                )

    handled: list[tuple[dict, bool]] = []
    for e, is_retry in work:
        try:
            with conn.transaction():
                handle(conn, e)
        except Exception as exc:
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
