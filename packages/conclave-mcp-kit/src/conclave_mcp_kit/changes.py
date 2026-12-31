"""Shared Postgres xid8 change-log cursor poller and background watch loop for MCP data stores."""

from __future__ import annotations

import asyncio
import logging
import os
import threading
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from conclave_telemetry import start_span, suppress_tracing
from psycopg import sql

from conclave_mcp_kit.core_client import CoreClient
from conclave_mcp_kit.stores import connect

PRUNE_SECONDS = 3600.0


@dataclass(frozen=True)
class ChangeLogSpec:
    cursor_table: str
    log_table: str
    select_columns: tuple[str, ...]
    prune_fn: str
    app_name: str
    default_consumer: str
    build_events: Callable[[list[dict[str, Any]]], list[dict[str, Any]]]


async def poll_change_log(
    core: CoreClient,
    url: str,
    spec: ChangeLogSpec,
    *,
    consumer: str | None = None,
    limit: int = 200,
) -> int:
    """Drain newly added or updated change-log rows and report metadata-only events to core.

    Starts at the current snapshot tail when first initialized so booting never replays historic seed rows.
    If posting to core fails, the cursor transaction rolls back so the next poll retries without losing changes.
    """
    consumer_id = consumer or spec.default_consumer
    cursor_tbl = sql.Identifier(spec.cursor_table)
    log_tbl = sql.Identifier(spec.log_table)
    extra_cols = sql.SQL(", ").join(sql.Identifier(c) for c in spec.select_columns)

    conn = await connect(url, application_name=spec.app_name)
    try:
        total = 0
        with suppress_tracing():
            while True:
                async with conn.transaction():
                    xmin = (
                        await (
                            await conn.execute("select pg_snapshot_xmin(pg_current_snapshot())::text as x")
                        ).fetchone()
                    )["x"]
                    await conn.execute(
                        sql.SQL(
                            "insert into {t} (consumer, last_txid, last_seq) values (%s, %s::xid8, 0) "
                            "on conflict (consumer) do nothing"
                        ).format(t=cursor_tbl),
                        (consumer_id, xmin),
                    )
                    cur = await (
                        await conn.execute(
                            sql.SQL(
                                "select last_txid::text as last_txid, last_seq from {t} "
                                "where consumer = %s for update skip locked"
                            ).format(t=cursor_tbl),
                            (consumer_id,),
                        )
                    ).fetchone()
                    if not cur:
                        return total
                    rows = await (
                        await conn.execute(
                            sql.SQL(
                                "select txid::text as txid, seq, {cols} from {t} "
                                "where (txid, seq) > (%s::xid8, %s) and txid < %s::xid8 "
                                "order by txid, seq limit %s"
                            ).format(cols=extra_cols, t=log_tbl),
                            (cur["last_txid"], cur["last_seq"], xmin, limit),
                        )
                    ).fetchall()
                    if not rows:
                        return total
                    events = spec.build_events(rows)
                    with start_span(
                        f"changes.emit.{spec.app_name}", attributes={"conclave.change_count": len(events)}
                    ):
                        recorded = await core.emit_events(events) if events else 0
                    await conn.execute(
                        sql.SQL(
                            "update {t} set last_txid = %s::xid8, last_seq = %s, updated_at = now() where consumer = %s"
                        ).format(t=cursor_tbl),
                        (rows[-1]["txid"], rows[-1]["seq"], consumer_id),
                    )
                total += recorded
                if len(rows) < limit:
                    return total
    finally:
        await conn.close()


async def prune_change_log(url: str, spec: ChangeLogSpec) -> int:
    """Remove change-log rows already passed on past the retention window."""
    conn = await connect(url, application_name=spec.app_name)
    prune_query = sql.SQL("select {}() as n").format(sql.Identifier(spec.prune_fn))
    try:
        total = 0
        with suppress_tracing():
            while True:
                async with conn.transaction():
                    gone = (await (await conn.execute(prune_query)).fetchone())["n"]
                total += gone
                if gone < 5000:
                    return total
    finally:
        await conn.close()


def start_poll_loop(
    name: str,
    poll_fn: Callable[[], Awaitable[Any]],
    *,
    default_interval: float = 15.0,
    prune_fn: Callable[[], Awaitable[Any]] | None = None,
    prune_seconds: float = PRUNE_SECONDS,
    logger: logging.Logger | None = None,
) -> threading.Event:
    """Run an async poller (and optional periodic pruner) on a daemon thread."""
    stop = threading.Event()
    interval = float(os.environ.get("CONCLAVE_CHANGE_POLL_SECONDS", str(default_interval)))
    if interval <= 0:
        return stop
    log = logger or logging.getLogger(name)

    def _run() -> None:
        async def _loop() -> None:
            pruned = 0.0
            while not stop.is_set():
                try:
                    await poll_fn()
                    if prune_fn and time.monotonic() - pruned > prune_seconds:
                        pruned = time.monotonic()
                        await prune_fn()
                except Exception as exc:
                    log.warning("%s poll failed: %s", name, exc)
                await asyncio.to_thread(stop.wait, interval)

        asyncio.run(_loop())

    threading.Thread(target=_run, name=name, daemon=True).start()
    return stop
