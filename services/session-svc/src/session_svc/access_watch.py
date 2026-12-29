"""Tells live streams when their viewer's access may have changed, so that they needn't each ask every two seconds.

Triggers write a row to ``access_change`` with every change to what a person may see (migration 0047). One thread of this
process reads the new rows once a second, and wakes the streams of the people they name; those then look for themselves, as
they always have. It never decides anything about access. While it can't read, or hasn't started, every stream asks on its
own at its old pace, so a fault here costs speed and not safety.
"""

from __future__ import annotations

import asyncio
import json
import logging
import random
import threading
import time
from collections import defaultdict
from collections.abc import Callable

from .jobs import periodic

log = logging.getLogger("conclave.session.access")

POLL_SECONDS = 1.0
FRESH_SECONDS = 2.0  # without a good read for this long, streams ask for themselves
BACKSTOP_SECONDS = 300.0  # and now and then they ask in any case
KEEP_SECONDS = 600.0
KEPT_ROWS = "1 hour"  # far longer than any copy can go without reading and still trust what it read before
WAKE = {"type": "access_check"}

# Rows of transactions that the last read couldn't see. By snapshot and not by number or time: a transaction that began
# earlier and committed later is not missed. Overdue wall-crossings change access without any write.
_NEW_ROWS = """
with now_at as materialized (select pg_current_snapshot() as snap)
select (select snap from now_at)::text as snap,
       coalesce((select json_agg(distinct principal_id) from access_change
                 where txid >= pg_snapshot_xmin(%(last)s::pg_snapshot)
                   and not pg_visible_in_snapshot(txid, %(last)s::pg_snapshot)), '[]')::text as changed,
       coalesce((select json_agg(distinct principal_id) from wall_crossing
                 where status = 'approved' and expires_at <= now()), '[]')::text as overdue
"""


class AccessWatch:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._changed: dict[str, float] = {}
        self._waiting: dict[str, set[tuple[asyncio.AbstractEventLoop, asyncio.Queue]]] = defaultdict(set)
        self._since: float | None = None  # changes are known from here on
        self._read_at = float("-inf")
        self._last: str | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # ---------------------------------------------------------------- for a stream
    def due(
        self, principal_id: str, checked_at: float, *, alone_every: float, backstop: float = BACKSTOP_SECONDS
    ) -> bool:
        """Whether a stream that began its last check at ``checked_at`` (monotonic) has to look again."""
        now = time.monotonic()
        with self._lock:
            if self._since is None or now - self._read_at > FRESH_SECONDS:
                return now - checked_at >= alone_every
            return (
                checked_at <= self._since
                or self._changed.get(principal_id, float("-inf")) >= checked_at
                or now - checked_at >= backstop
            )

    def fresh(self) -> bool:
        with self._lock:
            return self._since is not None and time.monotonic() - self._read_at <= FRESH_SECONDS

    def wake(self, principal_id: str, queue: asyncio.Queue) -> Callable[[], None]:
        """Put ``WAKE`` in ``queue`` when this person's access changes. Returns what ends that."""
        entry = (asyncio.get_running_loop(), queue)
        with self._lock:
            self._waiting[principal_id].add(entry)

        def _end() -> None:
            with self._lock:
                entries = self._waiting.get(principal_id)
                if entries:
                    entries.discard(entry)
                    if not entries:
                        self._waiting.pop(principal_id, None)

        return _end

    # ---------------------------------------------------------------- reading
    def read(self, conn) -> None:
        """Take in what changed since the last time."""
        started = time.monotonic()
        first = self._last is None or started - self._read_at > KEEP_SECONDS
        if first:
            self._last = _value(
                conn.execute("select pg_current_snapshot()::text as snap").fetchone(), "snap", 0
            )
        row = conn.execute(_NEW_ROWS, {"last": self._last}).fetchone()
        who = {*json.loads(_value(row, "changed", 1)), *json.loads(_value(row, "overdue", 2))}
        snap, seen = _value(row, "snap", 0), time.monotonic()
        if int(snap.split(":")[1]) < int(self._last.split(":")[1]):
            self._last = None  # another database, or this one put back to an earlier time
            raise RuntimeError("the database's transactions went backwards")
        with self._lock:
            self._last = snap
            self._read_at = started
            if first:
                self._since = seen
            for pid in who:
                self._changed[pid] = seen
            if len(self._changed) > 1000:
                self._changed = {p: t for p, t in self._changed.items() if seen - t < KEEP_SECONDS}
            entries = [e for pid in who for e in self._waiting.get(pid, ())]
        for loop, queue in entries:
            try:
                loop.call_soon_threadsafe(_put, queue)
            except RuntimeError:  # the loop is closed
                pass

    def start(self, conn_factory) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run, args=(conn_factory,), name="conclave-access-watch", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
            self._thread = None
        with self._lock:
            self._since, self._last, self._read_at = None, None, float("-inf")

    def _run(self, conn_factory) -> None:
        from conclave_telemetry import suppress_tracing

        wait = POLL_SECONDS
        with suppress_tracing():
            while not self._stop.is_set():
                try:
                    with conn_factory() as conn:
                        conn.autocommit = True
                        conn.execute("set statement_timeout = '5s'")
                        self._last = None  # perhaps another server by now, whose transactions say nothing about the last one's
                        while not self._stop.is_set():
                            self.read(conn)
                            wait = POLL_SECONDS
                            self._stop.wait(POLL_SECONDS)
                except Exception as exc:  # noqa: BLE001 - whatever it was, streams look after themselves meanwhile
                    log.warning("reading access changes failed, trying again: %s", exc)
                    self._stop.wait(wait)
                    wait = min(wait * 2, 15.0)


def _value(row, name: str, index: int) -> str:
    return row[name] if isinstance(row, dict) else row[index]


def _put(queue: asyncio.Queue) -> None:
    if not queue.full():  # a stream with that much to do looks at its access before each event anyway
        queue.put_nowait(WAKE)


def backstop() -> float:
    """Different for each stream, so that all those opened together don't look together."""
    return BACKSTOP_SECONDS * random.uniform(0.8, 1.2)


@periodic("prune-access-changes", seconds=600)
def _prune(conn) -> int:
    return conn.execute(
        f"delete from access_change where created_at < now() - interval '{KEPT_ROWS}'"
    ).rowcount


watch = AccessWatch()
