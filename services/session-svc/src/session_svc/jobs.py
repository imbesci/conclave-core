"""Small periodic jobs inside session-svc: draining events, sending digests, pruning.

A feature registers a function with ``@periodic``; every replica runs the loop, and a Postgres advisory lock makes sure
one replica at a time runs each job. Jobs must be short and safe to repeat. Long or agent work belongs in a launch
(see ``launches``). Set ``CONCLAVE_BACKGROUND_JOBS=0`` to turn the loop off; tests call ``run_job`` directly.
"""

from __future__ import annotations

import logging
import os
import threading
import time
import zlib
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from conclave_db import Database
from conclave_telemetry import domain_context, suppress_tracing

log = logging.getLogger("conclave.jobs")


@dataclass
class Job:
    name: str
    seconds: float
    fn: Callable[[Any], Any]
    needs_tx: bool = True
    next_at: float = field(default=0.0)


_JOBS: dict[str, Job] = {}
_WAKE = threading.Event()


def wake_job(name: str) -> None:
    """Ask the background loop to run ``name`` immediately instead of waiting for its next tick."""
    job = _JOBS.get(name)
    if job is not None:
        job.next_at = 0.0
        _WAKE.set()


def periodic(name: str, *, seconds: float, needs_tx: bool = True) -> Callable:
    """Register ``fn(conn)`` (or ``fn(db)`` when ``needs_tx=False``) to run about every ``seconds``."""

    def register(fn: Callable[[Any], Any]) -> Callable[[Any], Any]:
        _JOBS[name] = Job(name, seconds, fn, needs_tx=needs_tx)
        return fn

    return register


def run_job(db: Database, name: str) -> Any:
    """Run one job now. Returns ``None`` when another replica holds it."""
    job = _JOBS[name]
    # Keep high-frequency periodic poll ticks span-free when idle; jobs that resume an originating
    # trace (event_bus, notification-send, launches) attach an unsuppressed trace context for real work.
    with suppress_tracing(), domain_context(job=name):
        if not job.needs_tx:
            return job.fn(db)
        with db.tx(bind_trace=False) as conn:
            got = conn.execute(
                "select pg_try_advisory_xact_lock(%s) as ok", (zlib.crc32(f"conclave.job.{name}".encode()),)
            ).fetchone()
            return job.fn(conn) if got["ok"] else None


class JobLoop:
    def __init__(self, db: Database) -> None:
        self.db = db
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if os.environ.get("CONCLAVE_BACKGROUND_JOBS", "1") == "0" or self._thread:
            return
        self._thread = threading.Thread(target=self._run, name="conclave-jobs", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        _WAKE.set()
        if self._thread:
            self._thread.join(timeout=5)
            self._thread = None

    def _run(self) -> None:
        while not self._stop.is_set():
            _WAKE.wait(0.5)
            _WAKE.clear()
            if self._stop.is_set():
                break
            now = time.monotonic()
            for job in list(_JOBS.values()):
                if now < job.next_at or self._stop.is_set():
                    continue
                job.next_at = now + job.seconds
                try:
                    run_job(self.db, job.name)
                except Exception:
                    log.exception("job %s failed; it runs again in %ss", job.name, job.seconds)
