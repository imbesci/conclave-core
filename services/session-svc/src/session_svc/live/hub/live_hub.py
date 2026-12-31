from __future__ import annotations

import asyncio
import json
import logging
import threading
import time
import uuid
from collections import defaultdict
from collections.abc import Callable
from typing import Any

import psycopg

from session_svc.live.changes_only import _ChangesOnly
from session_svc.live.drafts import NOTIFY_CHANNEL, TaskStreamDraft
from session_svc.live.hub.drafts import Drafts
from session_svc.live.hub.people import People
from session_svc.live.hub.postgres_listener import PostgresListener
from session_svc.live.hub.publishing import Publishing
from session_svc.live.hub.subscribing import Subscribing
from session_svc.live.presence import _PresenceEntry

log = logging.getLogger("conclave.session.live")


class LiveHub(PostgresListener, People, Drafts, Publishing, Subscribing):
    """Thread-safe pub/sub broker bridging sync FastAPI routes and async SSE subscribers."""

    def __init__(self) -> None:
        self.origin_id = uuid.uuid4().hex[:12]
        self._lock = threading.Lock()
        self._drafts: dict[str, dict[str, TaskStreamDraft]] = defaultdict(dict)
        self._closed_tasks: dict[str, float] = {}
        self._presence: dict[str, dict[str, _PresenceEntry]] = {}
        self._typing: dict[str, dict[str, tuple[str, float, str | None, int | None, list[int]]]] = {}
        self._last_sweep = time.monotonic()
        self._last_spillover_prune = 0.0
        self._subs: dict[str, set[tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict[str, Any]]]]] = (
            defaultdict(set)
        )
        self._pg_stop = threading.Event()
        self._pg_lock = threading.Lock()
        self._pg_thread: threading.Thread | None = None
        self._pg_conn_factory: Callable[[], Any] | None = None

    def _fanout(
        self,
        targets: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict[str, Any]]]],
        event: dict[str, Any],
    ) -> None:
        for loop, q in targets:
            if loop.is_closed() or (isinstance(q, _ChangesOnly) and event.get("type") != "space_event"):
                continue

            def _put(queue=q, item=event) -> None:
                if queue.full():
                    try:
                        queue.get_nowait()
                    except asyncio.QueueEmpty:
                        pass
                try:
                    queue.put_nowait(item)
                except asyncio.QueueFull:
                    pass

            try:
                loop.call_soon_threadsafe(_put)
            except RuntimeError:
                pass

    def _dispatch_local(self, space_id: str, event: dict[str, Any], *, from_pg: bool = False) -> None:
        with self._lock:
            notes = self._sweep_all_locked(force=False)
            if event.get("type") == "stream" and not self._apply_to_draft_locked(event):
                targets = []
            else:
                targets = list(self._subs.get(space_id, ()))
        for nt_targets, nt_ev in notes:
            self._fanout(nt_targets, nt_ev)
        if targets:
            self._fanout(targets, event)

    def _pg_notify(self, conn, event: dict[str, Any]) -> None:
        if conn is None:
            return
        try:
            tagged = {**event, "origin": self.origin_id}
            raw = json.dumps(tagged, separators=(",", ":"))
            if len(raw.encode("utf-8")) <= 7000:
                conn.execute("select pg_notify(%s, %s)", (NOTIFY_CHANNEL, raw))
            else:
                frame_id = f"lf_{uuid.uuid4().hex[:20]}"
                space_id = str(event.get("space_id") or "")
                conn.execute(
                    "insert into live_frame_spillover (frame_id, space_id, payload) values (%s, %s, %s::jsonb)",
                    (frame_id, space_id, raw),
                )
                now_mono = time.monotonic()
                if now_mono - self._last_spillover_prune >= 30.0:
                    self._last_spillover_prune = now_mono
                    conn.execute(
                        "delete from live_frame_spillover where created_at < now() - interval '60 seconds'"
                    )
                pointer = json.dumps(
                    {
                        "type": "spillover",
                        "frame_id": frame_id,
                        "space_id": space_id,
                        "origin": self.origin_id,
                    },
                    separators=(",", ":"),
                )
                conn.execute("select pg_notify(%s, %s)", (NOTIFY_CHANNEL, pointer))
        except (psycopg.Error, TypeError, ValueError) as exc:
            log.debug("pg_notify skipped: %s", exc)


hub = LiveHub()
