from __future__ import annotations

import asyncio
import json
import time
from collections.abc import AsyncIterator
from typing import Any

from conclave_labels import label_set_readable
from fastapi import HTTPException

from session_svc.access.live_access_watch import WAKE, backstop, watch
from session_svc.diagrams.live_editing.hub import diagram_hub
from session_svc.diagrams.live_stream.access import Access, Snapshot, ViewedDiagram
from session_svc.diagrams.live_stream.edit_order import EditOrder
from session_svc.live.drafts import strip_internal

_CHECK_SECONDS = 2.0
_WAIT_WITH_GAP_SECONDS = 1.5
_KEEPALIVE_SECONDS = 10.0
_KEEPALIVE = ": keepalive\n\n"
_MAX_REMEMBERED_LABEL_SETS = 64


def _frame(message: dict[str, Any]) -> str:
    return f"data: {json.dumps(message, separators=(',', ':'))}\n\n"


async def stream_diagram(diagram: ViewedDiagram) -> AsyncIterator[str]:
    """The diagram as it is now, then every edit the viewer may see until their access ends or changes."""
    queue, unsubscribe = diagram_hub.subscribe(diagram.series_id)
    stop_waking = watch.wake(diagram.viewer, queue)
    try:
        opened_at = time.monotonic()
        snapshot = await asyncio.to_thread(diagram.load_snapshot)
        yield _frame(snapshot.message)
        if not snapshot.is_live:
            return
        stream = _LiveDiagram(diagram, snapshot, opened_at)
        while not stream.ended:
            for frame in await stream.look_after():
                yield frame
            if stream.ended:
                return
            try:
                event = await asyncio.wait_for(queue.get(), timeout=stream.wait_seconds)
            except TimeoutError:
                continue
            if event is not WAKE:
                for frame in await stream.receive(event):
                    yield frame
    finally:
        stop_waking()
        unsubscribe()


class _LiveDiagram:
    """One viewer's stream while the diagram is live. Each step gives the frames to send; ``ended`` closes it."""

    def __init__(self, diagram: ViewedDiagram, snapshot: Snapshot, checked_at: float) -> None:
        self._diagram = diagram
        self._sight = snapshot.sight
        self._order = EditOrder(snapshot.seq)
        self._checked_at = checked_at
        self._check_anyway_after = backstop()
        self._check_again = False
        self._unreadable: set[frozenset[int]] = set()
        self._sent_at = time.monotonic()
        self.ended = False

    @property
    def wait_seconds(self) -> float:
        return _WAIT_WITH_GAP_SECONDS if self._order.has_gap else _CHECK_SECONDS

    async def look_after(self) -> list[str]:
        """Between edits: check access when it is due, fill gaps that last, and keep the connection open."""
        frames, now = [], time.monotonic()
        if self._check_is_due():
            frames += await self._check_access()
        if not self.ended and self._order.gap_lasts(now):
            frames += await self._resync()
        if not self.ended and now - self._sent_at >= _KEEPALIVE_SECONDS:
            self._sent_at = now
            frames.append(_KEEPALIVE)
        return frames

    async def receive(self, event: dict[str, Any]) -> list[str]:
        if event.get("type") == "_resync_needed":
            return await self._resync()
        if self._check_is_due():
            ending = await self._check_access()
            if self.ended:
                return ending
        seq = event.get("seq")
        if isinstance(seq, int) and seq > 0:
            if not self._order.is_new(seq):
                return []
            if self._order.too_far_ahead:
                return await self._resync()
            self._order.note_gap()
        if not self._sight.sees_event(event):
            ending = await self._look_again(event)
            if self.ended or not self._sight.sees_event(event):
                return ending
        self._sent_at = time.monotonic()
        return [_frame(strip_internal(event))]

    def _check_is_due(self) -> bool:
        return watch.due(
            self._diagram.viewer,
            self._checked_at,
            alone_every=_CHECK_SECONDS,
            backstop=self._check_anyway_after,
        ) or (self._check_again and self._last_check_is_old())

    def _last_check_is_old(self) -> bool:
        return time.monotonic() - self._checked_at >= _CHECK_SECONDS

    async def _check_access(self) -> list[str]:
        self._unreadable.clear()
        return await self._ask_access()

    async def _ask_access(self) -> list[str]:
        began = time.monotonic()
        access, self._sight = await asyncio.to_thread(self._diagram.check_access)
        self._checked_at, self._check_again = began, False
        if access is Access.REVOKED:
            return self._end({"type": "revoked"})
        if access is Access.PAUSED:
            return self._pause()
        return []

    async def _resync(self) -> list[str]:
        began = time.monotonic()
        try:
            snapshot = await asyncio.to_thread(self._diagram.load_snapshot)
        except HTTPException:
            return self._end({"type": "revoked"})
        self._checked_at, self._sight = began, snapshot.sight
        self._order.restart(snapshot.seq)
        self._sent_at = time.monotonic()
        self.ended = not snapshot.is_live
        return [_frame(snapshot.message)]

    async def _look_again(self, event: dict[str, Any]) -> list[str]:
        """The viewer can't see this edit. Their access may just have changed, so ask before leaving it out."""
        labels = frozenset(int(label_id) for label_id in event.get("_vis_labels") or ())
        if (
            labels
            and not label_set_readable(labels, self._sight.label_ids)
            and (labels not in self._unreadable or self._last_check_is_old())
        ):
            ending = await self._ask_access()
            if self.ended:
                return ending
            self._remember(labels)
        if self._sight.sees_event(event):
            return []
        if event.get("type") == "diagram_version":
            return self._pause()
        self._check_again = self._check_again or bool(labels)
        return []

    def _remember(self, labels: frozenset[int]) -> None:
        """Remember labels that the viewer can't read, so that not every edit with them asks again."""
        if label_set_readable(labels, self._sight.label_ids):
            self._unreadable.clear()
            return
        if len(self._unreadable) >= _MAX_REMEMBERED_LABEL_SETS:
            self._unreadable.clear()
        self._unreadable.add(labels)

    def _pause(self) -> list[str]:
        return self._end({"type": "live_paused", "reason": "superseded"})

    def _end(self, message: dict[str, Any]) -> list[str]:
        self.ended = True
        return [_frame({**message, "series_id": self._diagram.series_id})]
