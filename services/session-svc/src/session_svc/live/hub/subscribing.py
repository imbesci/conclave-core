from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any

from conclave_labels import label_set_readable

from session_svc.live.changes_only import _ChangesOnly
from session_svc.live.drafts import utc_iso


class Subscribing:
    def active_snapshots(
        self,
        space_id: str,
        *,
        min_epoch: int = 0,
        permitted: set[int] | frozenset[int] | None = None,
        private: bool = True,
    ) -> list[dict[str, Any]]:
        with self._lock:
            notes = self._sweep_all_locked(force=False)
            self._prune_locked(space_id)
            now = utc_iso()
            snaps = [
                {**d.snapshot(), "server_time": now}
                for d in self._drafts.get(space_id, {}).values()
                if (not private or d.effective_epoch >= min_epoch)
                and (permitted is None or label_set_readable(d.vis_labels, permitted))
            ]
        for nt_targets, nt_ev in notes:
            self._fanout(nt_targets, nt_ev)
        return snaps

    def subscribe(self, space_id: str) -> tuple[asyncio.Queue[dict[str, Any]], Callable[[], None]]:
        loop = asyncio.get_running_loop()
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=256)
        entry = (loop, q)
        with self._lock:
            self._subs[space_id].add(entry)

        def _unsub() -> None:
            with self._lock:
                s = self._subs.get(space_id)
                if s:
                    s.discard(entry)
                    if not s:
                        self._subs.pop(space_id, None)

        return q, _unsub

    def subscribe_changes(
        self, channels: set[str]
    ) -> tuple[asyncio.Queue[dict[str, Any]], Callable[[set[str]], None], Callable[[], None]]:
        """One queue over many channels that hears only "something changed" events, never drafts or typing.

        Returns the queue, a function that swaps the set of channels, and one that ends the subscription.
        """
        entry = (asyncio.get_running_loop(), _ChangesOnly(maxsize=256))
        current: set[str] = set()

        def _set(wanted: set[str]) -> None:
            nonlocal current
            with self._lock:
                for ch in wanted - current:
                    self._subs[ch].add(entry)
                for ch in current - wanted:
                    s = self._subs.get(ch)
                    if s:
                        s.discard(entry)
                        if not s:
                            self._subs.pop(ch, None)
                current = set(wanted)

        _set(channels)
        return entry[1], _set, lambda: _set(set())
