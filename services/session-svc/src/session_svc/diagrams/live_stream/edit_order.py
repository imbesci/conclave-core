from __future__ import annotations

import time

_GAP_SECONDS = 1.5
_MAX_WAITING = 512


class EditOrder:
    """Follows the numbers of the edits, to notice repeated and missing ones."""

    def __init__(self, last_seq: int) -> None:
        self.restart(last_seq)

    def restart(self, last_seq: int) -> None:
        self._next = last_seq + 1
        self._ahead: set[int] = set()
        self._gap_since: float | None = None

    @property
    def has_gap(self) -> bool:
        return self._gap_since is not None

    @property
    def too_far_ahead(self) -> bool:
        return len(self._ahead) > _MAX_WAITING

    def gap_lasts(self, now: float) -> bool:
        """Whether an edit has been missing for so long that it won't come any more."""
        return self._gap_since is not None and now - self._gap_since >= _GAP_SECONDS

    def is_new(self, seq: int) -> bool:
        if seq < self._next or seq in self._ahead:
            return False
        self._ahead.add(seq)
        while self._next in self._ahead:
            self._ahead.discard(self._next)
            self._next += 1
        return True

    def note_gap(self) -> None:
        if not self._ahead:
            self._gap_since = None
        elif self._gap_since is None:
            self._gap_since = time.monotonic()
