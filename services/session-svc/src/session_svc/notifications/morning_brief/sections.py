"""The morning brief: what is waiting, what happened and what is coming, for one person, as things stand right now.

Built by rule each time it is read or sent, so it only ever shows what the person can open at that moment; nothing of it
is stored. A feature can add its own section with ``@brief_section``.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from zoneinfo import ZoneInfo

from conclave_labels import label_set_readable

log = logging.getLogger("conclave.brief")


MAX_LINES = 8


LATE_HOURS = 4


@dataclass(frozen=True)
class Line:
    """One linked line. ``safe`` is what may leave the app; leave it empty when ``text`` itself is safe.

    ``labels`` are those of what ``text`` quotes. An agent gets a line without them in its safe wording only."""

    text: str
    link: str
    safe: str = ""
    at: datetime | None = None
    labels: frozenset[int] | None = None


@dataclass(frozen=True)
class Reader:
    principal_id: str
    permitted: frozenset[int]
    now: datetime
    since: datetime
    tz: ZoneInfo

    def can_read(self, label_ids) -> bool:
        return label_set_readable(label_ids or [], self.permitted)


Section = Callable[[Any, Reader], list[Line]]


_SECTIONS: dict[str, tuple[int, str, Section]] = {}


def brief_section(name: str, title: str, *, order: int) -> Callable[[Section], Section]:
    """Add ``fn(conn, reader) -> list[Line]`` to the brief. Return only what ``reader`` may see now."""

    def register(fn: Section) -> Section:
        _SECTIONS[name] = (order, title, fn)
        return fn

    return register
