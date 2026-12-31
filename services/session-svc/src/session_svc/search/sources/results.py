from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from session_svc.search.query import Query
from session_svc.search.sources.viewer import Key, Viewer


@dataclass(frozen=True)
class Ask:
    """One search: the words, and the filters already resolved to rooms and people the viewer knows."""

    viewer: Viewer
    query: Query
    room_ids: list[str]
    authors: list[str] | None = None
    after: datetime | None = None
    before: datetime | None = None
    room_filter: bool = False
    newest: bool = False
    limit: int = 6
    offset: int = 0
    key: Key | None = None

    @property
    def filtered(self) -> bool:
        return bool(self.room_filter or self.authors is not None or self.after or self.before)

    def params(self) -> dict[str, Any]:
        rooms = [self.viewer.rooms[r] for r in self.room_ids]
        late = [r for r in rooms if r.since > 1]
        return {
            "viewer": self.viewer.principal_id,
            "labels": sorted(self.viewer.labels),
            "rooms": [r.space_id for r in rooms],
            "late": [r.space_id for r in late],
            "since": [r.since for r in late],
            "authors": self.authors,
            "after": self.after,
            "before": self.before,
        }


@dataclass
class Hit:
    kind: str
    id: str
    title: str
    link: str
    text: str = ""
    space_id: str | None = None
    author_id: str | None = None
    author_name: str | None = None
    created_at: datetime | None = None
    rank: float = 0.0
    key: Key | None = None
    mark: str = ""
    extra: dict[str, Any] = field(default_factory=dict)
    labels: frozenset[int] | None = None


@dataclass
class Found:
    hits: list[Hit] = field(default_factory=list)
    next_offset: int | None = None
    next_key: Key | None = None
    more_by_date: bool = False


@dataclass(frozen=True)
class Source:
    kind: str
    label: str
    find: Callable[[Any, Ask], Found]
    by_room: bool = True


SOURCES: dict[str, Source] = {}


def register(source: Source) -> None:
    SOURCES[source.kind] = source
