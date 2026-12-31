"""Search across everything a person may see: messages, answers, files, pinned notes, skills, rooms and people.

The words of a query are treated as content: they arrive in the request body, never in a URL, and are not logged.
Nothing in a response hints at what the viewer can't see: no totals are counted, a filter naming a room or person they
don't share answers the same as one that doesn't exist, and running out of time is reported without saying where.
"""

from __future__ import annotations

import base64
import json
import logging
from dataclasses import dataclass
from datetime import datetime
from typing import Annotated, Any, Literal

import psycopg
from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from session_svc.search.query import MAX_QUERY_CHARS, Query, days, parse
from session_svc.search.sources.results import SOURCES, Ask, Found, Hit, Source
from session_svc.search.sources.rooms_and_people import past_authors, people_called, rooms_called
from session_svc.search.sources.viewer import AGENT, Key, Viewer, load_viewer

log = logging.getLogger("conclave.search")

SOURCE_TIMEOUT_MS = 1500

KIND_NAMES = {
    "message": "message",
    "messages": "message",
    "chat": "message",
    "answer": "answer",
    "answers": "answer",
    "file": "file",
    "files": "file",
    "doc": "file",
    "docs": "file",
    "document": "file",
    "documents": "file",
    "artifact": "file",
    "artifacts": "file",
    "grid": "grid",
    "grids": "grid",
    "dataroom": "grid",
    "datarooms": "grid",
    "monitor": "monitor",
    "monitors": "monitor",
    "watchlist": "monitor",
    "watchlists": "monitor",
    "scenario": "scenario",
    "scenarios": "scenario",
    "calculator": "scenario",
    "calculators": "scenario",
    "diagram": "diagram",
    "diagrams": "diagram",
    "whiteboard": "diagram",
    "whiteboards": "diagram",
    "canvas": "diagram",
    "note": "note",
    "notes": "note",
    "pin": "note",
    "pins": "note",
    "skill": "skill",
    "skills": "skill",
    "room": "room",
    "rooms": "room",
    "space": "room",
    "spaces": "room",
    "person": "person",
    "people": "person",
}

Id = Annotated[str, Field(min_length=1, max_length=120)]


class SearchIn(BaseModel):
    q: str = Field(default="", max_length=MAX_QUERY_CHARS)
    kinds: list[Id] = Field(default_factory=list, max_length=20)
    space_id: Id | None = None
    person_id: Id | None = Field(default=None, description="a principal id, or 'agent' for what agents wrote")
    after: str | None = Field(default=None, max_length=20, description="from this day on")
    before: str | None = Field(default=None, max_length=20, description="up to, not including, this day")
    sort: Literal["best", "newest"] = "best"
    limit: int = Field(default=6, ge=1, le=50, description="hits per kind")
    cursor: str | None = Field(default=None, max_length=400, description="`next` of the one kind asked for")
    tz: str | None = Field(default=None, max_length=60)


class PeopleIn(BaseModel):
    q: str = Field(default="", max_length=80)
    limit: int = Field(default=8, ge=1, le=20)


def _cursor(value: dict[str, Any]) -> str:
    return base64.urlsafe_b64encode(json.dumps(value, default=str).encode()).decode()


def _read_cursor(cursor: str) -> tuple[int, Key | None]:
    try:
        v = json.loads(base64.urlsafe_b64decode(cursor.encode()))
        if "o" in v:
            return max(0, min(int(v["o"]), 1000)), None
        at = datetime.fromisoformat(v["k"][0])
        if at.tzinfo is None:
            raise ValueError("no time zone")
        return 0, (at, str(v["k"][1]), str(v["k"][2]))
    except (ValueError, KeyError, TypeError, IndexError) as exc:
        raise HTTPException(400, "this page of results can't be continued; search again") from exc


class _Filters:
    """Filters from the request and the ones typed into the query, resolved to things the viewer already knows."""

    def __init__(self, conn, viewer: Viewer, body: SearchIn, query: Query) -> None:
        self.kinds: set[str] = {k for k in body.kinds if k in SOURCES}
        self.rooms: set[str] | None = None
        self.authors: set[str] | None = None
        self.after = self._day(body.after, body.tz, 0, "date") if body.after else None
        self.before = self._day(body.before, body.tz, 0, "date") if body.before else None
        self.problems: list[str] = []
        self.applied: list[dict[str, Any]] = []
        self.nothing = bool(body.kinds) and not self.kinds
        if body.space_id:
            if body.space_id not in viewer.rooms:
                raise HTTPException(404, "unknown space")
            self.rooms = {body.space_id}
        if body.person_id:
            self.authors = {body.person_id}
        typed_kinds: set[str] = set()
        for op, value in query.filters:
            if op == "type":
                kind = KIND_NAMES.get(value.lower(), value.lower())
                if kind not in SOURCES:
                    self._problem(
                        f"“{value}” isn't something to search for. Try type:file, type:answer or type:message."
                    )
                    continue
                typed_kinds.add(kind)
                if value.lower().startswith("artifact"):
                    self._narrow_authors({AGENT})
                self._apply(op, value, SOURCES[kind].label)
            elif op == "in":
                found = rooms_called(viewer, value)
                if not found:
                    self._problem(f"You're not in a room called “{value}”.")
                    continue
                ids = {r.space_id for r in found}
                self.rooms = ids if self.rooms is None else self.rooms & ids
                self._apply(op, value, found[0].name if len(found) == 1 else f"{len(found)} rooms")
            elif op == "from":
                self._from(conn, viewer, value)
            else:
                span = days(value, body.tz)
                if not span:
                    self._problem(
                        f"“{value}” isn't a date. Try {op}:2026-01-31, {op}:2026-01 or {op}:yesterday."
                    )
                    continue
                if op in ("after", "on"):
                    self.after = max(filter(None, (self.after, span[0])))
                if op in ("before", "on"):
                    end = span[1] if op == "on" else span[0]
                    self.before = min(filter(None, (self.before, end)))
                self._apply(op, value, value)
        if typed_kinds:
            self.kinds = (self.kinds & typed_kinds) if self.kinds else typed_kinds
            self.nothing = self.nothing or not self.kinds

    def _day(self, value: str, tz: str | None, end: int, what: str) -> datetime:
        span = days(value, tz)
        if not span:
            raise HTTPException(400, f"that isn't a {what}")
        return span[end]

    def _problem(self, text: str) -> None:
        self.problems.append(text)
        self.nothing = True

    def _apply(self, op: str, value: str, label: str) -> None:
        self.applied.append({"op": op, "value": value, "label": label})

    def _narrow_authors(self, ids: set[str]) -> None:
        self.authors = ids if self.authors is None else self.authors & ids

    def _from(self, conn, viewer: Viewer, value: str) -> None:
        low = value.lower().lstrip("@")
        if low in ("agent", "agents", "conclave"):
            self._narrow_authors({AGENT})
            self._apply("from", value, "Agents")
        elif low == "me":
            self._narrow_authors({viewer.principal_id})
            self._apply("from", value, "You")
        else:
            found = people_called(conn, viewer, low) or past_authors(conn, viewer, low)
            if not found:
                self._problem(f"No one called “{value}” shares a room with you.")
                return
            self._narrow_authors({p["principal_id"] for p in found})
            self._apply(
                "from", value, found[0]["display_name"] if len(found) == 1 else f"{len(found)} people"
            )


def _item(ask: Ask, h: Hit) -> dict[str, Any]:
    room = ask.viewer.rooms.get(h.space_id) if h.space_id else None
    snippet, ranges = ask.query.snippet(h.text) if h.text else ("", [])
    return {
        "kind": h.kind,
        "id": h.id,
        "title": h.title,
        "title_ranges": ask.query.ranges(h.title),
        "snippet": snippet,
        "ranges": ranges,
        "link": h.link,
        "mark": h.mark,
        "space": {"space_id": room.space_id, "name": room.name, "kind": room.kind, "archived": room.archived}
        if room
        else None,
        "author": {"id": h.author_id, "name": h.author_name, "agent": h.author_id == AGENT}
        if h.author_id
        else None,
        "created_at": h.created_at,
        **h.extra,
    }


def _next(found: Found) -> str | None:
    if found.next_offset is not None:
        return _cursor({"o": found.next_offset})
    if found.next_key is not None:
        return _cursor({"k": [found.next_key[0].isoformat(), *found.next_key[1:]]})
    return None


@dataclass(frozen=True)
class Results:
    ask: Ask
    groups: list[tuple[Source, Found]]
    applied: list[dict[str, Any]]
    problems: list[str]
    incomplete: bool


def run_search(conn, who: Viewer, body: SearchIn) -> Results:
    """The search itself, over exactly what ``who`` holds. Settings made here last until the transaction ends."""
    if body.cursor and len(body.kinds) != 1:
        raise HTTPException(400, "choose one kind to page through")
    conn.execute(
        """select set_config('statement_timeout', %s, true), set_config('plan_cache_mode', 'force_custom_plan', true),
                  set_config('work_mem', '32MB', true), set_config('jit', 'off', true)""",
        (str(SOURCE_TIMEOUT_MS),),
    )
    query = parse(conn, body.q)
    filters = _Filters(conn, who, body, query)
    offset, key = _read_cursor(body.cursor) if body.cursor else (0, None)
    ask = Ask(
        viewer=who,
        query=query,
        room_ids=sorted(who.rooms if filters.rooms is None else filters.rooms),
        authors=None if filters.authors is None else sorted(filters.authors),
        after=filters.after,
        before=filters.before,
        room_filter=filters.rooms is not None,
        newest=body.sort == "newest",
        limit=body.limit,
        offset=offset,
        key=key,
    )
    groups: list[tuple[Source, Found]] = []
    incomplete = False
    wanted = [] if filters.nothing or not (query or ask.filtered or filters.kinds) else SOURCES.values()
    from session_svc.features.evaluation import evaluate_features

    _SOURCE_FEATURES = {
        "grid": "data_rooms",
        "scenario": "calculators",
        "diagram": "diagrams",
        "monitor": "monitors",
        "skill": "skills",
        "note": "memory",
    }
    eff_features = evaluate_features(conn, who.principal_id, space_id=body.space_id) if wanted else {}
    for source in wanted:
        if (filters.kinds and source.kind not in filters.kinds) or (ask.filtered and not source.by_room):
            continue
        req_flag = _SOURCE_FEATURES.get(source.kind)
        if req_flag and not eff_features.get(req_flag, True):
            continue
        try:
            with conn.transaction():
                found = source.find(conn, ask)
        except psycopg.errors.QueryCanceled:
            log.warning("search of %s ran out of time", source.kind)
            incomplete = True
            continue
        if found.hits:
            groups.append((source, found))
    return Results(ask, groups, filters.applied, filters.problems, incomplete)


def build_search_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/search")
    def search(viewer: str, body: SearchIn, _=EdgeOrCoreCaller) -> dict:
        """Find things for ``viewer``, grouped by kind. Give one kind and ``cursor`` to page through it."""
        with db.tx() as conn:
            out = run_search(conn, load_viewer(conn, viewer), body)
        groups = [
            {
                "kind": source.kind,
                "label": source.label,
                "items": [_item(out.ask, h) for h in found.hits],
                "next": _next(found),
                "more_by_date": found.more_by_date,
            }
            for source, found in out.groups
        ]
        return {
            "groups": groups,
            "filters": out.applied,
            "problems": out.problems,
            "incomplete": out.incomplete,
        }

    @router.post("/v1/search/people")
    def suggest_people(viewer: str, body: PeopleIn, _=EdgeOrCoreCaller) -> list[dict]:
        """People to offer after ``from:``: those who share a room with the viewer."""
        with db.tx() as conn:
            return people_called(conn, load_viewer(conn, viewer), body.q, body.limit)

    return router
