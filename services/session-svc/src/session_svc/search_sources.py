"""The things search can find. Each source looks in its own tables and returns hits the viewer may open.

Access is applied twice. ``search_entry`` rows are narrowed in SQL to the viewer's rooms, to what was said since they
joined a private room, and to labels they hold. Then every candidate is read again from its source row, joined to the
membership table, before it becomes a hit; the index alone never puts anything in front of anyone.

To add a source, call ``register`` when your module loads. For rows that belong to a room it is a few lines::

    register(room_records("grid", "Data rooms", "/grids/{id}", '''
        select grid_id as id, space_id, epoch, label_ids, title, description as text, created_by as author, created_at
        from grid'''))
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from fastapi import HTTPException

from .compliance import expire_wall_crossings
from .helpers import LEFT_BY_UNFINISHED_CHILD
from .search_query import Query, plain_text
from .skills import _can_read_skill, _viewer_divisions

AGENT = "agent"
BATCH = 50  # messages, notes or files read from the index at a time
MAX_BATCHES = 6  # and how often one search may go back for more
SECTIONS = 8  # sections looked at in one file
Key = tuple[datetime, str, str]  # when, the file (for its sections), the row: newest first
OLDEST_CHECKED = 2000  # how many loose matches are checked for the exact phrase


@dataclass(frozen=True)
class Room:
    space_id: str
    name: str
    kind: str
    archived: bool
    since: int  # the first epoch the viewer may see


@dataclass(frozen=True)
class Viewer:
    """What one person may see, worked out once per search with the helpers the message list uses."""

    principal_id: str
    rooms: dict[str, Room]
    labels: frozenset[int]

    def can_read(self, space_id: str, epoch: int, label_ids: Iterable[int] | None) -> bool:
        room = self.rooms.get(space_id)
        return room is not None and epoch >= room.since and label_set_readable(label_ids or [], self.labels)


def load_viewer(conn, principal_id: str) -> Viewer:
    from .viewer_access import require_active_principal

    person = require_active_principal(conn, principal_id)
    if person.get("is_service"):
        raise HTTPException(403, "account is inactive")
    # An information-barrier exception that has run out ends here and now, as when opening a room.
    expire_wall_crossings(conn, principal_id=principal_id)
    rooms = conn.execute(
        """select s.space_id, s.name, s.kind, s.archived_at is not null as archived, m.joined_epoch
           from space_member m join space s using (space_id) where m.principal_id = %s""",
        (principal_id,),
    ).fetchall()
    return Viewer(
        principal_id,
        {
            r["space_id"]: Room(
                r["space_id"], r["name"], r["kind"], r["archived"], r["joined_epoch"] if r["kind"] == "private" else 0
            )
            for r in rooms
        },
        viewer_permitted(conn, principal_id),
    )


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
    # The labels of everything in ``title`` and ``text``. Never sent to the web. None: unknown, so agents don't get it.
    labels: frozenset[int] | None = None


@dataclass
class Found:
    hits: list[Hit] = field(default_factory=list)
    next_offset: int | None = None
    next_key: Key | None = None
    more_by_date: bool = False  # the best of the newest matches were shown; going by date finds the older ones too


@dataclass(frozen=True)
class Source:
    kind: str
    label: str
    find: Callable[[Any, Ask], Found]
    by_room: bool = True  # False: the filters for room, person and date have no meaning here, so it is left out


SOURCES: dict[str, Source] = {}


def register(source: Source) -> None:
    SOURCES[source.kind] = source


# ---------------------------------------------------------------- reading the index

# `x` is a row with space_id, epoch, label_ids and created_at. A few private rooms were joined late; the rest are open
# from the start, so only those few are looked up.
_MAY_SEE = """x.space_id = any(%(rooms)s)
  and (x.space_id <> all(%(late)s::text[])
       or x.epoch >= (%(since)s::int[])[array_position(%(late)s::text[], x.space_id)])
  and x.label_ids <@ %(labels)s::int[]"""
# The check that counts, against the membership table as it is now.
_IS_MEMBER = """join space_member sm on sm.space_id = x.space_id and sm.principal_id = %(viewer)s
  join space sp on sp.space_id = x.space_id and (sp.kind <> 'private' or x.epoch >= sm.joined_epoch)"""

# An unfinished file of a subagent or a soft-removed artifact is offered nowhere, so an earlier finished version is still the newest one.
_IS_OFFERED = f"x.deleted_at is null and not exists (select 1 from task t where t.task_id = x.task_id and {LEFT_BY_UNFINISHED_CHILD})"


def _limits(ask: Ask, author: str = "x.author") -> str:
    out = ""
    # One room or person is written as an equality, which lets Postgres read an index in date order.
    if len(ask.room_ids) == 1:
        out += " and x.space_id = (%(rooms)s::text[])[1]"
    if ask.authors is not None and len(ask.authors) == 1:
        out += f" and {author} = (%(authors)s::text[])[1]"
    elif ask.authors is not None:
        out += f" and {author} = any(%(authors)s)"
    if ask.after:
        out += " and x.created_at >= %(after)s"
    if ask.before:
        out += " and x.created_at < %(before)s"
    return out


def _newest(kind: str, rows: str) -> str:
    """The newest of ``rows``: one per message or note, or one per file with the first of its sections that match."""
    if kind == "file":
        return f"""select created_at, parent_id, '' as ref_id, (array_agg(ref_id order by length(ref_id), ref_id))[1:{SECTIONS}] as refs
                   from {rows} group by created_at, parent_id order by created_at desc, parent_id desc limit {BATCH}"""
    return f"""select created_at, parent_id, ref_id, array[ref_id] as refs
               from {rows} order by created_at desc, parent_id desc, ref_id desc limit {BATCH}"""


def _entries(conn, ask: Ask, kind: str, words: str, phrase: str | None, key: Key | None) -> list[dict]:
    """The newest index rows that match, after ``key``. ``phrase`` is checked on rows that have the ``words``: the index
    doesn't know word order, and checking it row by row through a whole room's history would be slow."""
    p = {**ask.params(), "kind": kind, "words": words, "phrase": phrase}
    rows = f"search_entry x where x.kind = %(kind)s and {_MAY_SEE}{_limits(ask)}"
    if words:
        rows += " and x.tsv @@ %(words)s::tsquery"
    if key:
        rows += " and (x.created_at, x.parent_id, x.ref_id) < (%(k0)s, %(k1)s, %(k2)s)"
        p |= {"k0": key[0], "k1": key[1], "k2": key[2]}
    if not phrase:
        return conn.execute(_newest(kind, rows), p).fetchall()
    return conn.execute(
        f"""with m as materialized (select x.ref_id, x.parent_id, x.created_at, x.tsv from {rows})
            {_newest(kind, "m where tsv @@ %(phrase)s::tsquery")}""",
        p,
    ).fetchall()


def _exact_entries(conn, ask: Ask, kind: str) -> list[dict]:
    """Rows with the words exactly as typed, so an old exact answer isn't lost behind newer loose ones."""
    exact = ask.query.exact_tsquery()
    if not exact:
        return []
    rows = f"""(select x.ref_id, x.parent_id, x.created_at, x.tsv from search_entry x
                where x.kind = %(kind)s and {_MAY_SEE}{_limits(ask)} and x.tsv @@ %(words)s::tsquery
                order by created_at desc, parent_id desc, ref_id desc limit {OLDEST_CHECKED}) m
               where tsv @@ %(phrase)s::tsquery"""
    return conn.execute(
        _newest(kind, rows), {**ask.params(), "kind": kind, "words": exact[0], "phrase": exact[1]}
    ).fetchall()


Load = Callable[[Any, Ask, list[dict]], list[Hit]]


def _collect(conn, ask: Ask, kind: str, load: Load, want: int, key: Key | None) -> tuple[list[Hit], Key | None]:
    """Hits, newest first, going back for more when some candidates turn out not to be for this viewer.
    Also returns where it stopped, or None when nothing is left."""
    titled = kind == "file"
    if ask.query.has_phrase:
        words, phrase = ask.query.tsquery(titled=titled, phrases=False), ask.query.tsquery(titled=titled)
    else:
        words, phrase = ask.query.tsquery(titled=titled), None
    hits: list[Hit] = []
    for _ in range(MAX_BATCHES):
        rows = _entries(conn, ask, kind, words, phrase, key)
        hits += load(conn, ask, rows)
        if len(rows) < BATCH:
            return hits, None
        key = (rows[-1]["created_at"], rows[-1]["parent_id"], rows[-1]["ref_id"])
        if len(hits) >= want:
            break
    return hits, key


def _page(ask: Ask, hits: list[Hit], more: Key | None) -> Found:
    """Cut one page: newest first with a place to continue from, or the best of the candidates, then by position."""
    if ask.newest or not ask.query:
        hits = [h for h in hits if more is None or h.key >= more]
        hits.sort(key=lambda h: h.key, reverse=True)
        page = hits[: ask.limit]
        cut = len(hits) > ask.limit
        return Found(page, next_key=page[-1].key if cut else more)
    hits.sort(key=lambda h: (h.rank, h.key), reverse=True)
    end = ask.offset + ask.limit
    return Found(hits[ask.offset : end], next_offset=end if len(hits) > end else None, more_by_date=more is not None)


def _want(ask: Ask) -> int:
    """Best-first pages are cut from one set of candidates; a full results page looks at more of them than the box."""
    return ask.limit + 1 if ask.newest or not ask.query else (40 if ask.limit <= 10 and not ask.offset else 120)


def _text_source(kind: str, load: Load) -> Callable[[Any, Ask], Found]:
    def find(conn, ask: Ask) -> Found:
        by_time = ask.newest or not ask.query
        exact = [] if by_time else load(conn, ask, _exact_entries(conn, ask, kind))
        hits, more = _collect(conn, ask, kind, load, _want(ask), ask.key if by_time else None)
        unique = {h.id: h for h in [*exact, *hits]}
        return _page(ask, list(unique.values()), more)

    return find


# ---------------------------------------------------------------- messages, answers and notes

def _load_messages(conn, ask: Ask, rows: list[dict]) -> list[Hit]:
    if not rows:
        return []
    found = conn.execute(
        f"""
        select x.message_id, x.space_id, x.epoch, x.author, x.kind, x.label_ids, x.thread_root_id, x.created_at,
               left(conclave_message_text(x.kind, x.body), 60000) as text,
               coalesce(p.display_name, x.body ->> 'author_name') as author_name,
               root.epoch as root_epoch, root.label_ids as root_labels
        from message x {_IS_MEMBER}
        left join principal p on p.principal_id = x.author
        left join message root on root.message_id = x.thread_root_id and root.space_id = x.space_id
        where x.message_id = any(%(ids)s)
        """,
        {"viewer": ask.viewer.principal_id, "ids": [r["ref_id"] for r in rows]},
    ).fetchall()
    out = []
    for r in found:
        if not ask.viewer.can_read(r["space_id"], r["epoch"], r["label_ids"]):
            continue
        # A reply is opened through the message it answers, so both have to be readable.
        if r["thread_root_id"] and (
            r["root_epoch"] is None or not ask.viewer.can_read(r["space_id"], r["root_epoch"], r["root_labels"])
        ):
            continue
        agent = r["kind"] == "agent"
        text = plain_text(r["text"])
        out.append(
            Hit(
                kind="answer" if agent else "message",
                id=r["message_id"],
                title="",
                text=text,
                link=f"/spaces/{r['space_id']}/messages/{r['message_id']}",
                space_id=r["space_id"],
                author_id=AGENT if agent else r["author"],
                author_name=None if agent else r["author_name"],
                created_at=r["created_at"],
                rank=ask.query.rank("", text),
                key=(r["created_at"], "", r["message_id"]),
                extra={"reply": bool(r["thread_root_id"]), "to_agent": r["kind"] == "task"},
                labels=frozenset([*(r["label_ids"] or []), *(r["root_labels"] or [])]),
            )
        )
    return out


def _load_notes(conn, ask: Ask, rows: list[dict]) -> list[Hit]:
    if not rows:
        return []
    found = conn.execute(
        f"""
        select x.memory_id, x.space_id, x.epoch, x.label_ids, x.title, x.body, x.created_by, x.created_at,
               p.display_name as author_name
        from memory x {_IS_MEMBER}
        join epoch e on e.space_id = x.space_id and e.epoch = sp.current_epoch and x.label_ids <@ e.permitted_label_ids
        left join principal p on p.principal_id = x.created_by
        where x.memory_id = any(%(ids)s)
        """,
        {"viewer": ask.viewer.principal_id, "ids": [r["ref_id"] for r in rows]},
    ).fetchall()
    out = []
    for r in found:
        if not ask.viewer.can_read(r["space_id"], r["epoch"], r["label_ids"]):
            continue
        title, text = r["title"] or "Pinned note", plain_text(r["body"])
        out.append(
            Hit(
                kind="note",
                id=r["memory_id"],
                title=title,
                text=text,
                link=f"/spaces/{r['space_id']}/notes/{r['memory_id']}",
                space_id=r["space_id"],
                author_id=r["created_by"],
                author_name=r["author_name"],
                created_at=r["created_at"],
                rank=ask.query.rank(title, text),
                key=(r["created_at"], "", r["memory_id"]),
                labels=frozenset(r["label_ids"] or []),
            )
        )
    return out


# ---------------------------------------------------------------- files and artifacts

_FILE_COLUMNS = """x.artifact_id, x.series_id, x.version, x.space_id, x.epoch, x.label_ids, x.title, x.name, x.kind,
  x.uploaded_by, x.page_count, x.created_at, p.display_name as author_name"""


def _file_hit(ask: Ask, a: dict, *, rank: float, text: str = "", section: dict | None = None) -> Hit:
    page = section["page"] if section else None
    agent = not a["uploaded_by"]
    return Hit(
        kind="file",
        id=a["artifact_id"],
        title=a["title"] or a["name"],
        text=text,
        link=f"/spaces/{a['space_id']}/artifacts/{a['artifact_id']}" + (f"?page={page}" if page else ""),
        space_id=a["space_id"],
        author_id=AGENT if agent else a["uploaded_by"],
        author_name=None if agent else a["author_name"],
        created_at=a["created_at"],
        rank=rank,
        key=(a["created_at"], a["artifact_id"], ""),
        mark=ask.query.mark(text) if section else "",
        labels=frozenset(a["label_ids"] or []),
        extra={
            "series_id": a["series_id"],
            "version": a["version"],
            "file_kind": a["kind"],
            "page": page,
            "heading": section["heading"] if section else "",
            "pages": [],
        },
    )


def _load_sections(conn, ask: Ask, rows: list[dict]) -> list[Hit]:
    """One hit per file: its best section, and the other pages that match."""
    if not rows:
        return []
    files = {
        a["artifact_id"]: a
        for a in conn.execute(
            f"""select {_FILE_COLUMNS},
                       case when coalesce(x.inline_content, '') <> '' and x.artifact_id = any(%(refs)s)
                         then left(conclave_artifact_text(x.render_mode, x.inline_content), 60000) end as inline_text
                from artifact x {_IS_MEMBER} left join principal p on p.principal_id = x.uploaded_by
                where x.artifact_id = any(%(ids)s) and x.kind not in ('scenario', 'diagram') and {_IS_OFFERED}""",
            {
                "viewer": ask.viewer.principal_id,
                "ids": list({r["parent_id"] for r in rows}),
                "refs": [r["parent_id"] for r in rows if r["parent_id"] in r["refs"]],
            },
        ).fetchall()
        if ask.viewer.can_read(a["space_id"], a["epoch"], a["label_ids"])
    }
    sections: dict[str, list[tuple[float, int, dict]]] = {}
    for c in conn.execute(
        "select chunk_id, artifact_id, page, ord, heading, text from space_file_chunk where chunk_id = any(%s) order by ord",
        ([ref for r in rows if r["parent_id"] in files for ref in r["refs"]],),
    ).fetchall():
        body, title = f"{c['heading']} {c['text']}", files[c["artifact_id"]]["title"]
        rank = ask.query.rank("", body)
        if rank < 2:
            rank = min(ask.query.rank("", f"{title}\n{body}"), 2.0)
        sections.setdefault(c["artifact_id"], []).append((rank, ask.query.coverage(body), c))
    out = []
    for aid, a in files.items():
        if a["inline_text"]:
            out.append(_file_hit(ask, a, rank=ask.query.rank("", a["inline_text"]), text=a["inline_text"]))
        elif aid in sections:
            rank, covered, best = max(sections[aid], key=lambda s: s[:2])
            hit = _file_hit(ask, a, rank=rank, text=best["text"], section=best)
            also = {c["page"] for r, n, c in sections[aid] if (r, n) >= (min(rank, 2.0), covered)}
            hit.extra["pages"] = sorted(also - {None, best["page"]})[:6]
            out.append(hit)
    return out


def _named_files(conn, ask: Ask, want: int, key: Key | None) -> list[Hit]:
    p: dict[str, Any] = {**ask.params(), "limit": want}
    where = f"{_MAY_SEE} and {_IS_OFFERED} and x.kind not in ('scenario', 'diagram')" + _limits(
        ask, "coalesce(x.uploaded_by, 'agent')"
    )
    for i, patterns in enumerate(ask.query.name_patterns()):
        where += f" and conclave_search_name(x.title || ' ' || x.name) like any(%(n{i})s)"
        p[f"n{i}"] = patterns
    if key:
        where += " and (x.created_at, x.artifact_id) < (%(k0)s, %(k1)s)"
        p |= {"k0": key[0], "k1": key[1]}
    rows = conn.execute(
        f"""select {_FILE_COLUMNS} from artifact x {_IS_MEMBER} left join principal p on p.principal_id = x.uploaded_by
            where {where} order by x.created_at desc, x.artifact_id desc limit %(limit)s""",
        p,
    ).fetchall()
    out = []
    for a in rows:
        title = a["title"] or a["name"]
        full = title if a["name"] in title else f"{title} {a['name']}"
        if ask.viewer.can_read(a["space_id"], a["epoch"], a["label_ids"]) and ask.query.in_name(full):
            out.append(_file_hit(ask, a, rank=max(ask.query.rank(full, ""), 3.5)))
    return out


def _find_files(conn, ask: Ask) -> Found:
    by_time = ask.newest or not ask.query
    key, want = (ask.key if by_time else None), _want(ask)
    named = _named_files(conn, ask, want, key)
    in_text: list[Hit] = []
    more = named[-1].key if len(named) >= want else None
    if ask.query:
        if not by_time:
            in_text = _load_sections(conn, ask, _exact_entries(conn, ask, "file"))
        found, stopped = _collect(conn, ask, "file", _load_sections, want, key)
        in_text += found
        more = max((k for k in (more, stopped) if k), default=None)
    best: dict[str, Hit] = {}
    for h in [*in_text, *named]:
        # Versions of one document are one result: the newest that matches. A match in its text says more than its name.
        old = best.get(h.extra["series_id"])
        if old is None or h.extra["version"] > old.extra["version"]:
            best[h.extra["series_id"]] = h
        elif h.extra["version"] == old.extra["version"]:
            keep, other = (h, old) if h.text and (not old.text or h.rank > old.rank) else (old, h)
            best[h.extra["series_id"]] = replace(
                keep,
                rank=max(h.rank, old.rank),
                extra={**keep.extra, "pages": keep.extra["pages"] or other.extra["pages"]},
            )
    page = _page(ask, list(best.values()), more)
    _say_if_older(conn, ask, page.hits)
    return page


def _say_if_older(conn, ask: Ask, hits: list[Hit]) -> None:
    """Mark a match that is only in an earlier version, counting only versions this person can open."""
    if not hits:
        return
    newest = {
        r["series_id"]: r["version"]
        for r in conn.execute(
            f"""select x.series_id, max(x.version) as version from artifact x
                where x.series_id = any(%(series)s) and x.kind not in ('scenario', 'diagram') and {_MAY_SEE} and {_IS_OFFERED}
                group by x.series_id""",
            {**ask.params(), "series": [h.extra["series_id"] for h in hits]},
        ).fetchall()
    }
    for h in hits:
        h.extra["older_version"] = newest.get(h.extra["series_id"], 0) > h.extra["version"]


# ---------------------------------------------------------------- skills, rooms and people

def _by_name(ask: Ask, hits: list[Hit]) -> Found:
    hits.sort(key=lambda h: (-h.rank, h.title.lower(), h.id))
    end = ask.offset + ask.limit
    return Found(hits[ask.offset : end], next_offset=end if len(hits) > end else None)


def _find_skills(conn, ask: Ask) -> Found:
    p: dict[str, Any] = {"viewer": ask.viewer.principal_id}
    where = ""
    for i, patterns in enumerate(ask.query.name_patterns()):
        where += f""" and conclave_search_name(name || ' ' || slug || ' ' || description || ' ' || array_to_string(tags, ' '))
                          like any(%(n{i})s)"""
        p[f"n{i}"] = patterns
    rows = conn.execute(
        f"""select * from skill where enabled and (scope <> 'personal' or owner_id = %(viewer)s) {where}
            order by updated_at desc limit 200""",
        p,
    ).fetchall()
    divisions = _viewer_divisions(conn, ask.viewer.principal_id) if any(r["scope"] == "division" for r in rows) else set()
    out = []
    for r in rows:
        if not _can_read_skill(conn, r, ask.viewer.principal_id, divisions):
            continue
        name = f"{r['name']} {r['slug']}"
        about = " ".join([name, r["description"], *r["tags"]])
        named = bool(ask.query) and ask.query.in_name(name)
        # Any part of its name counts, but only the start of a word in its description.
        if not ask.query or named or (ask.query.in_name(about) and ask.query.coverage(about) == len(ask.query.groups)):
            rank = 4.0 if named else (3.0 if ask.query else 0.0)
            out.append(
                Hit("skill", r["skill_id"], r["name"], f"/skills/{r['skill_id']}", text=r["description"], rank=rank,
                    extra={"slug": r["slug"], "scope": r["scope"]})
            )
    return _by_name(ask, out)


def _find_rooms(conn, ask: Ask) -> Found:
    hits = [
        Hit("room", r.space_id, r.name, f"/spaces/{r.space_id}", space_id=r.space_id,
            rank=ask.query.rank(r.name, "") if ask.query else 0.0)
        for r in ask.viewer.rooms.values()
        if not ask.query or ask.query.in_name(r.name)
    ]
    return _by_name(ask, hits)


# People are only ever found among those who share a room with the viewer.
_SHARES_A_ROOM = """p.active and not p.is_service and p.principal_id in (
  select m.principal_id from space_member m where m.space_id = any(%(rooms)s))"""


def _find_people(conn, ask: Ask) -> Found:
    where, params = _SHARES_A_ROOM, {"rooms": list(ask.viewer.rooms)}
    for i, patterns in enumerate(ask.query.name_patterns()):
        where += f" and conclave_search_name(p.display_name || ' ' || p.principal_id) like any(%(n{i})s)"
        params[f"n{i}"] = patterns
    rows = conn.execute(
        f"select p.principal_id, p.display_name from principal p where {where} order by p.display_name limit 2000", params
    ).fetchall()
    return _by_name(
        ask,
        [
            Hit("person", r["principal_id"], r["display_name"], f"/search#from={r['principal_id']}",
                rank=ask.query.rank(r["display_name"], "") if ask.query else 0.0)
            for r in rows
            if not ask.query or ask.query.in_name(f"{r['display_name']} {r['principal_id']}")
        ],
    )


def people_called(conn, viewer: Viewer, name: str, limit: int = 20) -> list[dict]:
    """People the viewer shares a room with whose name (any part of it) or id starts this way; everyone for ''."""
    wanted = " ".join(name.lower().split())
    part = "".join(f"\\{ch}" if ch in "\\%_" else ch for ch in wanted)
    rows = conn.execute(
        f"""select p.principal_id, p.display_name from principal p
            where {_SHARES_A_ROOM}
              and (lower(regexp_replace(p.display_name, '\\s+', ' ', 'g')) like %(part)s or lower(p.principal_id) like %(start)s)
            order by p.display_name limit 2000""",
        {"rooms": list(viewer.rooms), "part": f"%{part}%", "start": f"{part}%"},
    ).fetchall()
    exact = [r for r in rows if wanted in (r["display_name"].lower(), r["principal_id"].lower())]
    return (exact or [r for r in rows if _starts(r["display_name"], wanted) or r["principal_id"].lower().startswith(wanted)])[:limit]


def past_authors(conn, viewer: Viewer, name: str) -> list[dict]:
    """People who have left, found only through something of theirs that the viewer can still read."""
    wanted = " ".join(name.lower().split())
    rows = conn.execute(
        "select principal_id, display_name from principal where lower(display_name) like %s or lower(principal_id) = %s limit 50",
        (f"%{wanted.replace('%', '').replace('_', '')}%", wanted),
    ).fetchall()
    ask = Ask(viewer, Query(), list(viewer.rooms), authors=[r["principal_id"] for r in rows if _starts(r["display_name"], wanted) or r["principal_id"].lower() == wanted])
    if not ask.authors:
        return []
    seen = {
        r["author"]
        for r in conn.execute(
            f"""select distinct x.author from search_entry x
                left join message m on x.kind in ('message', 'answer') and m.message_id = x.ref_id
                left join message r on r.message_id = m.thread_root_id and r.space_id = m.space_id and r.thread_root_id is null
                left join space s on s.space_id = x.space_id
                where {_MAY_SEE}{_limits(ask)}
                  and (m.thread_root_id is null or (
                    r.message_id is not null
                    and (s.kind <> 'private' or r.space_id <> all(%(late)s::text[])
                         or r.epoch >= (%(since)s::int[])[array_position(%(late)s::text[], r.space_id)])
                    and r.label_ids <@ %(labels)s::int[]
                  ))""",
            ask.params(),
        ).fetchall()
    }
    return [r for r in rows if r["principal_id"] in seen]


def rooms_called(viewer: Viewer, name: str) -> list[Room]:
    wanted = " ".join(name.lower().split())
    rooms = list(viewer.rooms.values())
    return (
        [r for r in rooms if wanted in (r.name.lower(), r.space_id.lower())]
        or [r for r in rooms if _starts(r.name, wanted)]
        or [r for r in rooms if wanted in r.name.lower()]
    )


def _starts(name: str, wanted: str) -> bool:
    low = " ".join(name.lower().split())
    return low.startswith(wanted) or f" {wanted}" in low


# ---------------------------------------------------------------- for other features

def room_records(kind: str, label: str, link: str, rows_sql: str) -> Source:
    """A source for rows that belong to a room. ``rows_sql`` selects id, space_id, epoch, label_ids, title, text,
    author and created_at; ``link`` is the app path with ``{id}`` and ``{space_id}``. Made for tables of thousands of
    rows, not millions: names and text are matched without an index."""

    def find(conn, ask: Ask) -> Found:
        by_time = ask.newest or not ask.query
        want = _want(ask)
        batch_size = max(want * 2, BATCH)
        base_params: dict[str, Any] = {**ask.params(), "limit": batch_size}
        base_where = _MAY_SEE + _limits(ask)
        for i, patterns in enumerate(ask.query.name_patterns()):
            base_where += f" and conclave_search_name(x.title || ' ' || x.text) like any(%(n{i})s)"
            base_params[f"n{i}"] = patterns
        cursor = ask.key if by_time else None
        hits: list[Hit] = []
        more: Key | None = None
        for _ in range(MAX_BATCHES):
            where = base_where
            p = dict(base_params)
            if cursor:
                where += " and (x.created_at, x.id) < (%(k0)s, %(k1)s)"
                p |= {"k0": cursor[0], "k1": cursor[2]}
            rows = conn.execute(
                f"""select x.*, p.display_name as author_name from ({rows_sql}) x {_IS_MEMBER}
                    left join principal p on p.principal_id = x.author
                    where {where} order by x.created_at desc, x.id desc limit %(limit)s""",
                p,
            ).fetchall()
            for r in rows:
                if ask.viewer.can_read(r["space_id"], r["epoch"], r["label_ids"]) and ask.query.in_name(f"{r['title']} {r['text']}"):
                    hits.append(
                        Hit(
                            kind=kind,
                            id=r["id"],
                            title=r["title"],
                            text=plain_text(r["text"] or ""),
                            link=link.format(id=r["id"], space_id=r["space_id"]),
                            space_id=r["space_id"],
                            author_id=r["author"],
                            author_name=r["author_name"],
                            created_at=r["created_at"],
                            rank=ask.query.rank(r["title"], r["text"] or ""),
                            key=(r["created_at"], "", r["id"]),
                            labels=frozenset(r["label_ids"] or []),
                        )
                    )
            if len(rows) < batch_size:
                more = None
                break
            cursor = (rows[-1]["created_at"], "", rows[-1]["id"])
            more = cursor
            if len(hits) >= want:
                break
        return _page(ask, hits, more)

    return Source(kind, label, find)


def _find_scenarios(conn, ask: Ask) -> Found:
    """Versioned scenario calculators (``artifact.kind = 'scenario'``), one hit per readable series."""
    by_time = ask.newest or not ask.query
    want = _want(ask)
    batch_size = max(want * 2, BATCH)
    base_params: dict[str, Any] = {**ask.params(), "limit": batch_size}
    base_where = f"{_MAY_SEE} and {_IS_OFFERED} and x.kind = 'scenario'" + _limits(ask, "coalesce(x.uploaded_by, 'agent')")
    for i, patterns in enumerate(ask.query.name_patterns()):
        base_where += f""" and (
            conclave_search_name(
              x.title || ' ' || x.name || ' ' || coalesce(x.meta->>'description', '') || ' ' || coalesce(x.meta->>'headline', '')
            ) like any(%(n{i})s)
            or exists (
              select 1 from space_file_chunk sc
              where sc.artifact_id = x.artifact_id
                and conclave_search_name(sc.heading || ' ' || sc.text) like any(%(n{i})s)
            )
        )"""
        base_params[f"n{i}"] = patterns
    cursor = ask.key if by_time else None
    best: dict[str, Hit] = {}
    more: Key | None = None
    for _ in range(MAX_BATCHES):
        where = base_where
        p = dict(base_params)
        if cursor:
            where += " and (x.created_at, x.artifact_id) < (%(k0)s, %(k1)s)"
            p |= {"k0": cursor[0], "k1": cursor[2]}
        rows = conn.execute(
            f"""select {_FILE_COLUMNS}, x.meta
                from artifact x {_IS_MEMBER}
                left join principal p on p.principal_id = x.uploaded_by
                where {where}
                order by x.created_at desc, x.artifact_id desc limit %(limit)s""",
            p,
        ).fetchall()
        if not rows:
            more = None
            break
        readable = [a for a in rows if ask.viewer.can_read(a["space_id"], a["epoch"], a["label_ids"])]
        chunks_by_art: dict[str, list[str]] = {}
        if readable:
            for c in conn.execute(
                "select artifact_id, heading, text from space_file_chunk where artifact_id = any(%s) order by ord",
                ([a["artifact_id"] for a in readable],),
            ).fetchall():
                chunks_by_art.setdefault(c["artifact_id"], []).append(f"{c['heading']} {c['text']}".strip())
        for a in readable:
            title = a["title"] or a["name"]
            meta = a.get("meta") if isinstance(a.get("meta"), dict) else {}
            headline_bits = [
                f"{h.get('label')}: {h.get('text')}" if h.get("label") and h.get("text") else str(h.get("label") or h.get("text") or "")
                for h in (meta.get("headline") or [])
                if isinstance(h, dict) and (h.get("label") or h.get("text"))
            ]
            parts = [str(meta.get("description") or ""), " · ".join(headline_bits), *chunks_by_art.get(a["artifact_id"], [])]
            text = plain_text("\n".join(x for x in parts if x))
            haystack = f"{title} {a['name']} {text}"
            if ask.query and not ask.query.in_name(haystack):
                continue
            agent = not a["uploaded_by"]
            hit = Hit(
                kind="scenario",
                id=a["artifact_id"],
                title=title,
                text=text,
                link=f"/scenarios/{a['artifact_id']}",
                space_id=a["space_id"],
                author_id=AGENT if agent else a["uploaded_by"],
                author_name=None if agent else a["author_name"],
                created_at=a["created_at"],
                rank=ask.query.rank(title, text) if ask.query else 0.0,
                key=(a["created_at"], "", a["artifact_id"]),
                extra={"series_id": a["series_id"], "version": a["version"]},
                labels=frozenset(a["label_ids"] or []),
            )
            old = best.get(a["series_id"])
            if old is None or a["version"] > old.extra["version"]:
                best[a["series_id"]] = hit
        if len(rows) < batch_size:
            more = None
            break
        cursor = (rows[-1]["created_at"], "", rows[-1]["artifact_id"])
        more = cursor
        if len(best) >= want:
            break
    return _page(ask, list(best.values()), more)


_READABLE_ANSWER = """ans.display <> ''
                and (c.space_id <> all(%(late)s::text[])
                     or (r.epoch >= (%(since)s::int[])[array_position(%(late)s::text[], c.space_id)]
                         and ans.epoch >= (%(since)s::int[])[array_position(%(late)s::text[], c.space_id)]))
                and r.label_ids <@ %(labels)s::int[]
                and ans.label_ids <@ %(labels)s::int[]"""


def _find_grids(conn, ask: Ask) -> Found:
    """Data-room review grids: title, readable questions, and readable cell answers."""
    by_time = ask.newest or not ask.query
    want = _want(ask)
    batch_size = max(want * 2, BATCH)
    base_params: dict[str, Any] = {**ask.params(), "limit": batch_size}
    base_where = _MAY_SEE + _limits(ask, "x.created_by")
    for i, patterns in enumerate(ask.query.name_patterns()):
        base_where += f""" and (
            conclave_search_name(x.title) like any(%(n{i})s)
            or exists (
              select 1 from grid_column gc
              where gc.grid_id = x.grid_id and gc.space_id = x.space_id
                and (gc.space_id <> all(%(late)s::text[])
                     or gc.epoch >= (%(since)s::int[])[array_position(%(late)s::text[], gc.space_id)])
                and gc.label_ids <@ %(labels)s::int[]
                and conclave_search_name(gc.title || ' ' || gc.question) like any(%(n{i})s)
            )
            or exists (
              select 1 from grid_cell c
              join grid_row r on r.row_id = c.row_id
              join grid_answer ans on ans.answer_id = coalesce(c.correction_id, c.answer_id)
              where c.grid_id = x.grid_id and {_READABLE_ANSWER}
                and conclave_search_name(ans.display) like any(%(n{i})s)
            )
        )"""
        base_params[f"n{i}"] = patterns
    cursor = ask.key if by_time else None
    hits: list[Hit] = []
    more: Key | None = None
    for _ in range(MAX_BATCHES):
        where = base_where
        p = dict(base_params)
        if cursor:
            where += " and (x.created_at, x.grid_id) < (%(k0)s, %(k1)s)"
            p |= {"k0": cursor[0], "k1": cursor[2]}
        grids = conn.execute(
            f"""select x.grid_id, x.space_id, x.epoch, x.label_ids, x.title, x.created_by, x.created_at,
                       p.display_name as author_name
                from grid x {_IS_MEMBER}
                left join principal p on p.principal_id = x.created_by
                where {where}
                order by x.created_at desc, x.grid_id desc limit %(limit)s""",
            p,
        ).fetchall()
        if not grids:
            more = None
            break
        readable_grids = [g for g in grids if ask.viewer.can_read(g["space_id"], g["epoch"], g["label_ids"])]
        if readable_grids:
            gids = [g["grid_id"] for g in readable_grids]
            labels_by_grid = {g["grid_id"]: set(g["label_ids"] or []) for g in readable_grids}
            cols_by_grid: dict[str, list[str]] = {}
            for c in conn.execute(
                """select grid_id, space_id, epoch, label_ids, title, question
                   from grid_column where grid_id = any(%s) order by position""",
                (gids,),
            ).fetchall():
                if ask.viewer.can_read(c["space_id"], c["epoch"], c["label_ids"]):
                    cols_by_grid.setdefault(c["grid_id"], []).append(f"{c['title']}: {c['question']}")
                    labels_by_grid[c["grid_id"]].update(c["label_ids"] or [])
            ans_by_grid: dict[str, list[str]] = {}
            # With words to look for, only the answers that have one of them, wherever they are in the grid.
            # Those with an unwanted word come first, because one is enough to leave the grid out.
            unwanted = ask.query.unwanted_patterns()
            words = [p for g in ask.query.name_patterns() for p in g] + unwanted
            first = "conclave_search_name(ans.display) like any(%(unwanted)s) desc, " if unwanted else ""
            for a in conn.execute(
                f"""select grid_id, display, label_ids from (
                     select c.grid_id, ans.display, r.label_ids || ans.label_ids as label_ids,
                            row_number() over (partition by c.grid_id order by {first}r.position, c.column_id) as n
                     from grid_cell c
                     join grid_row r on r.row_id = c.row_id
                     join grid_answer ans on ans.answer_id = coalesce(c.correction_id, c.answer_id)
                     where c.grid_id = any(%(gids)s) and {_READABLE_ANSWER}
                       {"and conclave_search_name(ans.display) like any(%(words)s)" if words else ""}
                   ) x where n <= 30 order by grid_id, n""",
                {**ask.params(), "gids": gids, "words": words, "unwanted": unwanted},
            ).fetchall():
                ans_by_grid.setdefault(a["grid_id"], []).append(a["display"])
                labels_by_grid[a["grid_id"]].update(a["label_ids"] or [])
            for g in readable_grids:
                title = g["title"]
                parts = [*cols_by_grid.get(g["grid_id"], []), *ans_by_grid.get(g["grid_id"], [])]
                text = plain_text(" · ".join(parts))
                if ask.query and not ask.query.in_name(f"{title} {text}"):
                    continue
                hits.append(
                    Hit(
                        kind="grid",
                        id=g["grid_id"],
                        title=title,
                        text=text,
                        link=f"/grids/{g['grid_id']}",
                        space_id=g["space_id"],
                        author_id=g["created_by"],
                        author_name=g["author_name"],
                        created_at=g["created_at"],
                        rank=ask.query.rank(title, text) if ask.query else 0.0,
                        key=(g["created_at"], "", g["grid_id"]),
                        labels=frozenset(labels_by_grid[g["grid_id"]]),
                    )
                )
        if len(grids) < batch_size:
            more = None
            break
        cursor = (grids[-1]["created_at"], "", grids[-1]["grid_id"])
        more = cursor
        if len(hits) >= want:
            break
    return _page(ask, hits, more)


def _find_monitors(conn, ask: Ask) -> Found:
    """Watchlists and monitors in rooms the viewer can read."""
    by_time = ask.newest or not ask.query
    want = _want(ask)
    batch_size = max(want * 2, BATCH)
    base_params: dict[str, Any] = {**ask.params(), "limit": batch_size}
    base_where = _MAY_SEE + _limits(ask, "x.created_by")
    for i, patterns in enumerate(ask.query.name_patterns()):
        base_where += f""" and conclave_search_name(
            x.name || ' ' || coalesce(x.state_reason, '')
            || ' ' || coalesce((select string_agg(el->>'name', ' ') from jsonb_array_elements(coalesce(x.subjects, '[]'::jsonb)) el), '')
            || ' ' || coalesce((select string_agg(el->>'name', ' ') from jsonb_array_elements(coalesce(x.figures, '[]'::jsonb)) el), '')
        ) like any(%(n{i})s)"""
        base_params[f"n{i}"] = patterns
    cursor = ask.key if by_time else None
    hits: list[Hit] = []
    more: Key | None = None
    for _ in range(MAX_BATCHES):
        where = base_where
        p = dict(base_params)
        if cursor:
            where += " and (x.created_at, x.monitor_id) < (%(k0)s, %(k1)s)"
            p |= {"k0": cursor[0], "k1": cursor[2]}
        rows = conn.execute(
            f"""select x.monitor_id, x.space_id, x.epoch, x.label_ids, x.name, x.subjects, x.figures,
                       x.state, x.state_reason, x.created_by, x.created_at, p.display_name as author_name
                from monitor x {_IS_MEMBER}
                left join principal p on p.principal_id = x.created_by
                where {where}
                order by x.created_at desc, x.monitor_id desc limit %(limit)s""",
            p,
        ).fetchall()
        if not rows:
            more = None
            break
        for r in rows:
            if not ask.viewer.can_read(r["space_id"], r["epoch"], r["label_ids"]):
                continue
            title = r["name"]
            subjects = [str(s.get("name") or "") for s in (r["subjects"] or []) if isinstance(s, dict) and s.get("name")]
            figures = [str(f.get("name") or "") for f in (r["figures"] or []) if isinstance(f, dict) and f.get("name")]
            bits = []
            if subjects:
                bits.append("Watching " + ", ".join(subjects[:8]))
            if figures:
                bits.append(", ".join(figures[:8]))
            if r["state_reason"]:
                bits.append(r["state_reason"])
            text = plain_text(" · ".join(bits))
            if ask.query and not ask.query.in_name(f"{title} {text}"):
                continue
            hits.append(
                Hit(
                    kind="monitor",
                    id=r["monitor_id"],
                    title=title,
                    text=text,
                    link=f"/monitors/{r['monitor_id']}",
                    space_id=r["space_id"],
                    author_id=r["created_by"],
                    author_name=r["author_name"],
                    created_at=r["created_at"],
                    rank=ask.query.rank(title, text) if ask.query else 0.0,
                    key=(r["created_at"], "", r["monitor_id"]),
                    labels=frozenset(r["label_ids"] or []),
                    extra={"state": r["state"]},
                )
            )
        if len(rows) < batch_size:
            more = None
            break
        cursor = (rows[-1]["created_at"], "", rows[-1]["monitor_id"])
        more = cursor
        if len(hits) >= want:
            break
    return _page(ask, hits, more)


def _find_diagrams(conn, ask: Ask) -> Found:
    """Versioned collaborative diagrams (``artifact.kind = 'diagram'``), one hit per readable series."""
    by_time = ask.newest or not ask.query
    want = _want(ask)
    batch_size = max(want * 2, BATCH)
    base_params: dict[str, Any] = {**ask.params(), "limit": batch_size}
    base_where = f"{_MAY_SEE} and {_IS_OFFERED} and x.kind = 'diagram'" + _limits(ask, "coalesce(x.uploaded_by, 'agent')")
    for i, patterns in enumerate(ask.query.name_patterns()):
        base_where += f""" and (
            conclave_search_name(
              x.title || ' ' || x.name || ' ' || coalesce(x.meta->>'description', '')
            ) like any(%(n{i})s)
            or exists (
              select 1 from space_file_chunk sc
              where sc.artifact_id = x.artifact_id
                and conclave_search_name(sc.heading || ' ' || sc.text) like any(%(n{i})s)
            )
        )"""
        base_params[f"n{i}"] = patterns
    cursor = ask.key if by_time else None
    best: dict[str, Hit] = {}
    more: Key | None = None
    for _ in range(MAX_BATCHES):
        where = base_where
        p = dict(base_params)
        if cursor:
            where += " and (x.created_at, x.artifact_id) < (%(k0)s, %(k1)s)"
            p |= {"k0": cursor[0], "k1": cursor[2]}
        rows = conn.execute(
            f"""select {_FILE_COLUMNS}, x.meta
                from artifact x {_IS_MEMBER}
                left join principal p on p.principal_id = x.uploaded_by
                where {where}
                order by x.created_at desc, x.artifact_id desc limit %(limit)s""",
            p,
        ).fetchall()
        if not rows:
            more = None
            break
        readable = [a for a in rows if ask.viewer.can_read(a["space_id"], a["epoch"], a["label_ids"])]
        chunks_by_art: dict[str, list[str]] = {}
        if readable:
            for c in conn.execute(
                "select artifact_id, heading, text from space_file_chunk where artifact_id = any(%s) order by ord",
                ([a["artifact_id"] for a in readable],),
            ).fetchall():
                chunks_by_art.setdefault(c["artifact_id"], []).append(f"{c['heading']} {c['text']}".strip())
        for a in readable:
            title = a["title"] or a["name"]
            meta = a.get("meta") if isinstance(a.get("meta"), dict) else {}
            parts = [str(meta.get("description") or ""), *chunks_by_art.get(a["artifact_id"], [])]
            text = plain_text("\n".join(x for x in parts if x))
            haystack = f"{title} {a['name']} {text}"
            if ask.query and not ask.query.in_name(haystack):
                continue
            agent = not a["uploaded_by"]
            hit = Hit(
                kind="diagram",
                id=a["artifact_id"],
                title=title,
                text=text,
                link=f"/diagrams/{a['artifact_id']}",
                space_id=a["space_id"],
                author_id=AGENT if agent else a["uploaded_by"],
                author_name=None if agent else a["author_name"],
                created_at=a["created_at"],
                rank=ask.query.rank(title, text) if ask.query else 0.0,
                key=(a["created_at"], "", a["artifact_id"]),
                extra={"series_id": a["series_id"], "version": a["version"]},
                labels=frozenset(a["label_ids"] or []),
            )
            old = best.get(a["series_id"])
            if old is None or a["version"] > old.extra["version"]:
                best[a["series_id"]] = hit
        if len(rows) < batch_size:
            more = None
            break
        cursor = (rows[-1]["created_at"], "", rows[-1]["artifact_id"])
        more = cursor
        if len(best) >= want:
            break
    return _page(ask, list(best.values()), more)


register(Source("room", "Rooms", _find_rooms, by_room=False))
register(Source("person", "People", _find_people, by_room=False))
register(Source("file", "Files", _find_files))
register(Source("grid", "Data rooms", _find_grids))
register(Source("monitor", "Monitors", _find_monitors))
register(Source("scenario", "Calculators", _find_scenarios))
register(Source("diagram", "Diagrams", _find_diagrams))
register(Source("answer", "Agent answers", _text_source("answer", _load_messages)))
register(Source("message", "Messages", _text_source("message", _load_messages)))
register(Source("note", "Pinned notes", _text_source("note", _load_notes)))
register(Source("skill", "Skills", _find_skills, by_room=False))
