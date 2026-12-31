from __future__ import annotations

from typing import Any

from session_svc.agents.skills.access import _can_read_skill, _viewer_divisions
from session_svc.search.query import Query, plain_text
from session_svc.search.sources.paging import _IS_MEMBER, _IS_OFFERED, _MAY_SEE, _limits, _page, _want
from session_svc.search.sources.results import Ask, Found, Hit, Source
from session_svc.search.sources.viewer import BATCH, MAX_BATCHES, Key, Room, Viewer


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
    divisions = (
        _viewer_divisions(conn, ask.viewer.principal_id)
        if any(r["scope"] == "division" for r in rows)
        else set()
    )
    out = []
    for r in rows:
        if not _can_read_skill(conn, r, ask.viewer.principal_id, divisions):
            continue
        name = f"{r['name']} {r['slug']}"
        about = " ".join([name, r["description"], *r["tags"]])
        named = bool(ask.query) and ask.query.in_name(name)
        if (
            not ask.query
            or named
            or (ask.query.in_name(about) and ask.query.coverage(about) == len(ask.query.groups))
        ):
            rank = 4.0 if named else (3.0 if ask.query else 0.0)
            out.append(
                Hit(
                    "skill",
                    r["skill_id"],
                    r["name"],
                    f"/skills/{r['skill_id']}",
                    text=r["description"],
                    rank=rank,
                    extra={"slug": r["slug"], "scope": r["scope"]},
                )
            )
    return _by_name(ask, out)


def _find_rooms(conn, ask: Ask) -> Found:
    hits = [
        Hit(
            "room",
            r.space_id,
            r.name,
            f"/spaces/{r.space_id}",
            space_id=r.space_id,
            rank=ask.query.rank(r.name, "") if ask.query else 0.0,
        )
        for r in ask.viewer.rooms.values()
        if not ask.query or ask.query.in_name(r.name)
    ]
    return _by_name(ask, hits)


_SHARES_A_ROOM = """p.active and not p.is_service and p.principal_id in (
  select m.principal_id from space_member m where m.space_id = any(%(rooms)s))"""


def _find_people(conn, ask: Ask) -> Found:
    where, params = _SHARES_A_ROOM, {"rooms": list(ask.viewer.rooms)}
    for i, patterns in enumerate(ask.query.name_patterns()):
        where += f" and conclave_search_name(p.display_name || ' ' || p.principal_id) like any(%(n{i})s)"
        params[f"n{i}"] = patterns
    rows = conn.execute(
        f"select p.principal_id, p.display_name from principal p where {where} order by p.display_name limit 2000",
        params,
    ).fetchall()
    return _by_name(
        ask,
        [
            Hit(
                "person",
                r["principal_id"],
                r["display_name"],
                f"/search#from={r['principal_id']}",
                rank=ask.query.rank(r["display_name"], "") if ask.query else 0.0,
            )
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
    return (
        exact
        or [
            r
            for r in rows
            if _starts(r["display_name"], wanted) or r["principal_id"].lower().startswith(wanted)
        ]
    )[:limit]


def past_authors(conn, viewer: Viewer, name: str) -> list[dict]:
    """People who have left, found only through something of theirs that the viewer can still read."""
    wanted = " ".join(name.lower().split())
    rows = conn.execute(
        "select principal_id, display_name from principal where lower(display_name) like %s or lower(principal_id) = %s limit 50",
        (f"%{wanted.replace('%', '').replace('_', '')}%", wanted),
    ).fetchall()
    ask = Ask(
        viewer,
        Query(),
        list(viewer.rooms),
        authors=[
            r["principal_id"]
            for r in rows
            if _starts(r["display_name"], wanted) or r["principal_id"].lower() == wanted
        ],
    )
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
                if ask.viewer.can_read(r["space_id"], r["epoch"], r["label_ids"]) and ask.query.in_name(
                    f"{r['title']} {r['text']}"
                ):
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
