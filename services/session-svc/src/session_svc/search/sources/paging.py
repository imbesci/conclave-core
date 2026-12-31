from __future__ import annotations

from collections.abc import Callable
from typing import Any

from session_svc.search.sources.results import Ask, Found, Hit
from session_svc.search.sources.viewer import BATCH, MAX_BATCHES, OLDEST_CHECKED, SECTIONS, Key
from session_svc.spaces.membership.child_tasks import LEFT_BY_UNFINISHED_CHILD

_MAY_SEE = """x.space_id = any(%(rooms)s)
  and (x.space_id <> all(%(late)s::text[])
       or x.epoch >= (%(since)s::int[])[array_position(%(late)s::text[], x.space_id)])
  and x.label_ids <@ %(labels)s::int[]"""


_IS_MEMBER = """join space_member sm on sm.space_id = x.space_id and sm.principal_id = %(viewer)s
  join space sp on sp.space_id = x.space_id and (sp.kind <> 'private' or x.epoch >= sm.joined_epoch)"""


_IS_OFFERED = f"x.deleted_at is null and not exists (select 1 from task t where t.task_id = x.task_id and {LEFT_BY_UNFINISHED_CHILD})"


def _limits(ask: Ask, author: str = "x.author") -> str:
    out = ""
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


def _collect(
    conn, ask: Ask, kind: str, load: Load, want: int, key: Key | None
) -> tuple[list[Hit], Key | None]:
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
    return Found(
        hits[ask.offset : end], next_offset=end if len(hits) > end else None, more_by_date=more is not None
    )


def _want(ask: Ask) -> int:
    """Best-first pages are cut from one set of candidates; a full results page looks at more of them than the box."""
    return (
        ask.limit + 1 if ask.newest or not ask.query else (40 if ask.limit <= 10 and not ask.offset else 120)
    )
