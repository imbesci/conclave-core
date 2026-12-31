from __future__ import annotations

from dataclasses import replace
from typing import Any

from session_svc.search.sources.paging import (
    _IS_MEMBER,
    _IS_OFFERED,
    _MAY_SEE,
    _collect,
    _exact_entries,
    _limits,
    _page,
    _want,
)
from session_svc.search.sources.results import Ask, Found, Hit
from session_svc.search.sources.rooms_and_people import _say_if_older
from session_svc.search.sources.viewer import AGENT, Key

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
