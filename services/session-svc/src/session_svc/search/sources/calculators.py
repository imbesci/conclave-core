from __future__ import annotations

from typing import Any

from session_svc.search.query import plain_text
from session_svc.search.sources.files import _FILE_COLUMNS
from session_svc.search.sources.paging import _IS_MEMBER, _IS_OFFERED, _MAY_SEE, _limits, _page, _want
from session_svc.search.sources.results import Ask, Found, Hit
from session_svc.search.sources.viewer import AGENT, BATCH, MAX_BATCHES, Key


def _find_scenarios(conn, ask: Ask) -> Found:
    """Versioned scenario calculators (``artifact.kind = 'scenario'``), one hit per readable series."""
    by_time = ask.newest or not ask.query
    want = _want(ask)
    batch_size = max(want * 2, BATCH)
    base_params: dict[str, Any] = {**ask.params(), "limit": batch_size}
    base_where = f"{_MAY_SEE} and {_IS_OFFERED} and x.kind = 'scenario'" + _limits(
        ask, "coalesce(x.uploaded_by, 'agent')"
    )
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
                f"{h.get('label')}: {h.get('text')}"
                if h.get("label") and h.get("text")
                else str(h.get("label") or h.get("text") or "")
                for h in (meta.get("headline") or [])
                if isinstance(h, dict) and (h.get("label") or h.get("text"))
            ]
            parts = [
                str(meta.get("description") or ""),
                " · ".join(headline_bits),
                *chunks_by_art.get(a["artifact_id"], []),
            ]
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
