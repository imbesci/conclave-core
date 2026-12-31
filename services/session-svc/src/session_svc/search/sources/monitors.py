from __future__ import annotations

from typing import Any

from session_svc.search.query import plain_text
from session_svc.search.sources.paging import _IS_MEMBER, _MAY_SEE, _limits, _page, _want
from session_svc.search.sources.results import Ask, Found, Hit
from session_svc.search.sources.viewer import BATCH, MAX_BATCHES, Key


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
            subjects = [
                str(s.get("name") or "")
                for s in (r["subjects"] or [])
                if isinstance(s, dict) and s.get("name")
            ]
            figures = [
                str(f.get("name") or "")
                for f in (r["figures"] or [])
                if isinstance(f, dict) and f.get("name")
            ]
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
