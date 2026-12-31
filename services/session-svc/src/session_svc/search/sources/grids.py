from __future__ import annotations

from typing import Any

from session_svc.search.query import plain_text
from session_svc.search.sources.paging import _IS_MEMBER, _MAY_SEE, _limits, _page, _want
from session_svc.search.sources.results import Ask, Found, Hit
from session_svc.search.sources.viewer import BATCH, MAX_BATCHES, Key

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
