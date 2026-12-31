from __future__ import annotations


def never_released_groups(conn, label_ids: list[int]) -> list[str]:
    """Groups behind these labels whose content may never be released wider (`allow_release` is off)."""
    if not label_ids:
        return []
    rows = conn.execute(
        """
        select distinct g.group_id
        from label l
        cross join lateral unnest(l.all_of || l.any_of || l.none_of) as gid
        join acg_group g on g.group_id = gid
        where l.label_id = any(%s) and g.allow_release = false
        order by g.group_id
        """,
        (label_ids,),
    ).fetchall()
    return [r["group_id"] for r in rows]
