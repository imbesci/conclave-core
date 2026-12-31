"""Single source of truth for whether one person may see one room, message, thread, task, or file.

Every check here enforces:
1. Active account (`principal.active = true`).
2. Real-time expiry of overdue wall-crossings (`expire_wall_crossings`).
3. Current room membership (`space_member`) and private-room `joined_epoch` floor.
4. Live label entitlements (`viewer_permitted` + `label_set_readable`).
5. Thread-root visibility: a reply or task under `thread_root_id` is hidden whenever its root message is
   pre-join or carries labels the viewer cannot read.

Anything a person may not see looks like it doesn't exist (404), except an inactive account (403) or
endpoints that explicitly preserve 403 for non-members.
"""

from __future__ import annotations

from collections.abc import Iterable

from session_svc.access.permissions import can


def check_calculators_readable(conn, check_id: str, viewer: str) -> bool:
    """M-6 / High 4: Verify ``viewer`` still holds scope access (`group`, `division`, `space`, `personal`) to
    every Library Calculator that certified a calculation in ``check_id``; centralized in `viewer_access`."""
    import json

    from session_svc.calculators.library.access import can_read_calculator

    rows = conn.execute(
        "select calculations from content_claim where check_id = %s and calculations <> '[]'::jsonb",
        (check_id,),
    ).fetchall()
    calc_db_ids: set[str] = set()
    for row in rows:
        calcs = row.get("calculations")
        if isinstance(calcs, str):
            try:
                calcs = json.loads(calcs)
            except (ValueError, TypeError):
                continue
        if not isinstance(calcs, list):
            continue
        for item in calcs:
            if isinstance(item, dict) and item.get("calculator_id"):
                calc_db_ids.add(str(item["calculator_id"]))
    if not calc_db_ids:
        return True
    calc_rows = conn.execute(
        "select * from calculator_def where calc_id = any(%s)",
        (sorted(calc_db_ids),),
    ).fetchall()
    if len(calc_rows) != len(calc_db_ids):
        return False
    return all(can_read_calculator(conn, dict(cr), viewer) for cr in calc_rows)


def series_origin_creators(
    conn, space_id: str, series_ids: Iterable[str], *, kind: str = "scenario"
) -> dict[str, str | None]:
    """Canonical creator for each artifact series, taken from the lowest version of the full series
    (including pre-join or soft-deleted rows) so later edits or epoch boundaries can never reassign ownership."""
    ids = sorted({str(s) for s in series_ids if s})
    if not ids:
        return {}
    rows = conn.execute(
        """
        select distinct on (series_id)
               series_id,
               coalesce(nullif(uploaded_by, ''), meta->>'saved_by') as origin_creator
        from artifact
        where space_id = %s and series_id = any(%s) and kind = %s
        order by series_id, version asc, created_at asc
        """,
        (space_id, ids, kind),
    ).fetchall()
    return {r["series_id"]: r["origin_creator"] for r in rows}


def can_remove_room_calculator(conn, space: dict, origin_creator: str | None, actor: str | None) -> bool:
    """Whether ``actor`` (already verified as a reader in ``space`` via ``viewer_access``) may remove a room
    calculator. Personal rooms: sole owner; private rooms: creator or room owner; division rooms: creator or
    division content moderator / calculator manager."""
    if not actor or space.get("archived_at") is not None:
        return False
    kind = space.get("kind")
    if kind == "personal":
        return True
    if kind == "private":
        return actor == origin_creator or actor == space.get("created_by")
    if kind == "division":
        if actor == origin_creator:
            return True
        div_id = space.get("division_id")
        return bool(
            can(conn, actor, "content.moderate", div_id) or can(conn, actor, "calculators.manage", div_id)
        )
    return False
