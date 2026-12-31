from __future__ import annotations

import json
from typing import Any

from conclave_service import new_id
from fastapi import HTTPException

from session_svc.calculators.library.access import require_active_human
from session_svc.features.evaluation import is_feature_enabled
from session_svc.spaces.membership.acting_for import act_as
from session_svc.widgets.presets import PRESETS
from session_svc.widgets.spec import FEATURE, MAX_WIDGETS, WidgetSpec


def _require(conn, principal_id: str) -> None:
    require_active_human(conn, principal_id)
    if not is_feature_enabled(conn, FEATURE, principal_id):
        raise HTTPException(403, "the board is turned off")


def _one_at_a_time(conn, principal_id: str) -> None:
    """One person's changes and reads go one after the other, so the limits below hold with several tabs open."""
    conn.execute("select pg_advisory_xact_lock(hashtextextended('board:' || %s, 0))", (principal_id,))


def _insert(
    conn,
    owner: str,
    *,
    title: str,
    spec: dict,
    size: str,
    position: int,
    refresh_minutes: int = 15,
    label_ids: list[int] | None = None,
    share_id: str | None = None,
) -> str:
    widget_id = new_id("wg")
    conn.execute(
        """insert into widget (widget_id, owner_id, title, spec, size, position, refresh_minutes, label_ids, share_id)
           values (%s, %s, %s, %s, %s, %s, %s, %s, %s)""",
        (
            widget_id,
            owner,
            title,
            json.dumps(spec),
            size,
            position,
            refresh_minutes,
            label_ids or [],
            share_id,
        ),
    )
    return widget_id


def add_widget(
    conn,
    owner: str,
    *,
    title: str,
    spec: WidgetSpec,
    size: str,
    refresh_minutes: int,
    label_ids: list[int] | None = None,
) -> str:
    """Put a widget last on somebody's board. ``label_ids`` are of what an agent had read when it wrote the title and the question."""
    act_as(conn, owner)
    _require(conn, owner)
    _one_at_a_time(conn, owner)
    _seed(conn, owner)
    have = conn.execute(
        "select count(*)::int as n, coalesce(max(position), -1) + 1 as next from widget where owner_id = %s and share_id is null",
        (owner,),
    ).fetchone()
    if have["n"] >= MAX_WIDGETS:
        raise HTTPException(409, f"a board holds up to {MAX_WIDGETS} widgets; remove one first")
    return _insert(
        conn,
        owner,
        title=title,
        spec=_dump(spec),
        size=size,
        position=have["next"],
        refresh_minutes=refresh_minutes,
        label_ids=label_ids,
    )


def change_widget(
    conn,
    was: dict[str, Any],
    *,
    title: str | None,
    spec: WidgetSpec | None,
    size: str | None,
    refresh_minutes: int | None,
    label_ids: list[int] | None = None,
) -> None:
    new = _dump(spec) if spec else was["spec"]
    conn.execute(
        """update widget set title = %s, spec = %s, size = %s, refresh_minutes = %s, label_ids = %s, updated_at = now()
           where widget_id = %s""",
        (
            title or was["title"],
            json.dumps(new),
            size or was["size"],
            refresh_minutes or was["refresh_minutes"],
            sorted({*was["label_ids"], *(label_ids or [])}),
            was["widget_id"],
        ),
    )
    if new != was["spec"]:
        conn.execute("delete from widget_result where widget_id = %s", (was["widget_id"],))


def _seed(conn, owner: str) -> None:
    """A new board starts with the defaults. Only once: one that was emptied stays empty."""
    if not conn.execute(
        "insert into board (principal_id) values (%s) on conflict do nothing returning 1", (owner,)
    ).fetchone():
        return
    for i, p in enumerate(p for p in PRESETS if p["default"]):
        _insert(
            conn,
            owner,
            title=p["title"],
            spec=_dump(WidgetSpec.model_validate(p["spec"])),
            size=p["size"],
            position=i,
        )


def _dump(spec: WidgetSpec) -> dict[str, Any]:
    return spec.model_dump(exclude_none=True, exclude_defaults=True) | {"type": spec.type}
