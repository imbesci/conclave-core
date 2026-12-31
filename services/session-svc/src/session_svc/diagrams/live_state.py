from __future__ import annotations

import json
from typing import Any

from session_svc.diagrams.access import _load_inline_elements


def _read_live_state_readonly(conn, true_latest_meta: dict[str, Any]) -> dict[str, Any]:
    """Read authoritative live state for `true_latest_meta` without taking write locks (H3)."""
    series_id = str(true_latest_meta["series_id"])
    row = conn.execute(
        """
        select series_id, space_id, base_artifact_id, base_version, vis_epoch, vis_labels, seq, elements, dirty, dirty_by
        from diagram_live_state
        where series_id = %s
        """,
        (series_id,),
    ).fetchone()
    if (
        row
        and int(row["base_version"]) == int(true_latest_meta["version"])
        and row["base_artifact_id"] == true_latest_meta["artifact_id"]
    ):
        els = row["elements"] if isinstance(row["elements"], list) else []
        return {
            "series_id": series_id,
            "space_id": str(row["space_id"]),
            "base_artifact_id": str(row["base_artifact_id"]),
            "base_version": int(row["base_version"]),
            "vis_epoch": int(row["vis_epoch"]),
            "vis_labels": list(row["vis_labels"] or []),
            "seq": int(row["seq"]),
            "elements": els,
            "dirty": bool(row["dirty"]),
            "dirty_by": str(row["dirty_by"] or ""),
        }
    return {
        "series_id": series_id,
        "space_id": str(true_latest_meta["space_id"]),
        "base_artifact_id": str(true_latest_meta["artifact_id"]),
        "base_version": int(true_latest_meta["version"]),
        "vis_epoch": int(true_latest_meta["epoch"]),
        "vis_labels": list(true_latest_meta["label_ids"] or []),
        "seq": int(row["seq"]) if row else 0,
        "elements": _load_inline_elements(conn, str(true_latest_meta["artifact_id"])),
        "dirty": False,
        "dirty_by": "",
    }


def _lock_or_init_live_state(conn, true_latest_meta: dict[str, Any]) -> dict[str, Any]:
    """Ensure `diagram_live_state` is initialized to `true_latest_meta` and locked FOR UPDATE (caller holds series lock)."""
    series_id = str(true_latest_meta["series_id"])
    row = conn.execute(
        """
        select series_id, space_id, base_artifact_id, base_version, vis_epoch, vis_labels, seq, elements, dirty, dirty_by
        from diagram_live_state
        where series_id = %s
        for update
        """,
        (series_id,),
    ).fetchone()
    if (
        row
        and int(row["base_version"]) == int(true_latest_meta["version"])
        and row["base_artifact_id"] == true_latest_meta["artifact_id"]
    ):
        els = row["elements"] if isinstance(row["elements"], list) else []
        return {
            "series_id": series_id,
            "space_id": str(row["space_id"]),
            "base_artifact_id": str(row["base_artifact_id"]),
            "base_version": int(row["base_version"]),
            "vis_epoch": int(row["vis_epoch"]),
            "vis_labels": list(row["vis_labels"] or []),
            "seq": int(row["seq"]),
            "elements": els,
            "dirty": bool(row["dirty"]),
            "dirty_by": str(row["dirty_by"] or ""),
        }
    base_els = _load_inline_elements(conn, str(true_latest_meta["artifact_id"]))
    up = conn.execute(
        """
        insert into diagram_live_state (
            series_id, space_id, base_artifact_id, base_version,
            vis_epoch, vis_labels, seq, elements, dirty, dirty_by, updated_at
        ) values (%s, %s, %s, %s, %s, %s, 1, %s::jsonb, false, '', now())
        on conflict (series_id) do update set
            base_artifact_id = excluded.base_artifact_id,
            base_version = excluded.base_version,
            vis_epoch = excluded.vis_epoch,
            vis_labels = excluded.vis_labels,
            seq = diagram_live_state.seq + 1,
            elements = excluded.elements,
            dirty = false,
            dirty_by = '',
            updated_at = now()
        returning series_id, space_id, base_artifact_id, base_version, vis_epoch, vis_labels, seq, elements, dirty, dirty_by
        """,
        (
            series_id,
            true_latest_meta["space_id"],
            true_latest_meta["artifact_id"],
            int(true_latest_meta["version"]),
            int(true_latest_meta["epoch"]),
            list(true_latest_meta["label_ids"] or []),
            json.dumps(base_els, ensure_ascii=False, separators=(",", ":")),
        ),
    ).fetchone()
    return {
        "series_id": series_id,
        "space_id": str(up["space_id"]),
        "base_artifact_id": str(up["base_artifact_id"]),
        "base_version": int(up["base_version"]),
        "vis_epoch": int(up["vis_epoch"]),
        "vis_labels": list(up["vis_labels"] or []),
        "seq": int(up["seq"]),
        "elements": up["elements"] if isinstance(up["elements"], list) else base_els,
        "dirty": False,
        "dirty_by": "",
    }
