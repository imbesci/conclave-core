from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from session_svc.access.viewer_access.calculators import can_remove_room_calculator, series_origin_creators
from session_svc.calculators import plain_words as words
from session_svc.calculators.formula import runtime
from session_svc.calculators.model import document, normalising
from session_svc.calculators.scenarios.storage import SCENARIO_KIND
from session_svc.documents.versioned_artifacts import visible_series_rows
from session_svc.files.stored_files import room_save_reason


def _list_item(
    r: dict[str, Any],
    space_id: str,
    space_name: str,
    version_count: int,
    *,
    can_remove: bool | None = None,
) -> dict[str, Any]:
    """One calculator as the lists show it: ``r`` is its latest version that the viewer may read."""
    meta = r["meta"] if isinstance(r["meta"], dict) else {}
    return {
        "scenario_id": r["artifact_id"],
        "series_id": r["series_id"],
        "space_id": space_id,
        "space_name": space_name,
        "version": int(r["version"]),
        "version_count": version_count,
        "title": r["title"] or "",
        "description": str(meta.get("description") or ""),
        "headline": meta.get("headline") or [],
        "inputs_count": int(meta.get("inputs_count") or 0),
        "outputs_count": int(meta.get("outputs_count") or 0),
        "cases_count": int(meta.get("cases_count") or 0),
        "has_sensitivity": bool(meta.get("has_sensitivity")),
        "has_periods": bool(meta.get("has_periods")),
        "saved_by": meta.get("saved_by") or r["uploaded_by"],
        "saved_by_name": meta.get("saved_by_name") or "",
        "author_role": meta.get("author_role"),
        "template_id": meta.get("template_id"),
        "created_at": r["created_at"],
        **({"can_remove": can_remove} if can_remove is not None else {}),
    }


def _visible_versions(conn, space: dict, mem: dict, series_id: str, mine: set[int]) -> list[dict[str, Any]]:
    visible, visible_ids = visible_series_rows(
        conn, space=space, min_ep=mem["joined_epoch"], series_id=series_id, kind=SCENARIO_KIND, mine=mine
    )
    return [
        {
            "scenario_id": r["artifact_id"],
            "series_id": r["series_id"],
            "version": int(r["version"]),
            "parent_scenario_id": r["parent_artifact_id"] if r["parent_artifact_id"] in visible_ids else None,
            "title": r["title"],
            "saved_by": (r["meta"] or {}).get("saved_by") or r["uploaded_by"],
            "saved_by_name": (r["meta"] or {}).get("saved_by_name")
            or (r["meta"] or {}).get("author_role")
            or "",
            "save_note": (r["meta"] or {}).get("save_note") or "",
            "author_role": (r["meta"] or {}).get("author_role"),
            "headline": (r["meta"] or {}).get("headline") or [],
            "created_at": r["created_at"],
        }
        for r in visible
    ]


def _serialize_results(model: document.Model, run: runtime.Run) -> list[dict[str, Any]]:
    return [
        {
            "name": r.name,
            "label": r.label,
            "value": r.value,
            "text": r.text,
            "tone": r.tone,
            **({"reason": r.reason} if r.reason else {}),
        }
        for r in model.results(run)
    ]


def _record_scenario_export_audit(
    conn,
    *,
    export_id: str,
    op: str,
    scenario_id: str,
    series_id: str,
    space_id: str,
    epoch: int,
    label_ids: list[int],
    exported_by: str,
    artifact_id: str | None = None,
) -> None:
    """Write a structural-only WORM audit event for every calculator Excel export (download or room save)."""
    conn.execute("select set_config('conclave.actor', %s, true)", (exported_by,))
    conn.execute(
        "insert into audit_event (stream, record_id, op, record) values ('scenario_export', %s, %s, %s)",
        (
            export_id,
            op,
            json.dumps(
                {
                    "export_id": export_id,
                    "scenario_id": scenario_id,
                    "series_id": series_id,
                    "space_id": space_id,
                    "epoch": epoch,
                    "label_ids": label_ids,
                    "exported_by": exported_by,
                    "actor": exported_by,
                    "artifact_id": artifact_id,
                    "created_at": datetime.now(UTC).isoformat(),
                }
            ),
        ),
    )


def _serialize_scenario(
    conn,
    space: dict,
    art: dict,
    versions: list[dict[str, Any]],
    *,
    viewer: str | None = None,
) -> dict[str, Any]:
    doc = json.loads(art["inline_content"])
    model = normalising.load(doc)
    run = model.run()
    meta = art["meta"] if isinstance(art["meta"], dict) else {}
    working = [
        {
            "name": f["name"],
            "label": f["label"],
            "per_period": bool(f.get("per_period")),
            "parts": words.in_words(model.trees[f["name"]]),
            "plain": words.plain(words.in_words(model.trees[f["name"]]), model),
            "format": f["format"],
            "unit": f.get("unit", ""),
            "note": f.get("note", ""),
        }
        for f in doc["formulas"]
    ]
    visible_ids = {v["scenario_id"] for v in versions}
    archived = space.get("archived_at") is not None
    origin_creator = series_origin_creators(
        conn, space["space_id"], [art["series_id"]], kind=SCENARIO_KIND
    ).get(art["series_id"])
    export_save_reason = room_save_reason(
        conn,
        space,
        int(art["epoch"]),
        item="this calculator was created",
        viewer=viewer,
        label_ids=art.get("label_ids") or [],
    )
    return {
        "scenario_id": art["artifact_id"],
        "artifact_id": art["artifact_id"],
        "series_id": art["series_id"],
        "version": int(art["version"]),
        "parent_scenario_id": art["parent_artifact_id"] if art["parent_artifact_id"] in visible_ids else None,
        "latest_scenario_id": versions[0]["scenario_id"] if versions else art["artifact_id"],
        "space_id": space["space_id"],
        "space_name": space["name"],
        "archived": archived,
        "can_edit": not archived,
        "can_remove": can_remove_room_calculator(conn, space, origin_creator, viewer),
        "can_save_export": not export_save_reason,
        "export_save_reason": export_save_reason,
        "title": doc["title"],
        "description": doc.get("description", ""),
        "document": doc,
        "order": model.order,
        "per_period": sorted(model.per_period),
        "results": _serialize_results(model, run),
        "headline": words.headline(model),
        "working": working,
        "period_rows": words.period_rows(model) if model.periods else [],
        "versions": versions,
        "saved_by": meta.get("saved_by") or art.get("uploaded_by"),
        "saved_by_name": meta.get("saved_by_name") or "",
        "save_note": meta.get("save_note") or "",
        "template_id": meta.get("template_id"),
        "author_role": meta.get("author_role"),
        "task_id": art.get("task_id"),
        "created_at": art["created_at"],
    }
