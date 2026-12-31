from __future__ import annotations

import json
from typing import Any

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException

from session_svc.calculators.model import formats, normalising
from session_svc.calculators.scenarios.access import _require_viewer_scenario
from session_svc.calculators.scenarios.schemas import ExportExcelIn, WorkbookPlanIn
from session_svc.calculators.scenarios.serializing import _record_scenario_export_audit
from session_svc.calculators.scenarios.storage import _excel_filename
from session_svc.calculators.workbook.layout import workbook
from session_svc.files.stored_files import require_room_save, room_save_reason, save_artifact


def add_export_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/scenarios/{scenario_id}/workbook-plan")
    def build_workbook_plan(scenario_id: str, body: WorkbookPlanIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Lay out the calculator as Excel cells with live formulas for Edge to render to .xlsx."""
        with db.tx() as conn:
            space, _mem, art, _mine = _require_viewer_scenario(conn, scenario_id, body.viewer)
            from session_svc.calculators.library.feature_checks import require_calculators_enabled

            require_calculators_enabled(conn, body.viewer, space_id=space["space_id"])
            doc = json.loads(art["inline_content"])
            model = normalising.load(doc)
            try:
                checked = model.read_values(body.values) if body.values else {}
            except formats.ScenarioProblems as exc:
                raise HTTPException(422, {"message": str(exc), "problems": exc.problems}) from exc
            plan = workbook.workbook(model, checked)
            save_reason = room_save_reason(
                conn,
                space,
                int(art["epoch"]),
                item="this calculator was created",
                viewer=body.viewer,
                label_ids=art["label_ids"] or [],
            )
            export_id = new_id("scx")
            _record_scenario_export_audit(
                conn,
                export_id=export_id,
                op="insert",
                scenario_id=art["artifact_id"],
                series_id=art["series_id"],
                space_id=space["space_id"],
                epoch=int(art["epoch"]),
                label_ids=sorted(art["label_ids"] or []),
                exported_by=body.viewer,
                artifact_id=None,
            )
            return {
                "export_id": export_id,
                "scenario_id": art["artifact_id"],
                "space_id": space["space_id"],
                "epoch": int(space["current_epoch"]),
                "can_save": not save_reason,
                "save_reason": save_reason,
                "title": doc["title"],
                "filename": _excel_filename(doc["title"]),
                "plan": plan,
            }

    @router.post("/v1/scenarios/{scenario_id}/export-excel", status_code=201)
    def register_exported_excel(scenario_id: str, body: ExportExcelIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Register the Edge-generated .xlsx workbook as a room artifact inheriting the calculator's labels."""
        with db.tx() as conn:
            space, _mem, art, _mine = _require_viewer_scenario(conn, scenario_id, body.saved_by)
            from session_svc.calculators.library.feature_checks import require_calculators_enabled

            require_calculators_enabled(conn, body.saved_by, space_id=space["space_id"])
            require_room_save(
                conn,
                space,
                int(art["epoch"]),
                detail="Someone joined this room after this calculator was created, so the Excel export can't be saved into it. Download it instead.",
            )
            title = f"{art['title'] or 'Calculator'} (Excel)"
            note = body.note.strip()
            msg = (
                f"Exported calculator “{art['title']}” to Excel" + (f" ({note})" if note else "")
                if body.post_message
                else None
            )
            saved = save_artifact(
                conn,
                body.file,
                space=space,
                saved_by=body.saved_by,
                label_ids=art["label_ids"] or [],
                source_epoch=int(art["epoch"]),
                title=title,
                note=note,
                source={"feature": "scenario", "ref": art["artifact_id"], "series_id": art["series_id"]},
                message=msg,
            )
            _record_scenario_export_audit(
                conn,
                export_id=body.export_id or new_id("scx"),
                op="update" if body.export_id else "insert",
                scenario_id=art["artifact_id"],
                series_id=art["series_id"],
                space_id=space["space_id"],
                epoch=int(saved["epoch"]),
                label_ids=sorted(saved["label_ids"] or []),
                exported_by=body.saved_by,
                artifact_id=saved["artifact_id"],
            )
            return saved
