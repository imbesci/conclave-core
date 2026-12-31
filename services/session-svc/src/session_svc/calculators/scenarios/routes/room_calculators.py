from __future__ import annotations

from copy import deepcopy
from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.access.viewer_access.calculators import can_remove_room_calculator, series_origin_creators
from session_svc.calculators.model import formats, normalising
from session_svc.calculators.scenarios.access import _require_viewer_space
from session_svc.calculators.scenarios.copying import room_for_new_calculator
from session_svc.calculators.scenarios.schemas import HumanScenarioCreateIn
from session_svc.calculators.scenarios.serializing import _list_item, _serialize_scenario, _visible_versions
from session_svc.calculators.scenarios.stamps import _server_stamp, _strip_client_stamps
from session_svc.calculators.scenarios.storage import SCENARIO_KIND, _insert_scenario_version
from session_svc.calculators.templates import catalog as templates
from session_svc.documents.versioned_artifacts import latest_in_own_rooms
from session_svc.spaces.membership.lookups import _principal


def add_room_calculators_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/scenarios/templates")
    def get_templates(_=EdgeOrCoreCaller) -> list[dict[str, Any]]:
        return templates.list_templates()

    @router.get("/v1/scenarios")
    def list_my_scenarios(
        viewer: str, q: str | None = None, limit: int = 100, _=EdgeOrCoreCaller
    ) -> list[dict[str, Any]]:
        """List the latest visible version of every calculator in all open rooms ``viewer`` is in."""
        with db.tx() as conn:
            from session_svc.features.evaluation import is_feature_enabled

            rows = latest_in_own_rooms(
                conn,
                viewer=viewer,
                kind=SCENARIO_KIND,
                needle=q or "",
                limit=max(1, min(limit, 200)),
                room_allowed=lambda space_id: is_feature_enabled(
                    conn, "calculators", viewer, space_id=space_id
                ),
            )
            return [
                _list_item(
                    r,
                    r["space_id"],
                    r["space_name"],
                    int(r["version_count"]),
                    can_remove=can_remove_room_calculator(
                        conn,
                        {
                            "kind": r["space_kind"],
                            "created_by": r["space_created_by"],
                            "division_id": r["space_division_id"],
                            "archived_at": None,
                        },
                        r.get("origin_creator"),
                        viewer,
                    ),
                )
                for r in rows
            ]

    @router.get("/v1/spaces/{space_id}/scenarios")
    def list_space_scenarios(
        space_id: str,
        viewer: str,
        q: str | None = None,
        limit: int = 50,
        _=EdgeOrCoreCaller,
    ) -> list[dict[str, Any]]:
        """List the latest visible version of every calculator in ``space_id``."""
        bounded_limit = max(1, min(limit, 100))
        needle = (q or "").strip().casefold()
        with db.tx() as conn:
            space, mem, mine = _require_viewer_space(conn, space_id, viewer)
            from session_svc.calculators.library.feature_checks import require_calculators_enabled

            require_calculators_enabled(conn, viewer, space_id=space_id)
            min_ep = mem["joined_epoch"] if space["kind"] == "private" else 0
            rows = conn.execute(
                """
                select artifact_id, series_id, version, title, epoch, task_id, uploaded_by, meta, label_ids, created_at
                from artifact
                where space_id = %s and kind = %s and epoch >= %s and deleted_at is null
                order by series_id, version desc, created_at desc
                """,
                (space_id, SCENARIO_KIND, min_ep),
            ).fetchall()
            latest_by_series: dict[str, dict[str, Any]] = {}
            counts: dict[str, int] = {}
            for r in rows:
                if not label_set_readable(r["label_ids"], mine):
                    continue
                sid = r["series_id"]
                counts[sid] = counts.get(sid, 0) + 1
                if sid not in latest_by_series:
                    latest_by_series[sid] = dict(r)
            origin_by_series = series_origin_creators(
                conn, space_id, latest_by_series.keys(), kind=SCENARIO_KIND
            )

            items: list[dict[str, Any]] = []
            for sid, r in latest_by_series.items():
                meta = r["meta"] if isinstance(r["meta"], dict) else {}
                title = r["title"] or ""
                desc = str(meta.get("description") or "")
                if needle and needle not in title.casefold() and needle not in desc.casefold():
                    continue
                items.append(
                    _list_item(
                        r,
                        space_id,
                        space["name"],
                        counts[sid],
                        can_remove=can_remove_room_calculator(conn, space, origin_by_series.get(sid), viewer),
                    )
                )
            items.sort(key=lambda x: x["created_at"], reverse=True)
            return items[:bounded_limit]

    @router.post("/v1/spaces/{space_id}/scenarios", status_code=201)
    def create_human_scenario(
        space_id: str, body: HumanScenarioCreateIn, _=EdgeOrCoreCaller
    ) -> dict[str, Any]:
        """Start a calculator in a room from a built-in template or a provided document."""
        if bool(body.template_id) == (body.document is not None):
            raise HTTPException(400, "provide either template_id or document")

        raw_doc: dict[str, Any]
        if body.template_id:
            tpl = templates.get_template(body.template_id)
            if not tpl:
                raise HTTPException(404, "unknown template")
            raw_doc = deepcopy(tpl["document"])
            if body.title and body.title.strip():
                raw_doc["title"] = body.title.strip()
        else:
            raw_doc = deepcopy(body.document or {})
            if body.title and body.title.strip():
                raw_doc["title"] = body.title.strip()
            _strip_client_stamps(raw_doc, strip_sources=True)

        try:
            doc, warnings = normalising.normalise(raw_doc)
        except formats.ScenarioProblems as exc:
            raise HTTPException(422, {"message": str(exc), "problems": exc.problems}) from exc

        with db.tx() as conn:
            space, mem, mine, lids = room_for_new_calculator(
                conn, space_id, body.created_by, doc, own_document=body.document is not None
            )
            actor = _principal(conn, body.created_by)
            if body.document is not None:
                stamp = _server_stamp(actor)
                for inp in doc.get("inputs") or []:
                    inp["set_by"] = dict(stamp)
                for case in doc.get("cases") or []:
                    case["by"] = dict(stamp)
            model = normalising.load(doc)
            art = _insert_scenario_version(
                conn,
                space=space,
                epoch=int(space["current_epoch"]),
                doc=doc,
                model=model,
                label_ids=lids,
                actor_id=body.created_by,
                actor_name=actor.get("display_name") or body.created_by,
                uploaded_by=body.created_by,
                template_id=body.template_id,
                post_message=body.post_message,
            )
            versions = _visible_versions(conn, space, mem, art["series_id"], mine)
            return {
                **_serialize_scenario(conn, space, art, versions, viewer=body.created_by),
                "warnings": warnings,
            }
