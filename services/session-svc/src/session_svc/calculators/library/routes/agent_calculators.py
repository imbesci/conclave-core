from __future__ import annotations

import json
from typing import Any

from conclave_db import Database
from fastapi import APIRouter

from session_svc.calculators.house import answer_check, figures, runs
from session_svc.calculators.library import task_library, text_cleaning
from session_svc.calculators.library.agent_listing import (
    MAX_LISTED,
    _compact_input_schema,
    _compact_output_schema,
    _field_words,
    _fit,
    _query_words,
    _visible_room_scenarios_for_task,
)
from session_svc.calculators.library.schemas import AgentScenarioListIn, AgentsOrCoreCaller, AnswerCheckIn
from session_svc.calculators.library.serializing.scope_labels import _batch_scope_label_maps, _scope_label
from session_svc.calculators.scenarios.agent_sources import _require_active_task
from session_svc.config.tool_policy import check_tool_policy_allowed
from session_svc.features.evaluation import is_feature_enabled
from session_svc.files.room_files import active_task, log_reads


def add_agent_calculators_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/tasks/{task_id}/calculators")
    def list_task_calculators(task_id: str, _=AgentsOrCoreCaller) -> list[dict[str, Any]]:
        """Compact catalog of agent-discoverable calculators for prompt context (<available_calculators>)."""
        with db.tx() as conn:
            task, space, min_ep, permitted = active_task(conn, task_id)
            if all(
                check_tool_policy_allowed(conn, task, space, f"scenarios.{x}") is not None
                for x in ("list", "run")
            ):
                return []
            if not is_feature_enabled(conn, "calculators", task["requested_by"], space_id=space["space_id"]):
                return []

            lib_rows = task_library.visible_library_for_task(
                conn, task, space, only_discoverable=True, min_ep=min_ep, permitted=permitted
            )
            room_rows = _visible_room_scenarios_for_task(conn, task, space, min_ep, permitted)

            room_cap = min(len(room_rows), text_cleaning.MAX_ROOM_IN_CONTEXT)
            lib_cap = min(len(lib_rows), text_cleaning.MAX_CALCULATORS_IN_CONTEXT - room_cap)
            must: dict[str, list[str]] = {}
            for name, r in figures.in_rank(lib_rows):
                must.setdefault(r["calc_id"], []).append(name)
            chosen_lib = sorted(lib_rows, key=lambda r: r["calc_id"] not in must)[:lib_cap]
            chosen_room = room_rows[:room_cap]
            label_maps = _batch_scope_label_maps(conn, chosen_lib)

            out: list[dict[str, Any]] = []
            for r in chosen_lib:
                doc = r["document"] if isinstance(r["document"], dict) else json.loads(r["document"])
                out.append(
                    {
                        "source": "library",
                        "calc_id": r["calc_id"],
                        "slug": r["slug"],
                        "scope": r["scope"],
                        "scope_label": _scope_label(conn, r, label_maps),
                        "version": int(r["active_version"]),
                        "title": r["title"],
                        "description": r.get("description") or "",
                        "when_to_use": r.get("when_to_use") or "",
                        "category": r.get("category") or "Custom",
                        "inputs": [i["name"] for i in doc.get("inputs") or []],
                        "outputs": [o["name"] for o in doc.get("outputs") or []],
                        **({"required_for": must[r["calc_id"]]} if r["calc_id"] in must else {}),
                    }
                )

            for art in chosen_room:
                meta = art.get("meta") if isinstance(art.get("meta"), dict) else {}
                doc = json.loads(art["inline_content"])
                out.append(
                    {
                        "source": "room",
                        "scenario_id": art["artifact_id"],
                        "series_id": art["series_id"],
                        "scope": "room",
                        "scope_label": f"Room: {space['name']}",
                        "version": int(art["version"]),
                        "title": art["title"] or art["artifact_id"],
                        "description": str(meta.get("description") or ""),
                        "when_to_use": "",
                        "inputs": [i["name"] for i in doc.get("inputs") or []],
                        "outputs": [o["name"] for o in doc.get("outputs") or []],
                    }
                )
            return out

    @router.post("/v1/tasks/{task_id}/calculators/check")
    def check_task_answer(task_id: str, body: AnswerCheckIn, _=AgentsOrCoreCaller) -> dict[str, Any]:
        """Before an answer goes out: the required figures it states that no house calculator backs. Changes nothing."""
        with db.tx() as conn:
            task, space, min_ep, permitted = active_task(conn, task_id)
            rules = runs.rules_for_task(conn, task, space, min_ep=min_ep, permitted=permitted)
            if not rules:
                return {"missing": []}
            found = answer_check.check_answer(
                conn, task, space, body.text, rules, min_ep=min_ep, permitted=permitted
            )
            return {"missing": found.missing}

    @router.post("/v1/tasks/{task_id}/scenarios/list")
    def agent_list_scenarios(task_id: str, body: AgentScenarioListIn, _=AgentsOrCoreCaller) -> dict[str, Any]:
        """Agent tool `scenarios.list`: list opt-in library calculators and room calculators with input/output schemas."""
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_active_task(conn, task_id, "scenarios.list")
            wanted = _query_words(body.query)
            found: list[
                tuple[float, dict[str, Any], list[int], tuple[str, list[int], dict[str, Any]] | None]
            ] = []
            looked_at = 0

            if body.scope != "room":
                vis_lib = task_library.visible_library_for_task(
                    conn, task, space, only_discoverable=True, min_ep=min_ep, permitted=permitted
                )
                label_maps = _batch_scope_label_maps(conn, vis_lib)
                must: dict[str, list[str]] = {}
                for name, r in figures.in_rank(vis_lib):
                    must.setdefault(r["calc_id"], []).append(name)
                for r in vis_lib:
                    if body.scope != "all" and r["scope"] != body.scope:
                        continue
                    doc = r["document"] if isinstance(r["document"], dict) else json.loads(r["document"])
                    looked_at += 1
                    fit = _fit(
                        wanted,
                        [r["title"], r["slug"], *must.get(r["calc_id"], [])],
                        [
                            r["description"],
                            r["when_to_use"],
                            r["category"],
                            *(r["tags"] or []),
                            *_field_words(doc),
                        ],
                    )
                    if fit is None:
                        continue
                    r_labels = list(r.get("label_ids") or [])
                    read = (
                        f"{r['calc_id']}@v{r['active_version']}",
                        r_labels,
                        {"kind": "library_list", "slug": r["slug"], "title": r["title"]},
                    )
                    found.append(
                        (
                            fit,
                            {
                                "source": "library",
                                "calc_id": r["calc_id"],
                                "slug": r["slug"],
                                "scope": r["scope"],
                                "scope_label": _scope_label(conn, r, label_maps),
                                "version": int(r["active_version"]),
                                "title": r["title"],
                                "description": r.get("description") or "",
                                "when_to_use": r.get("when_to_use") or "",
                                "category": r.get("category") or "Custom",
                                "tags": list(r.get("tags") or []),
                                **({"required_for": must[r["calc_id"]]} if r["calc_id"] in must else {}),
                                "has_periods": bool(doc.get("periods")),
                                "inputs": _compact_input_schema(doc),
                                "outputs": _compact_output_schema(doc),
                            },
                            r_labels,
                            read if r_labels else None,
                        )
                    )

            if body.include_room and body.scope in ("all", "room"):
                for art in _visible_room_scenarios_for_task(conn, task, space, min_ep, permitted):
                    doc = json.loads(art["inline_content"])
                    looked_at += 1
                    fit = _fit(wanted, [doc["title"]], [doc.get("description", ""), *_field_words(doc)])
                    if fit is None:
                        continue
                    art_labels = list(art.get("label_ids") or [])
                    found.append(
                        (
                            fit,
                            {
                                "source": "room",
                                "scenario_id": art["artifact_id"],
                                "series_id": art["series_id"],
                                "scope": "room",
                                "scope_label": f"Room: {space['name']}",
                                "version": int(art["version"]),
                                "title": doc["title"],
                                "description": doc.get("description", ""),
                                "has_periods": bool(doc.get("periods")),
                                "inputs": _compact_input_schema(doc),
                                "outputs": _compact_output_schema(doc),
                            },
                            art_labels,
                            (
                                art["artifact_id"],
                                art_labels,
                                {
                                    "kind": "scenario_list",
                                    "artifact_id": art["artifact_id"],
                                    "title": doc["title"],
                                },
                            ),
                        )
                    )

            found.sort(key=lambda f: -f[0])
            top = found[:MAX_LISTED]
            reads = [read for *_x, read in top if read]
            if reads:
                log_reads(conn, task, "scenarios", reads)
            note = ""
            if wanted and not found and looked_at:
                note = (
                    f"No calculator fits '{body.query.strip()[:80]}'. There are {looked_at} here in all: call scenarios__list "
                    "without a query to see them before you work it out another way."
                )
            elif len(found) > len(top):
                note = f"Showing the {len(top)} best of {len(found)}. Search with more exact words to see others."
            return {
                "calculators": [item for _fit_, item, *_x in top],
                "count": len(found),
                **({"note": note} if note else {}),
                "label_ids": sorted({lid for _f, _i, labels, _r in top for lid in labels}),
            }
