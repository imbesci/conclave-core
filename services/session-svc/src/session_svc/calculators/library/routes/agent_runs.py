from __future__ import annotations

import json
from copy import deepcopy
from dataclasses import dataclass, field
from functools import partial
from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from fastapi import APIRouter, HTTPException

from session_svc.calculators import plain_words as words
from session_svc.calculators.house import runs
from session_svc.calculators.library import task_library, text_cleaning
from session_svc.calculators.library.agent_listing import CITE_RUN
from session_svc.calculators.library.schemas import AgentScenarioRunIn, AgentsOrCoreCaller
from session_svc.calculators.model import formats, normalising
from session_svc.calculators.scenarios.agent_sources import (
    _check_and_enrich_agent_sources,
    _require_active_task,
)
from session_svc.calculators.scenarios.serializing import _serialize_results
from session_svc.calculators.scenarios.storage import SCENARIO_KIND
from session_svc.files.room_files import log_reads


@dataclass
class _Chosen:
    """The calculator an agent runs: a room's own, or a version from the library."""

    source: str
    ref_id: str
    title: str
    version: int
    doc: dict[str, Any]
    sha: str
    scope: str = "room"
    slug: str | None = None
    calc_id: str | None = None
    label_ids: set[int] = field(default_factory=set)


def _check_input_sources(
    body: AgentScenarioRunIn, model, inp_set, check_inputs: list[dict[str, Any]]
) -> None:
    for inp_name, raw_src in body.sources.items():
        if inp_name not in model.inputs:
            raise HTTPException(
                422,
                {
                    "message": f"unknown input `{inp_name}` in sources",
                    "problems": [f"sources.{inp_name}: unknown input"],
                },
            )
        inp_copy = deepcopy(model.inputs[inp_name])
        if inp_name in inp_set:
            try:
                inp_copy["default"] = model.read_values_freely({inp_name: inp_set[inp_name]})[0][inp_name]
            except formats.ScenarioProblems as exc:
                raise HTTPException(
                    422,
                    {
                        "message": str(exc),
                        "problems": [f"inputs.{inp_name}: {p}" for p in exc.problems],
                    },
                ) from exc
        inp_copy["source"] = deepcopy(raw_src)
        check_inputs.append(inp_copy)


def _run_batch(
    body: AgentScenarioRunIn, doc: dict[str, Any], model, batch_results: list[dict[str, Any]], keep
) -> None:
    for item in body.batch:
        merged_in = {**body.inputs, **item.inputs}
        try:
            checked, warnings = model.read_values_freely(merged_in)
        except formats.ScenarioProblems as exc:
            raise HTTPException(
                422,
                {
                    "message": f"{item.label}: {exc}",
                    "problems": [f"{item.label}: {p}" for p in exc.problems],
                },
            ) from exc
        run = model.run(checked)
        entry: dict[str, Any] = {
            "label": item.label,
            **keep(checked, run, warnings, item.label),
            "inputs_used": {**model.starting(), **checked},
            "results": _serialize_results(model, run),
        }
        if body.include_working:
            entry["working"] = [
                {
                    "name": f["name"],
                    "label": f["label"],
                    "plain": words.plain(words.in_words(model.trees[f["name"]]), model),
                    "value": run.values[f["name"]]
                    if not isinstance(run.values[f["name"]], formats.Failure)
                    else None,
                }
                for f in doc["formulas"]
            ]
        batch_results.append(entry)


def _finish_run_answer(
    body: AgentScenarioRunIn, doc: dict[str, Any], model, run, resp: dict[str, Any]
) -> dict[str, Any]:
    if model.periods:
        resp["period_labels"] = (doc.get("periods") or {}).get("labels") or []
        resp["period_rows"] = [
            {
                "name": f["name"],
                "label": f["label"],
                "values": [
                    formats.format_value(v, f["format"], f.get("unit", ""), f.get("decimals"))
                    for v in run.values[f["name"]]
                ],
            }
            for f in doc["formulas"]
            if f.get("per_period")
        ]
    if body.include_working:
        resp["working"] = [
            {
                "name": f["name"],
                "label": f["label"],
                "formula": f["formula"],
                "plain": words.plain(words.in_words(model.trees[f["name"]]), model),
                "text": (
                    formats.format_value(
                        run.values[f["name"]], f["format"], f.get("unit", ""), f.get("decimals")
                    )
                    if not f.get("per_period")
                    else ""
                ),
            }
            for f in doc["formulas"]
        ]
    return resp


def _log_and_answer_run(
    conn,
    task,
    chosen: _Chosen,
    batch_results: list[dict[str, Any]],
) -> dict[str, Any]:
    log_reads(
        conn,
        task,
        "scenarios",
        [
            (
                chosen.ref_id,
                sorted(chosen.label_ids),
                {
                    "kind": "calculation_batch",
                    "source": chosen.source,
                    "slug": chosen.slug,
                    "scope": chosen.scope,
                    "version": chosen.version,
                    "title": chosen.title,
                    "sha256": chosen.sha,
                    "count": len(batch_results),
                },
            )
        ],
    )
    return {
        "source": chosen.source,
        "ref_id": chosen.ref_id,
        **({"slug": chosen.slug} if chosen.slug else {}),
        "scope": chosen.scope,
        "version": chosen.version,
        "title": chosen.title,
        "document_sha256": chosen.sha,
        "batch_results": batch_results,
        "cite": CITE_RUN,
        "label_ids": sorted(chosen.label_ids),
    }


def _run_and_record(
    body: AgentScenarioRunIn,
    conn,
    task,
    chosen: _Chosen,
    model,
    keep,
) -> dict[str, Any]:
    if body.batch:
        if len(body.batch) > text_cleaning.MAX_BATCH_RUNS:
            raise HTTPException(
                400, f"batch supports at most {text_cleaning.MAX_BATCH_RUNS} evaluations per call"
            )
        batch_results: list[dict[str, Any]] = []
        _run_batch(body, chosen.doc, model, batch_results, keep)

        return _log_and_answer_run(conn, task, chosen, batch_results)

    try:
        checked, warnings = model.read_values_freely(body.inputs)
    except formats.ScenarioProblems as exc:
        raise HTTPException(422, {"message": str(exc), "problems": exc.problems}) from exc
    run = model.run(checked)
    serialized = _serialize_results(model, run)
    inputs_used = {**model.starting(), **checked}

    log_reads(
        conn,
        task,
        "scenarios",
        [
            (
                chosen.ref_id,
                sorted(chosen.label_ids),
                {
                    "kind": "calculation",
                    "source": chosen.source,
                    "slug": chosen.slug,
                    "scope": chosen.scope,
                    "version": chosen.version,
                    "title": chosen.title,
                    "sha256": chosen.sha,
                    "inputs": inputs_used,
                    "results": serialized,
                },
            )
        ],
    )
    resp: dict[str, Any] = {
        "source": chosen.source,
        "ref_id": chosen.ref_id,
        **({"slug": chosen.slug} if chosen.slug else {}),
        "scope": chosen.scope,
        "version": chosen.version,
        "title": chosen.title,
        "document_sha256": chosen.sha,
        **keep(checked, run, warnings),
        "inputs_used": inputs_used,
        "results": serialized,
        "cite": CITE_RUN,
        "label_ids": sorted(chosen.label_ids),
    }
    return _finish_run_answer(body, chosen.doc, model, run, resp)


def _load_scenario_artifact(body: AgentScenarioRunIn, conn, task, space, min_ep, permitted):
    art = conn.execute(
        "select * from artifact where artifact_id = %s and space_id = %s and kind = %s and deleted_at is null",
        (body.scenario_id, space["space_id"], SCENARIO_KIND),
    ).fetchone()
    if art:
        if (
            art["epoch"] < min_ep
            or art["epoch"] > int(task["epoch"])
            or not label_set_readable(art["label_ids"], permitted)
        ):
            art = None
    else:
        candidates = conn.execute(
            """
                        select * from artifact
                        where series_id = %s and space_id = %s and kind = %s and deleted_at is null
                          and epoch >= %s and epoch <= %s
                        order by version desc, created_at desc
                        """,
            (body.scenario_id, space["space_id"], SCENARIO_KIND, min_ep, int(task["epoch"])),
        ).fetchall()
        art = next((c for c in candidates if label_set_readable(c["label_ids"], permitted)), None)
    if not art:
        raise HTTPException(404, "calculator not found")
    return art


def _choose_room_calculator(body: AgentScenarioRunIn, conn, task, space, min_ep, permitted) -> _Chosen:
    art = _load_scenario_artifact(body, conn, task, space, min_ep, permitted)
    title = art["title"] or art["artifact_id"]
    version = int(art["version"])
    doc = json.loads(art["inline_content"])
    return _Chosen(
        source="room",
        ref_id=art["artifact_id"],
        title=title,
        version=version,
        doc=doc,
        sha=text_cleaning.document_digest(doc)[1],
        label_ids=set(art["label_ids"] or []),
    )


def _choose_library_calculator(body: AgentScenarioRunIn, conn, task, space, min_ep, permitted) -> _Chosen:
    match: dict[str, Any] | None = None
    visible = task_library.visible_library_for_task(
        conn, task, space, only_discoverable=True, min_ep=min_ep, permitted=permitted
    )
    if body.calc_id:
        match = next((c for c in visible if c["calc_id"] == body.calc_id), None)
    elif body.slug:
        want = body.slug.strip().lower().lstrip("/")
        match = next((c for c in visible if c["slug"] == want), None)
    if not match:
        raise HTTPException(
            404,
            "calculator not found or not discoverable in this space (call scenarios__list to see available calculators)",
        )
    return _Chosen(
        source="library",
        ref_id=f"{match['calc_id']}@v{match['active_version']}",
        title=match["title"],
        version=int(match["active_version"]),
        slug=match["slug"],
        scope=match["scope"],
        doc=match["document"] if isinstance(match["document"], dict) else json.loads(match["document"]),
        sha=match["document_sha256"],
        calc_id=match["calc_id"],
        label_ids=set(match.get("label_ids") or []),
    )


def _labels_of_sources(body: AgentScenarioRunIn, conn, task, space, permitted, model) -> set[int]:
    found: set[int] = set()
    input_sets_to_verify: list[dict[str, Any]] = [body.inputs]
    if body.batch:
        input_sets_to_verify = [{**body.inputs, **item.inputs} for item in body.batch]
    for inp_set in input_sets_to_verify:
        check_inputs: list[dict[str, Any]] = []
        _check_input_sources(body, model, inp_set, check_inputs)
        src_labels, src_problems, _src_warnings = _check_and_enrich_agent_sources(
            conn, task, space, permitted, {"inputs": check_inputs, "tables": []}
        )
        if src_problems:
            raise HTTPException(422, {"message": "; ".join(src_problems), "problems": src_problems})
        found |= src_labels
    return found


def _keep_run(
    conn, task, chosen: _Chosen, model, checked: dict[str, Any], run: Any, warnings: list[str], case: str = ""
) -> dict[str, Any]:
    """Records the run, and returns what the agent has to know about it besides the results."""
    run_id = runs.record_run(
        conn,
        task,
        model,
        run,
        given=checked,
        source=chosen.source,
        ref_id=chosen.ref_id,
        calc_id=chosen.calc_id,
        slug=chosen.slug,
        version=chosen.version,
        title=chosen.title,
        sha=chosen.sha,
        label_ids=chosen.label_ids,
        case_label=case,
        warnings=warnings,
    )
    notice = runs.example_notice(model, checked)
    return {
        "run_id": run_id,
        **(
            {
                "example_inputs": [n for n in model.inputs if n not in checked],
                "example_inputs_notice": notice,
            }
            if notice
            else {}
        ),
        **({"warnings": warnings} if warnings else {}),
    }


def _agent_run_scenario(task_id: str, body: AgentScenarioRunIn, db: Database) -> dict[str, Any]:
    if not any((body.slug, body.calc_id, body.scenario_id)):
        raise HTTPException(400, "provide one of slug, calc_id, or scenario_id")

    with db.tx() as conn:
        task, space, min_ep, permitted = _require_active_task(conn, task_id, "scenarios.run")
        if body.scenario_id:
            chosen = _choose_room_calculator(body, conn, task, space, min_ep, permitted)
        else:
            chosen = _choose_library_calculator(body, conn, task, space, min_ep, permitted)
        model = normalising.load(chosen.doc)
        if body.sources:
            chosen.label_ids |= _labels_of_sources(body, conn, task, space, permitted, model)
        return _run_and_record(body, conn, task, chosen, model, partial(_keep_run, conn, task, chosen, model))


def add_agent_runs_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/tasks/{task_id}/scenarios/run")
    def agent_run_scenario(task_id: str, body: AgentScenarioRunIn, _=AgentsOrCoreCaller) -> dict[str, Any]:
        """Agent tool `scenarios.run`: pure, deterministic single or batch evaluation of a discoverable calculator."""
        return _agent_run_scenario(task_id, body, db)
