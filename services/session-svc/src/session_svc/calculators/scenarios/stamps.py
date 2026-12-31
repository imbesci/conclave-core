from __future__ import annotations

from copy import deepcopy
from datetime import UTC, datetime
from typing import Any

from session_svc.calculators.scenarios.schemas import HumanScenarioVersionIn


def _server_stamp(actor: dict[str, Any]) -> dict[str, str]:
    return {
        "id": actor["principal_id"],
        "name": actor.get("display_name") or actor["principal_id"],
        "at": datetime.now(UTC).isoformat(),
    }


def _strip_client_stamps(doc: dict[str, Any], *, strip_sources: bool = False) -> None:
    """Drop client-supplied attribution (`set_by`, `by`) and optionally unverified `source` before normalisation."""
    for inp in doc.get("inputs") or []:
        if isinstance(inp, dict):
            inp.pop("set_by", None)
            if strip_sources:
                inp.pop("source", None)
    if strip_sources:
        for tbl in doc.get("tables") or []:
            if isinstance(tbl, dict):
                tbl.pop("source", None)
    for case in doc.get("cases") or []:
        if isinstance(case, dict):
            case.pop("by", None)


def _input_figure(inp: dict[str, Any]) -> tuple[Any, ...]:
    return (inp.get("type"), inp.get("unit", ""), bool(inp.get("per_period")), inp.get("default"))


def _table_figure(tbl: dict[str, Any]) -> tuple[Any, ...]:
    return (tbl.get("type"), tbl.get("unit", ""), tbl.get("keys"), tbl.get("values"))


def _case_content(case: dict[str, Any]) -> tuple[Any, ...]:
    return (case.get("values") or {}, case.get("note", ""))


def _prepare_human_candidate(parent_doc: dict[str, Any], body: HumanScenarioVersionIn) -> dict[str, Any]:
    """Build the raw candidate document for a human save, stripping all client-supplied attribution and sources."""
    if body.document is not None:
        raw = deepcopy(body.document)
    else:
        raw = deepcopy(parent_doc)
        if body.title is not None:
            raw["title"] = body.title
        if body.description is not None:
            raw["description"] = body.description
        if body.defaults is not None:
            for inp in raw["inputs"]:
                if inp["name"] in body.defaults:
                    inp["default"] = body.defaults[inp["name"]]
        if body.cases is not None:
            raw["cases"] = deepcopy(body.cases)
    _strip_client_stamps(raw, strip_sources=True)
    return raw


def _reconcile_human_stamps_and_sources(
    doc: dict[str, Any], parent_doc: dict[str, Any], actor: dict[str, Any]
) -> None:
    """Stamp `set_by`/`by`/`at` from the server only and keep parent `source` only while the figure is unchanged."""
    stamp = _server_stamp(actor)
    parent_inputs = {i["name"]: i for i in parent_doc.get("inputs") or []}
    parent_tables = {t["name"]: t for t in parent_doc.get("tables") or []}
    parent_cases = {c["name"].casefold(): c for c in parent_doc.get("cases") or []}

    for inp in doc.get("inputs") or []:
        inp.pop("set_by", None)
        inp.pop("source", None)
        prev = parent_inputs.get(inp["name"])
        if prev is not None and _input_figure(inp) == _input_figure(prev):
            if prev.get("set_by"):
                inp["set_by"] = deepcopy(prev["set_by"])
            if prev.get("source"):
                inp["source"] = deepcopy(prev["source"])
        else:
            inp["set_by"] = dict(stamp)

    for tbl in doc.get("tables") or []:
        tbl.pop("source", None)
        prev_t = parent_tables.get(tbl["name"])
        if prev_t is not None and _table_figure(tbl) == _table_figure(prev_t) and prev_t.get("source"):
            tbl["source"] = deepcopy(prev_t["source"])

    for case in doc.get("cases") or []:
        case.pop("by", None)
        prev_c = parent_cases.get(case["name"].casefold())
        if prev_c is not None and _case_content(case) == _case_content(prev_c):
            if prev_c.get("by"):
                case["by"] = deepcopy(prev_c["by"])
        else:
            case["by"] = dict(stamp)


def _reconcile_agent_update_stamps_and_sources(
    doc: dict[str, Any], parent_doc: dict[str, Any]
) -> dict[str, list[dict[str, Any]]]:
    """Keep parent stamps/sources only for unchanged figures; drop stale sources on changed figures; return sources to verify."""
    parent_inputs = {i["name"]: i for i in parent_doc.get("inputs") or []}
    parent_tables = {t["name"]: t for t in parent_doc.get("tables") or []}
    parent_cases = {c["name"].casefold(): c for c in parent_doc.get("cases") or []}

    inputs_to_check: list[dict[str, Any]] = []
    for inp in doc.get("inputs") or []:
        inp.pop("set_by", None)
        prev = parent_inputs.get(inp["name"])
        same_figure = prev is not None and _input_figure(inp) == _input_figure(prev)
        if same_figure and prev.get("set_by"):
            inp["set_by"] = deepcopy(prev["set_by"])
        src = inp.get("source")
        if not src:
            continue
        prev_src = prev.get("source") if prev is not None else None
        if same_figure and prev_src and src == prev_src:
            inp["source"] = deepcopy(prev_src)
        elif not same_figure and prev_src and src == prev_src:
            inp.pop("source", None)
        else:
            inputs_to_check.append(inp)

    tables_to_check: list[dict[str, Any]] = []
    for tbl in doc.get("tables") or []:
        prev_t = parent_tables.get(tbl["name"])
        same_table = prev_t is not None and _table_figure(tbl) == _table_figure(prev_t)
        src = tbl.get("source")
        if not src:
            continue
        prev_src = prev_t.get("source") if prev_t is not None else None
        if same_table and prev_src and src == prev_src:
            tbl["source"] = deepcopy(prev_src)
        elif not same_table and prev_src and src == prev_src:
            tbl.pop("source", None)
        else:
            tables_to_check.append(tbl)

    for case in doc.get("cases") or []:
        case.pop("by", None)
        prev_c = parent_cases.get(case["name"].casefold())
        if prev_c is not None and _case_content(case) == _case_content(prev_c) and prev_c.get("by"):
            case["by"] = deepcopy(prev_c["by"])

    return {"inputs": inputs_to_check, "tables": tables_to_check}
