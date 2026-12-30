"""Scenario models API: versioned calculators stored as artifacts, templates, agent tools, and Excel export plans.

Each version is an `artifact` row (`kind = 'scenario'`, `render_mode = 'scenario'`) holding the normalised JSON
document in `inline_content`, plain-word summary chunks in `space_file_chunk` (so search and version diffs work),
and headline results in `meta`. All governance rules (space membership, private-room joined_epoch, live label checks,
monotonic taint on revisions, DLP scanning, and WORM audit logging) apply on every read and write.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from copy import deepcopy
from datetime import UTC, datetime
from typing import Any

from conclave_contracts import EvidenceRef
from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_service import EdgeOrCoreCaller, new_id, require_caller_roles
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from . import scenario_lang as lang
from . import scenario_model as sm
from . import scenario_templates as templates
from . import scenario_words as words
from . import scenario_xlsx as xlsx
from .artifacts_api import _scan_inline_dlp, _task_taint_labels
from .config_api import check_tool_policy_allowed
from .content_guard import classify_and_check_room_content
from .epochs import epoch_info
from .evidence import HeaderContext, match_quote, source_text
from .grid_checks import FileText, find_quote, value_in, wrong_currency
from .helpers import _principal
from .live import hub
from .room_files import active_task, log_reads
from .stored_files import (
    StoredFile,
    clean_name,
    require_room_save,
    room_save_reason,
    save_artifact,
    version_epoch,
)
from .uploads import _division_upload_labels, _room_file_min_epoch
from .versioned_artifacts import (
    build_version_meta,
    conflict_409,
    insert_inline_artifact_row,
    latest_in_own_rooms,
    post_artifact_card_message,
    prepare_inline_json,
    safe_artifact_filename,
    visible_series_rows,
)
from .viewer_access import (
    can_remove_room_calculator,
    effective_thread_visibility,
    room_scope,
    series_origin_creators,
    visible_artifact_scope,
)

AgentsOrCoreCaller = require_caller_roles(
    "agents:conclave-agents-worker", "agents:conclave-agents-api", "core:conclave-core"
)

SCENARIO_KIND = "scenario"
SCENARIO_MIME = "application/vnd.conclave.scenario+json"
MAX_SCENARIO_BYTES = 200_000
_FIX_SOURCE = "quote the words that give this figure, or omit `source` to show it as an assumption"


def _collect_strings(value: Any, out: list[str], *, depth: int = 0) -> None:
    if depth > 32:
        return
    if isinstance(value, str):
        if value:
            out.append(value)
    elif isinstance(value, dict):
        for v in value.values():
            _collect_strings(v, out, depth=depth + 1)
    elif isinstance(value, list):
        for item in value:
            _collect_strings(item, out, depth=depth + 1)


def _scan_doc_dlp(conn, doc: dict[str, Any], *extra: str) -> None:
    texts: list[str] = [s for s in extra if s]
    _collect_strings(doc, texts)
    hit = _scan_inline_dlp(conn, *texts)
    if hit:
        raise HTTPException(400, f"calculator content blocked by data loss prevention policy ({hit})")


def _filename(title: str) -> str:
    return safe_artifact_filename(title, "calculator", ".scenario.json")


def _excel_filename(title: str) -> str:
    stem = clean_name(title, "calculator")
    for suffix in (".scenario.json", ".xlsx", ".json"):
        if stem.lower().endswith(suffix):
            stem = stem[: -len(suffix)]
    return f"{(stem or 'calculator')[:150]}.xlsx"


def _build_meta(
    model: sm.Model,
    *,
    sha: str,
    saved_by: str,
    saved_by_name: str,
    save_note: str = "",
    author_role: str | None = None,
    template_id: str | None = None,
    extra_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    doc = model.doc
    extra: dict[str, Any] = {
        "headline": words.headline(model),
        "inputs_count": len(doc["inputs"]),
        "outputs_count": len(doc["outputs"]),
        "cases_count": len(doc.get("cases", [])),
        "has_sensitivity": bool(doc.get("sensitivity")),
        "has_periods": bool(doc.get("periods")),
        **(extra_meta or {}),
    }
    return build_version_meta(
        sha=sha,
        description=doc.get("description", ""),
        saved_by=saved_by,
        saved_by_name=saved_by_name,
        save_note=save_note,
        author_role=author_role,
        template_id=template_id,
        extra=extra,
    )


def _insert_scenario_version(
    conn,
    *,
    space: dict[str, Any],
    epoch: int,
    doc: dict[str, Any],
    model: sm.Model,
    label_ids: list[int],
    actor_id: str,
    actor_name: str,
    task_id: str | None = None,
    uploaded_by: str | None = None,
    author_role: str | None = None,
    parent: dict[str, Any] | None = None,
    save_note: str = "",
    template_id: str | None = None,
    extra_meta: dict[str, Any] | None = None,
    post_message: bool = False,
    message_text: str | None = None,
    thread_root_id: str | None = None,
    base_version: int | None = None,
    overwrite_newer: bool = False,
    viewer_min_epoch: int | None = None,
    viewer_labels: set[int] | None = None,
) -> dict[str, Any]:
    raw_json, size_bytes, sha = prepare_inline_json(doc, max_bytes=MAX_SCENARIO_BYTES, label="calculator")

    artifact_id = new_id("art")
    series_id = artifact_id
    version = 1
    parent_id = None
    if parent is not None:
        series_id = parent["series_id"]
        # Serialize all concurrent saves and removals on this series in a single deterministic lock order.
        conn.execute("select pg_advisory_xact_lock(hashtextextended(%s, 0))", (f"scenario_series:{series_id}",))
        conn.execute(
            "select artifact_id from artifact where series_id = %s order by artifact_id for update",
            (series_id,),
        )
        fresh_parent = conn.execute(
            "select artifact_id, deleted_at from artifact where artifact_id = %s and space_id = %s and kind = %s",
            (parent["artifact_id"], space["space_id"], SCENARIO_KIND),
        ).fetchone()
        if not fresh_parent or fresh_parent["deleted_at"] is not None:
            raise HTTPException(404, "calculator not found")
        if base_version is not None and not overwrite_newer:
            min_ep = viewer_min_epoch if (viewer_min_epoch is not None and space["kind"] == "private") else 0
            rows = conn.execute(
                """
                select artifact_id, version, uploaded_by, meta, label_ids, created_at
                from artifact
                where space_id = %s and series_id = %s and kind = %s and epoch >= %s and deleted_at is null
                order by version desc, created_at desc
                """,
                (space["space_id"], series_id, SCENARIO_KIND, min_ep),
            ).fetchall()
            latest = next(
                (r for r in rows if viewer_labels is None or label_set_readable(r["label_ids"], viewer_labels)),
                None,
            )
            if latest is not None and int(latest["version"]) > base_version:
                raise conflict_409(conn, latest, id_field="scenario_id", lookup_principal=True)
        top = conn.execute("select max(version) as v from artifact where series_id = %s", (series_id,)).fetchone()
        version = int(top["v"] or 1) + 1
        parent_id = parent["artifact_id"]

    title = doc["title"]
    name = _filename(title)
    meta = _build_meta(
        model,
        sha=sha,
        saved_by=actor_id,
        saved_by_name=actor_name,
        save_note=save_note,
        author_role=author_role,
        template_id=template_id,
        extra_meta=extra_meta,
    )
    row = insert_inline_artifact_row(
        conn,
        artifact_id=artifact_id,
        space_id=space["space_id"],
        epoch=epoch,
        task_id=task_id,
        uploaded_by=uploaded_by,
        series_id=series_id,
        version=version,
        parent_id=parent_id,
        kind=SCENARIO_KIND,
        mime_type=SCENARIO_MIME,
        title=title,
        name=name,
        size_bytes=size_bytes,
        sha=sha,
        raw_json=raw_json,
        label_ids=label_ids,
        meta=meta,
        actor_id=actor_id,
        chunks_text=words.describe(model),
    )

    message_id: str | None = None
    if post_message:
        card_ref = {
            "artifact_id": artifact_id,
            "series_id": series_id,
            "version": version,
            "name": name,
            "title": title,
            "kind": SCENARIO_KIND,
            "render_mode": SCENARIO_KIND,
            "mime_type": SCENARIO_MIME,
            "size_bytes": size_bytes,
            "meta": {"headline": meta["headline"], "description": meta["description"]},
        }
        message_id = post_artifact_card_message(
            conn,
            space_id=space["space_id"],
            epoch=epoch,
            actor_id=actor_id,
            text=message_text or (f"Created calculator: {title}" if version == 1 else f"Saved v{version} of {title}"),
            card_ref=card_ref,
            label_ids=label_ids,
            thread_root_id=thread_root_id,
        )
    hub.publish_space_event(
        space["space_id"],
        "artifact",
        epoch=epoch,
        thread_root_id=thread_root_id,
        vis_epoch=epoch,
        vis_labels=label_ids,
        conn=conn,
    )
    return {**row, "_message_id": message_id}


def _require_viewer_space(conn, space_id: str, viewer: str) -> tuple[dict, dict, set[int]]:
    space, min_epoch, mine = room_scope(conn, space_id, viewer)
    return dict(space), {"joined_epoch": min_epoch}, mine


def _require_viewer_scenario(conn, scenario_id: str, viewer: str) -> tuple[dict, dict, dict, set[int]]:
    try:
        art, space, min_epoch, mine = visible_artifact_scope(conn, scenario_id, viewer)
    except HTTPException as exc:
        raise HTTPException(404, "calculator not found") if exc.status_code == 404 else exc from None
    if art["kind"] != SCENARIO_KIND:
        raise HTTPException(404, "calculator not found")
    from .features import is_feature_enabled

    if not is_feature_enabled(conn, "calculators", viewer, space_id=space["space_id"]):
        raise HTTPException(403, "Calculators are disabled by feature flag policy.")
    return dict(space), {"joined_epoch": min_epoch}, dict(art), mine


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
            "saved_by_name": (r["meta"] or {}).get("saved_by_name") or (r["meta"] or {}).get("author_role") or "",
            "save_note": (r["meta"] or {}).get("save_note") or "",
            "author_role": (r["meta"] or {}).get("author_role"),
            "headline": (r["meta"] or {}).get("headline") or [],
            "created_at": r["created_at"],
        }
        for r in visible
    ]


def _serialize_results(model: sm.Model, run: lang.Run) -> list[dict[str, Any]]:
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
    model = sm.load(doc)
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
    origin_creator = series_origin_creators(conn, space["space_id"], [art["series_id"]], kind=SCENARIO_KIND).get(
        art["series_id"]
    )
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


def _source_problem(item: dict[str, Any], quote: str, text: str, context: HeaderContext | None = None) -> str:
    """Why this figure can't be shown as coming from ``text`` (what was read, or the file section holding the quote)."""
    bare = " ".join(re.sub(r'["{}\[\],]', "", quote).split())  # an agent sees a record as JSON; the log has plain lines
    if not any(match_quote(q, text) in ("exact", "close") for q in (quote, bare)):
        return "the quoted words aren't in it"
    if "values" in item:
        values, kind = item["values"], item["type"]
    else:
        default = item.get("default")
        values, kind = default if isinstance(default, list) else [default], item["type"]
    if kind not in (*sm.NUMBER_TYPES, "date"):
        return ""
    column = {
        "answer_type": "date" if kind == "date" else "number",
        "unit": {"percent": "%", "bps": "bps", "multiple": "x"}.get(kind, item.get("unit") or ""),
    }
    # One figure must be in the quoted words. A list of them may stand around the quote, in the same passage.
    where = quote if len(values) == 1 else f"{quote}\n{text}"
    for v in values:
        if other := wrong_currency(v, column, where, context=context):
            return f"it gives {v} in {other}"
        if value_in(v, column, where, context=context) is False:
            return f"{v} isn't in the {'quoted words' if len(values) == 1 else 'passage quoted'}"
    return ""


def _check_and_enrich_agent_sources(
    conn,
    task: dict[str, Any],
    space: dict[str, Any],
    permitted: set[int],
    doc: dict[str, Any],
) -> tuple[set[int], list[str], list[str]]:
    """Ensure every cited source in an agent-authored calculator was actually read in this run (or is a readable room
    file), holds the quoted words, and gives the figure the input is set to.

    Returns ``(extra_label_ids, problems, warnings)``.
    """
    extra_labels: set[int] = set()
    problems: list[str] = []
    warnings: list[str] = []
    min_ep = _room_file_min_epoch(conn, space)
    root_id = task["root_task_id"]

    for section_name, items in (("inputs", doc["inputs"]), ("tables", doc.get("tables", []))):
        for item in items:
            raw_src = item.get("source")
            if not raw_src:
                continue
            where = f"{section_name}.{item['name']}.source"
            raw_src["task_id"] = root_id
            ref = EvidenceRef.model_validate(raw_src)

            # Check if the citation points to an artifact directly (room file / interactive artifact).
            art_id = ref.artifact_id or (
                ref.object_ref.split("#", 1)[0]
                if ref.server in ("room_files", "artifacts") and ref.object_ref.startswith("art_")
                else None
            )
            if art_id:
                art = conn.execute(
                    "select artifact_id, space_id, epoch, label_ids from artifact where artifact_id = %s and deleted_at is null",
                    (art_id,),
                ).fetchone()
                if (
                    not art
                    or art["space_id"] != space["space_id"]
                    or (space["kind"] == "private" and (art["epoch"] < min_ep or art["epoch"] > task["epoch"]))
                    or not label_set_readable(art["label_ids"], permitted)
                ):
                    problems.append(
                        f"{where}: `{art_id}` is not an accessible file in this room; omit `source` to mark it as an assumption"
                    )
                    continue
                ref = ref.model_copy(update={"artifact_id": art_id})
                place = find_quote(FileText(conn, art_id), ref.quote, ref.page, ref.sheet) if ref.quote else None
                if place:
                    problem = _source_problem(item, ref.quote, place.source, place.table.header or None)
                elif ref.quote and (read := source_text(conn, root_id, ref)):
                    problem = _source_problem(item, ref.quote, read)
                else:
                    problem = "the quoted words aren't in it" if ref.quote else "it needs the words you took it from in `quote`"
                if problem:
                    problems.append(f"{where}: {problem}; {_FIX_SOURCE}")
                    continue
                raw_src["artifact_id"] = art_id
                extra_labels |= set(art["label_ids"] or [])
                # Always record a read_log row (even when label_ids is empty) so FIDES marks untrusted reads.
                log_reads(
                    conn,
                    task,
                    ref.server,
                    [(ref.object_ref, list(art["label_ids"] or []), {"artifact_id": art_id})],
                )
                continue

            # Otherwise verify the run actually read this source in `read_log`.
            src_txt = source_text(conn, root_id, ref)
            if not src_txt:
                exists = conn.execute(
                    "select 1 from read_log where root_task_id = %s and server = %s and object_ref = %s limit 1",
                    (root_id, ref.server, ref.object_ref),
                ).fetchone()
                problems.append(
                    f"{where}: `{ref.server}:{ref.object_ref}` has no text to quote; omit `source` to show it as an assumption"
                    if exists
                    else f"{where}: this run did not read `{ref.server}:{ref.object_ref}`; "
                    "read the source first or omit `source` to show it as an assumption"
                )
                continue
            problem = _source_problem(item, ref.quote, src_txt) if ref.quote else "it needs the words you took it from in `quote`"
            if problem:
                problems.append(f"{where}: {problem}; {_FIX_SOURCE}")
    return extra_labels, problems, warnings


def _require_active_task(conn, task_id: str, tool: str) -> tuple[dict, dict, int, set[int]]:
    task, space, min_ep, permitted = active_task(conn, task_id)
    blocked = check_tool_policy_allowed(conn, task, space, tool)
    if blocked:
        raise HTTPException(403, blocked)
    return dict(task), dict(space), min_ep, permitted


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


# --------------------------------------------------------------------------------------------- request models


class HumanScenarioCreateIn(BaseModel):
    created_by: str = Field(min_length=1, max_length=120)
    template_id: str | None = Field(default=None, max_length=64)
    title: str | None = Field(default=None, max_length=160)
    document: dict[str, Any] | None = None
    post_message: bool = True


class HumanScenarioVersionIn(BaseModel):
    saved_by: str = Field(min_length=1, max_length=120)
    document: dict[str, Any] | None = None
    title: str | None = Field(default=None, max_length=160)
    description: str | None = Field(default=None, max_length=1000)
    defaults: dict[str, Any] | None = None
    cases: list[dict[str, Any]] | None = None
    note: str = Field(default="", max_length=500)
    post_message: bool = False
    base_version: int | None = Field(default=None, ge=1)
    overwrite_newer: bool = False


class WorkbookPlanIn(BaseModel):
    viewer: str = Field(min_length=1, max_length=120)
    values: dict[str, Any] = Field(default_factory=dict)


class ExportExcelIn(BaseModel):
    saved_by: str = Field(min_length=1, max_length=120)
    file: StoredFile
    note: str = Field(default="", max_length=500)
    post_message: bool = True
    export_id: str | None = Field(default=None, max_length=64)


class AgentScenarioCreateIn(BaseModel):
    document: dict[str, Any] | None = None
    from_slug: str | None = Field(default=None, max_length=48)
    from_calc_id: str | None = Field(default=None, max_length=120)
    title: str | None = Field(default=None, max_length=160)
    description: str | None = Field(default=None, max_length=1000)
    defaults: dict[str, Any] | None = None
    cases: list[dict[str, Any]] | None = None
    note: str = Field(default="", max_length=500)


class AgentScenarioUpdateIn(BaseModel):
    document: dict[str, Any] | None = None
    title: str | None = Field(default=None, max_length=160)
    description: str | None = Field(default=None, max_length=1000)
    periods: Any = None
    inputs: list[dict[str, Any]] | None = None
    tables: list[dict[str, Any]] | None = None
    formulas: list[dict[str, Any]] | None = None
    outputs: list[Any] | None = None
    sensitivity: dict[str, Any] | None = None
    charts: list[dict[str, Any]] | None = None
    cases: list[dict[str, Any]] | None = None
    add_cases: list[dict[str, Any]] | None = None
    note: str = Field(default="", max_length=500)


def room_for_new_calculator(
    conn, space_id: str, person: str, doc: dict[str, Any], *, own_document: bool, label_ids: Iterable[int] = ()
) -> tuple[dict, dict, set[int], list[int]]:
    """``(room, membership, labels they may read, the new calculator's labels)`` where ``person`` may make this one, or 4xx.
    ``own_document`` is one that doesn't come from an approved template, ``label_ids`` what it is itself based on."""
    from .calculator_library import require_calculators_enabled, require_user_authoring_enabled

    space, mem, mine = _require_viewer_space(conn, space_id, person)
    require_calculators_enabled(conn, person, space_id=space_id)
    if space.get("archived_at") is not None:
        raise HTTPException(409, "this session is archived")
    if own_document:
        require_user_authoring_enabled(conn, person, space_id=space_id)
    _scan_doc_dlp(conn, doc)
    texts: list[str] = []
    _collect_strings(doc, texts)
    lids = classify_and_check_room_content(
        conn,
        space=space,
        actor=person,
        texts=texts,
        existing_label_ids={*_division_upload_labels(conn, space), *label_ids},
        enforce_actor=True,
        enforce_epoch=True,
        enforce_epoch_on_existing=False,
        include_space_admission=False,
    )
    return space, mem, mine, lids


def room_for_calculator_copy(conn, art: dict, space_id: str, person: str) -> tuple[dict, list[int], dict[str, Any]]:
    """``(room, labels, document)`` of a copy of one saved version, or 4xx when it can't be made there. Its figures'
    sources belong to the room it comes from and stay behind."""
    raw = json.loads(art["inline_content"])
    _strip_client_stamps(raw, strip_sources=True)
    try:
        doc, _warnings = sm.normalise(raw, saved=True)
        sm.load(doc)
    except sm.ScenarioProblems:  # which are, is for those who can open it to see
        raise HTTPException(422, "this calculator has problems, so it can't be copied until it is opened and corrected") from None
    space, _mem, _mine, lids = room_for_new_calculator(
        conn, space_id, person, doc, own_document=True, label_ids=art["label_ids"] or []
    )
    return space, lids, doc


def copy_calculator(conn, art: dict, space_id: str, person: str, *, saved_by_name: str) -> dict:
    """A copy of one saved version in another room, as the person's own new calculator."""
    space, lids, doc = room_for_calculator_copy(conn, art, space_id, person)
    stamp = _server_stamp(_principal(conn, person))
    for inp in doc.get("inputs") or []:
        inp["set_by"] = dict(stamp)
    for case in doc.get("cases") or []:
        case["by"] = dict(stamp)
    return _insert_scenario_version(
        conn, space=space, epoch=int(space["current_epoch"]), doc=doc, model=sm.load(doc), label_ids=lids,
        actor_id=person, actor_name=saved_by_name, uploaded_by=person,
    )  # fmt: skip


def build_scenarios_router(db: Database) -> APIRouter:
    router = APIRouter()

    # ------------------------------------------------------------------ templates

    @router.get("/v1/scenarios/templates")
    def get_templates(_=EdgeOrCoreCaller) -> list[dict[str, Any]]:
        return templates.list_templates()

    # ------------------------------------------------------------------ human routes

    @router.get("/v1/scenarios")
    def list_my_scenarios(viewer: str, q: str | None = None, limit: int = 100, _=EdgeOrCoreCaller) -> list[dict[str, Any]]:
        """List the latest visible version of every calculator in all open rooms ``viewer`` is in."""
        with db.tx() as conn:
            from .features import is_feature_enabled

            rows = latest_in_own_rooms(
                conn, viewer=viewer, kind=SCENARIO_KIND, needle=q or "", limit=max(1, min(limit, 200)),
                room_allowed=lambda space_id: is_feature_enabled(conn, "calculators", viewer, space_id=space_id),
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
            from .calculator_library import require_calculators_enabled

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
            doc, warnings = sm.normalise(raw_doc)
        except sm.ScenarioProblems as exc:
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
            model = sm.load(doc)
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
            return {**_serialize_scenario(conn, space, art, versions, viewer=body.created_by), "warnings": warnings}

    @router.get("/v1/scenarios/{scenario_id}")
    def get_scenario(scenario_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        with db.tx() as conn:
            space, mem, art, mine = _require_viewer_scenario(conn, scenario_id, viewer)
            from .calculator_library import require_calculators_enabled

            require_calculators_enabled(conn, viewer, space_id=space["space_id"])
            versions = _visible_versions(conn, space, mem, art["series_id"], mine)
            return _serialize_scenario(conn, space, art, versions, viewer=viewer)

    @router.delete("/v1/scenarios/{scenario_id}")
    def remove_scenario(scenario_id: str, actor: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Soft-remove a room calculator series from its room so neither people nor agents can see or run it."""
        with db.tx() as conn:
            space, mem, art, mine = _require_viewer_scenario(conn, scenario_id, actor)
            from .calculator_library import require_calculators_enabled

            require_calculators_enabled(conn, actor, space_id=space["space_id"])
            if space.get("archived_at") is not None:
                raise HTTPException(409, "This session is archived.")
            series_id = art["series_id"]
            # Lock the space row FOR KEY SHARE first (matching promote/closed-room trigger order) to prevent deadlocks,
            # then serialize against concurrent saves/updates with the series advisory + row lock.
            conn.execute("select 1 from space where space_id = %s for key share", (space["space_id"],))
            conn.execute("select pg_advisory_xact_lock(hashtextextended(%s, 0))", (f"scenario_series:{series_id}",))
            conn.execute(
                "select artifact_id from artifact where series_id = %s order by artifact_id for update",
                (series_id,),
            )
            min_ep = mem["joined_epoch"] if space["kind"] == "private" else 0
            # Re-read the full series AFTER acquiring the lock so versions committed while waiting are included.
            all_rows = conn.execute(
                """
                select artifact_id, series_id, version, epoch, uploaded_by, meta, label_ids, deleted_at
                from artifact
                where space_id = %s and series_id = %s and kind = %s
                order by version asc, created_at asc
                """,
                (space["space_id"], series_id, SCENARIO_KIND),
            ).fetchall()
            active_rows = [r for r in all_rows if r["deleted_at"] is None]
            visible = [
                r
                for r in active_rows
                if r["epoch"] >= min_ep and label_set_readable(r["label_ids"], mine)
            ]
            if not visible:
                raise HTTPException(404, "calculator not found")
            first_meta = all_rows[0]["meta"] if isinstance(all_rows[0].get("meta"), dict) else {}
            origin_creator = (all_rows[0].get("uploaded_by") or None) or first_meta.get("saved_by")
            if not can_remove_room_calculator(conn, space, origin_creator, actor):
                if space["kind"] == "division":
                    raise HTTPException(
                        403, "Only the creator or a division administrator can remove this calculator."
                    )
                if space["kind"] == "private":
                    raise HTTPException(
                        403, "Only the creator or room owner can remove this calculator."
                    )
                raise HTTPException(403, "You cannot remove this calculator.")

            active_ids = [r["artifact_id"] for r in active_rows]
            conn.execute("select set_config('conclave.actor', %s, true)", (actor,))
            conn.execute(
                """
                update artifact
                set deleted_at = now(), deleted_by = %s
                where artifact_id = any(%s)
                """,
                (actor, active_ids),
            )
            # Publish one live event per distinct (epoch, label_ids) bucket so every reader who saw any version updates immediately.
            buckets: dict[tuple[int, tuple[int, ...]], None] = {}
            for r in active_rows:
                buckets[(int(r["epoch"]), tuple(sorted(r["label_ids"] or [])))] = None
            for vis_epoch, vis_labels in buckets:
                hub.publish_space_event(
                    space["space_id"],
                    "artifact",
                    epoch=vis_epoch,
                    vis_epoch=vis_epoch,
                    vis_labels=list(vis_labels),
                    conn=conn,
                )
            # Report only the caller's visible version count so hidden versions are never disclosed.
            return {
                "removed": True,
                "scenario_id": art["artifact_id"],
                "series_id": series_id,
                "versions_removed": len(visible),
            }

    @router.post("/v1/scenarios/{scenario_id}/versions", status_code=201)
    def save_human_scenario_version(
        scenario_id: str, body: HumanScenarioVersionIn, _=EdgeOrCoreCaller
    ) -> dict[str, Any]:
        """Save a person's edited assumptions or named cases as a new version, recording who saved it."""
        with db.tx() as conn:
            space, mem, parent, mine = _require_viewer_scenario(conn, scenario_id, body.saved_by)
            from .calculator_library import require_calculators_enabled, require_user_authoring_enabled

            require_calculators_enabled(conn, body.saved_by, space_id=space["space_id"])
            if space.get("archived_at") is not None:
                raise HTTPException(409, "This session is archived.")
            if body.document is not None:
                require_user_authoring_enabled(conn, body.saved_by, space_id=space["space_id"])
            actor = _principal(conn, body.saved_by)
            parent_doc = json.loads(parent["inline_content"])
            candidate = _prepare_human_candidate(parent_doc, body)
            try:
                doc, warnings = sm.normalise(candidate, saved=body.document is None)
            except sm.ScenarioProblems as exc:
                raise HTTPException(422, {"message": str(exc), "problems": exc.problems}) from exc
            _reconcile_human_stamps_and_sources(doc, parent_doc, actor)
            model = sm.load(doc)
            _scan_doc_dlp(conn, doc, body.note)

            texts: list[str] = [body.note] if body.note else []
            _collect_strings(doc, texts)
            target_epoch = version_epoch(space, int(parent["epoch"]))
            lids = classify_and_check_room_content(
                conn,
                space=space,
                actor=body.saved_by,
                texts=texts,
                existing_label_ids=set(parent["label_ids"] or []) | set(_division_upload_labels(conn, space)),
                epoch=target_epoch,
                enforce_actor=True,
                enforce_epoch=True,
                enforce_epoch_on_existing=False,
                include_space_admission=False,
            )

            parent_meta = parent["meta"] if isinstance(parent["meta"], dict) else {}
            art = _insert_scenario_version(
                conn,
                space=space,
                epoch=target_epoch,
                doc=doc,
                model=model,
                label_ids=lids,
                actor_id=body.saved_by,
                actor_name=actor.get("display_name") or body.saved_by,
                uploaded_by=body.saved_by,
                parent=parent,
                save_note=body.note,
                template_id=parent_meta.get("template_id"),
                post_message=body.post_message,
                base_version=body.base_version,
                overwrite_newer=body.overwrite_newer,
                viewer_min_epoch=mem["joined_epoch"],
                viewer_labels=mine,
            )
            versions = _visible_versions(conn, space, mem, art["series_id"], mine)
            return {**_serialize_scenario(conn, space, art, versions, viewer=body.saved_by), "warnings": warnings}

    @router.post("/v1/scenarios/{scenario_id}/workbook-plan")
    def build_workbook_plan(
        scenario_id: str, body: WorkbookPlanIn, _=EdgeOrCoreCaller
    ) -> dict[str, Any]:
        """Lay out the calculator as Excel cells with live formulas for Edge to render to .xlsx."""
        with db.tx() as conn:
            space, _mem, art, _mine = _require_viewer_scenario(conn, scenario_id, body.viewer)
            from .calculator_library import require_calculators_enabled

            require_calculators_enabled(conn, body.viewer, space_id=space["space_id"])
            doc = json.loads(art["inline_content"])
            model = sm.load(doc)
            try:
                checked = model.read_values(body.values) if body.values else {}
            except sm.ScenarioProblems as exc:
                raise HTTPException(422, {"message": str(exc), "problems": exc.problems}) from exc
            plan = xlsx.workbook(model, checked)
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
    def register_exported_excel(
        scenario_id: str, body: ExportExcelIn, _=EdgeOrCoreCaller
    ) -> dict[str, Any]:
        """Register the Edge-generated .xlsx workbook as a room artifact inheriting the calculator's labels."""
        with db.tx() as conn:
            space, _mem, art, _mine = _require_viewer_scenario(conn, scenario_id, body.saved_by)
            from .calculator_library import require_calculators_enabled

            require_calculators_enabled(conn, body.saved_by, space_id=space["space_id"])
            require_room_save(
                conn, space, int(art["epoch"]),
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

    # ------------------------------------------------------------------ agent routes

    @router.post("/v1/tasks/{task_id}/scenarios", status_code=201)
    def agent_create_scenario(
        task_id: str, body: AgentScenarioCreateIn, _=AgentsOrCoreCaller
    ) -> dict[str, Any]:
        """Agent tool `scenarios.create`: validate, verify cited sources, evaluate base case, and store v1."""
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_active_task(conn, task_id, "scenarios.create")
            template_ref: str | None = None
            extra_meta: dict[str, Any] | None = None
            lib_labels: set[int] = set()
            if body.from_slug or body.from_calc_id:
                from .calculator_library import visible_library_for_task

                visible = visible_library_for_task(
                    conn, task, space, only_discoverable=True, min_ep=min_ep, permitted=permitted
                )
                match = None
                if body.from_calc_id:
                    match = next((c for c in visible if c["calc_id"] == body.from_calc_id), None)
                elif body.from_slug:
                    want = body.from_slug.strip().lower().lstrip("/")
                    match = next((c for c in visible if c["slug"] == want), None)
                if not match:
                    raise HTTPException(404, "discoverable library calculator not found in this space")
                raw_doc = deepcopy(
                    match["document"] if isinstance(match["document"], dict) else json.loads(match["document"])
                )
                template_ref = match["slug"]
                extra_meta = {
                    "library_calc_id": match["calc_id"],
                    "library_version": int(match["active_version"]),
                    "library_sha256": match["document_sha256"],
                }
                lib_labels = set(match.get("label_ids") or [])
                log_reads(
                    conn,
                    task,
                    "scenarios",
                    [
                        (
                            f"{match['calc_id']}@v{match['active_version']}",
                            sorted(lib_labels),
                            {
                                "kind": "library_instantiate",
                                "slug": match["slug"],
                                "scope": match["scope"],
                                "version": int(match["active_version"]),
                                "sha256": match["document_sha256"],
                                "title": match["title"],
                            },
                        )
                    ],
                )
                if body.title and body.title.strip():
                    raw_doc["title"] = body.title.strip()
                if body.description and body.description.strip():
                    raw_doc["description"] = body.description.strip()
                if body.defaults:
                    known_inputs = {inp["name"] for inp in raw_doc.get("inputs") or [] if isinstance(inp, dict) and inp.get("name")}
                    unknown_keys = sorted(k for k in body.defaults if k not in known_inputs)
                    if unknown_keys:
                        raise HTTPException(
                            422,
                            {
                                "message": f"unknown input default(s): {', '.join(unknown_keys)}",
                                "problems": [f"defaults.{k}: unknown input for calculator '{match['slug']}'" for k in unknown_keys],
                            },
                        )
                    for inp in raw_doc.get("inputs") or []:
                        if inp["name"] in body.defaults:
                            inp["default"] = body.defaults[inp["name"]]
                if body.cases is not None:
                    raw_doc["cases"] = deepcopy(body.cases)
            elif body.document is not None:
                from .calculator_library import require_user_authoring_enabled

                require_user_authoring_enabled(conn, task["requested_by"], space_id=space["space_id"])
                raw_doc = deepcopy(body.document)
            else:
                raise HTTPException(400, "provide either document, from_slug, or from_calc_id")
            _strip_client_stamps(raw_doc, strip_sources=False)
            try:
                doc, warnings = sm.normalise(raw_doc, saved=body.document is None)
            except sm.ScenarioProblems as exc:
                raise HTTPException(422, {"message": str(exc), "problems": exc.problems}) from exc
            extra_labels, src_problems, src_warnings = _check_and_enrich_agent_sources(
                conn, task, space, permitted, doc
            )
            if src_problems:
                raise HTTPException(422, {"message": "; ".join(src_problems), "problems": src_problems})
            warnings = [*warnings, *src_warnings]
            _scan_doc_dlp(conn, doc, body.note)
            model = sm.load(doc)
            base_lids = sorted(set(_task_taint_labels(conn, task, space)) | extra_labels | lib_labels)
            sc_texts: list[str] = [body.note] if body.note else []
            _collect_strings(doc, sc_texts)
            lids = classify_and_check_room_content(
                conn,
                space=space,
                actor=None,
                texts=sc_texts,
                existing_label_ids=base_lids,
                epoch=int(task["epoch"]),
                enforce_actor=False,
                enforce_epoch=True,
                enforce_epoch_on_existing=False,
                include_space_admission=False,
            )
            # R3-6: Reload epoch permitted labels after classification (which may have newly interned a permitted label).
            ep_after = epoch_info(conn, space["space_id"], int(task["epoch"]))
            permitted_after = set(ep_after["permitted_label_ids"]) if ep_after else set()
            if not label_set_readable(lids, permitted_after):
                raise HTTPException(403, "task labels exceed current room epoch")
            eff_epoch, lids, root_id = effective_thread_visibility(
                conn, space, epoch=int(task["epoch"]), label_ids=lids, task=task
            )

            art = _insert_scenario_version(
                conn,
                space=space,
                epoch=eff_epoch,
                doc=doc,
                model=model,
                label_ids=lids,
                actor_id=task["requested_by"],
                actor_name=f"Agent ({task['agent_role']})",
                task_id=task_id,
                author_role=task["agent_role"],
                save_note=body.note,
                template_id=template_ref,
                extra_meta=extra_meta,
                thread_root_id=root_id,
            )
            run = model.run()
            return {
                "scenario_id": art["artifact_id"],
                "artifact_id": art["artifact_id"],
                "series_id": art["series_id"],
                "version": int(art["version"]),
                "title": doc["title"],
                "url": f"/scenarios/{art['artifact_id']}",
                "results": _serialize_results(model, run),
                "headline": words.headline(model),
                "warnings": warnings,
                "label_ids": lids,
            }

    @router.get("/v1/tasks/{task_id}/scenarios/{scenario_id}")
    def agent_read_scenario(
        task_id: str, scenario_id: str, _=AgentsOrCoreCaller
    ) -> dict[str, Any]:
        """Agent tool `scenarios.read`: read a visible calculator in the task's room and record taint."""
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_active_task(conn, task_id, "scenarios.read")
            art = conn.execute(
                "select * from artifact where artifact_id = %s and space_id = %s and kind = %s and deleted_at is null",
                (scenario_id, space["space_id"], SCENARIO_KIND),
            ).fetchone()
            if not art:
                # Allow resolving by series_id to latest version if caller passed series_id.
                art = conn.execute(
                    """
                    select * from artifact
                    where series_id = %s and space_id = %s and kind = %s and deleted_at is null
                    order by version desc, created_at desc
                    limit 1
                    """,
                    (scenario_id, space["space_id"], SCENARIO_KIND),
                ).fetchone()
            if not art:
                raise HTTPException(404, "calculator not found")
            if space["kind"] == "private" and (art["epoch"] < min_ep or art["epoch"] > task["epoch"]):
                raise HTTPException(404, "calculator not found")
            if not label_set_readable(art["label_ids"], permitted):
                raise HTTPException(404, "calculator not found")

            log_reads(
                conn,
                task,
                "artifacts",
                [
                    (
                        art["artifact_id"],
                        list(art["label_ids"] or []),
                        {"kind": "scenario", "artifact_id": art["artifact_id"], "title": art["title"]},
                    )
                ],
            )

            doc = json.loads(art["inline_content"])
            model = sm.load(doc)
            run = model.run()
            return {
                "scenario_id": art["artifact_id"],
                "artifact_id": art["artifact_id"],
                "series_id": art["series_id"],
                "version": int(art["version"]),
                "title": doc["title"],
                "url": f"/scenarios/{art['artifact_id']}",
                "document": doc,
                "results": _serialize_results(model, run),
                "label_ids": list(art["label_ids"] or []),
            }

    @router.post("/v1/tasks/{task_id}/scenarios/{scenario_id}/update", status_code=201)
    def agent_update_scenario(
        task_id: str, scenario_id: str, body: AgentScenarioUpdateIn, _=AgentsOrCoreCaller
    ) -> dict[str, Any]:
        """Agent tool `scenarios.update`: save a new version of an existing calculator, inheriting parent labels."""
        # Phase 1: check visibility and commit parent taint before validating edits (so failed probes cannot read without taint).
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_active_task(conn, task_id, "scenarios.update")
            if body.document is not None or any(
                getattr(body, f) is not None
                for f in ("periods", "inputs", "tables", "formulas", "outputs", "sensitivity", "charts")
            ):
                from .calculator_library import require_user_authoring_enabled

                require_user_authoring_enabled(conn, task["requested_by"], space_id=space["space_id"])
            parent = conn.execute(
                "select * from artifact where artifact_id = %s and space_id = %s and kind = %s and deleted_at is null",
                (scenario_id, space["space_id"], SCENARIO_KIND),
            ).fetchone()
            if not parent:
                parent = conn.execute(
                    """
                    select * from artifact
                    where series_id = %s and space_id = %s and kind = %s and deleted_at is null
                    order by version desc, created_at desc
                    limit 1
                    """,
                    (scenario_id, space["space_id"], SCENARIO_KIND),
                ).fetchone()
            if not parent:
                raise HTTPException(404, "calculator not found")
            if space["kind"] == "private" and (parent["epoch"] < min_ep or parent["epoch"] > task["epoch"]):
                raise HTTPException(404, "calculator not found")
            if not label_set_readable(parent["label_ids"], permitted):
                raise HTTPException(404, "calculator not found")

            parent_art_id = parent["artifact_id"]
            log_reads(
                conn,
                task,
                "artifacts",
                [
                    (
                        parent_art_id,
                        list(parent["label_ids"] or []),
                        {"kind": "scenario", "artifact_id": parent_art_id, "title": parent["title"]},
                    )
                ],
            )

        # Phase 2: re-check task/epoch atomically, validate, check sources/DLP, lock series, and insert v(N+1).
        with db.tx() as conn:
            task, space, min_ep, permitted = _require_active_task(conn, task_id, "scenarios.update")
            if body.document is not None or any(
                getattr(body, f) is not None
                for f in ("periods", "inputs", "tables", "formulas", "outputs", "sensitivity", "charts")
            ):
                from .calculator_library import require_user_authoring_enabled

                require_user_authoring_enabled(conn, task["requested_by"], space_id=space["space_id"])
            parent = conn.execute(
                "select * from artifact where artifact_id = %s and space_id = %s and kind = %s and deleted_at is null",
                (parent_art_id, space["space_id"], SCENARIO_KIND),
            ).fetchone()
            if not parent:
                raise HTTPException(404, "calculator not found")
            if space["kind"] == "private" and (parent["epoch"] < min_ep or parent["epoch"] > task["epoch"]):
                raise HTTPException(404, "calculator not found")
            if not label_set_readable(parent["label_ids"], permitted):
                raise HTTPException(404, "calculator not found")

            parent_doc = json.loads(parent["inline_content"])
            if body.document is not None:
                candidate = deepcopy(body.document)
            else:
                candidate = deepcopy(parent_doc)
                for field_name in (
                    "title",
                    "description",
                    "periods",
                    "inputs",
                    "tables",
                    "formulas",
                    "outputs",
                    "sensitivity",
                    "charts",
                    "cases",
                ):
                    val = getattr(body, field_name)
                    if val is not None:
                        candidate[field_name] = deepcopy(val)
                if body.add_cases:
                    existing = list(candidate.get("cases") or [])
                    by_name = {c["name"].casefold(): idx for idx, c in enumerate(existing) if isinstance(c, dict) and c.get("name")}
                    for c in body.add_cases:
                        if isinstance(c, dict) and isinstance(c.get("name"), str) and c["name"].casefold() in by_name:
                            existing[by_name[c["name"].casefold()]] = deepcopy(c)
                        else:
                            existing.append(deepcopy(c))
                    candidate["cases"] = existing

            _strip_client_stamps(candidate, strip_sources=False)
            try:
                doc, warnings = sm.normalise(candidate)
            except sm.ScenarioProblems as exc:
                raise HTTPException(422, {"message": str(exc), "problems": exc.problems}) from exc

            # Reconcile server-owned stamps and drop stale parent sources when figures changed; verify any new/updated sources.
            doc_to_check = _reconcile_agent_update_stamps_and_sources(doc, parent_doc)
            extra_labels, src_problems, src_warnings = _check_and_enrich_agent_sources(
                conn, task, space, permitted, doc_to_check
            )
            if src_problems:
                raise HTTPException(422, {"message": "; ".join(src_problems), "problems": src_problems})

            warnings = [*warnings, *src_warnings]
            _scan_doc_dlp(conn, doc, body.note)
            model = sm.load(doc)
            base_lids = sorted(set(_task_taint_labels(conn, task, space)) | set(parent["label_ids"] or []) | extra_labels)
            sc_texts: list[str] = [body.note] if body.note else []
            _collect_strings(doc, sc_texts)
            lids = classify_and_check_room_content(
                conn,
                space=space,
                actor=None,
                texts=sc_texts,
                existing_label_ids=base_lids,
                epoch=int(task["epoch"]),
                enforce_actor=False,
                enforce_epoch=True,
                enforce_epoch_on_existing=False,
                include_space_admission=False,
            )
            # R3-6: Reload epoch permitted labels after classification (which may have newly interned a permitted label).
            ep_after = epoch_info(conn, space["space_id"], int(task["epoch"]))
            permitted_after = set(ep_after["permitted_label_ids"]) if ep_after else set()
            if not label_set_readable(lids, permitted_after):
                raise HTTPException(403, "task labels exceed current room epoch")
            upd_epoch = min(int(task["epoch"]), int(parent["epoch"])) if space["kind"] == "private" else int(task["epoch"])
            eff_epoch, lids, root_id = effective_thread_visibility(
                conn, space, epoch=upd_epoch, label_ids=lids, task=task
            )

            art = _insert_scenario_version(
                conn,
                space=space,
                epoch=eff_epoch,
                doc=doc,
                model=model,
                label_ids=lids,
                actor_id=task["requested_by"],
                actor_name=f"Agent ({task['agent_role']})",
                task_id=task_id,
                author_role=task["agent_role"],
                parent=parent,
                save_note=body.note,
                thread_root_id=root_id,
            )
            run = model.run()
            return {
                "scenario_id": art["artifact_id"],
                "artifact_id": art["artifact_id"],
                "series_id": art["series_id"],
                "version": int(art["version"]),
                "parent_scenario_id": parent["artifact_id"],
                "title": doc["title"],
                "url": f"/scenarios/{art['artifact_id']}",
                "results": _serialize_results(model, run),
                "headline": words.headline(model),
                "warnings": warnings,
                "label_ids": lids,
            }

    return router
