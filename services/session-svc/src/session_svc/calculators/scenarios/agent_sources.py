from __future__ import annotations

import re
from typing import Any

from conclave_contracts import EvidenceRef
from conclave_labels import label_set_readable
from fastapi import HTTPException

from session_svc.calculators.model import formats
from session_svc.calculators.scenarios.storage import _FIX_SOURCE
from session_svc.claims.evidence.headers import HeaderContext
from session_svc.claims.evidence.quotes import match_quote
from session_svc.claims.evidence.sources import source_text
from session_svc.config.tool_policy import check_tool_policy_allowed
from session_svc.files.room_files import active_task, log_reads
from session_svc.files.uploads.room_files import _room_file_min_epoch
from session_svc.grids.checks import FileText, find_quote, value_in, wrong_currency


def _source_problem(item: dict[str, Any], quote: str, text: str, context: HeaderContext | None = None) -> str:
    """Why this figure can't be shown as coming from ``text`` (what was read, or the file section holding the quote)."""
    bare = " ".join(re.sub(r'["{}\[\],]', "", quote).split())
    if not any(match_quote(q, text) in ("exact", "close") for q in (quote, bare)):
        return "the quoted words aren't in it"
    if "values" in item:
        values, kind = item["values"], item["type"]
    else:
        default = item.get("default")
        values, kind = default if isinstance(default, list) else [default], item["type"]
    if kind not in (*formats.NUMBER_TYPES, "date"):
        return ""
    column = {
        "answer_type": "date" if kind == "date" else "number",
        "unit": {"percent": "%", "bps": "bps", "multiple": "x"}.get(kind, item.get("unit") or ""),
    }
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
                    or (
                        space["kind"] == "private" and (art["epoch"] < min_ep or art["epoch"] > task["epoch"])
                    )
                    or not label_set_readable(art["label_ids"], permitted)
                ):
                    problems.append(
                        f"{where}: `{art_id}` is not an accessible file in this room; omit `source` to mark it as an assumption"
                    )
                    continue
                ref = ref.model_copy(update={"artifact_id": art_id})
                place = (
                    find_quote(FileText(conn, art_id), ref.quote, ref.page, ref.sheet) if ref.quote else None
                )
                if place:
                    problem = _source_problem(item, ref.quote, place.source, place.table.header or None)
                elif ref.quote and (read := source_text(conn, root_id, ref)):
                    problem = _source_problem(item, ref.quote, read)
                else:
                    problem = (
                        "the quoted words aren't in it"
                        if ref.quote
                        else "it needs the words you took it from in `quote`"
                    )
                if problem:
                    problems.append(f"{where}: {problem}; {_FIX_SOURCE}")
                    continue
                raw_src["artifact_id"] = art_id
                extra_labels |= set(art["label_ids"] or [])
                log_reads(
                    conn,
                    task,
                    ref.server,
                    [(ref.object_ref, list(art["label_ids"] or []), {"artifact_id": art_id})],
                )
                continue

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
            problem = (
                _source_problem(item, ref.quote, src_txt)
                if ref.quote
                else "it needs the words you took it from in `quote`"
            )
            if problem:
                problems.append(f"{where}: {problem}; {_FIX_SOURCE}")
    return extra_labels, problems, warnings


def _require_active_task(conn, task_id: str, tool: str) -> tuple[dict, dict, int, set[int]]:
    task, space, min_ep, permitted = active_task(conn, task_id)
    blocked = check_tool_policy_allowed(conn, task, space, tool)
    if blocked:
        raise HTTPException(403, blocked)
    return dict(task), dict(space), min_ep, permitted
