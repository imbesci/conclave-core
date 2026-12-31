from __future__ import annotations

from typing import Any

from conclave_labels import label_set_readable
from conclave_service import new_id, require_caller_roles
from fastapi import HTTPException

from session_svc.calculators import plain_words as words
from session_svc.calculators.model import document
from session_svc.documents.artifacts.content_scan import _scan_inline_dlp
from session_svc.documents.versioned_artifacts import (
    build_version_meta,
    conflict_409,
    insert_inline_artifact_row,
    post_artifact_card_message,
    prepare_inline_json,
    safe_artifact_filename,
)
from session_svc.files.stored_files import clean_name
from session_svc.live.hub.live_hub import hub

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
    model: document.Model,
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


def _next_scenario_version(
    conn,
    space: dict[str, Any],
    parent: dict[str, Any] | None,
    base_version: int | None,
    overwrite_newer: bool,
    viewer_min_epoch: int | None,
    viewer_labels: set[int] | None,
):
    series_id = parent["series_id"]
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
    return series_id, version, parent_id


def _scenario_card(size_bytes, artifact_id, series_id, version, title, name, meta):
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
    return card_ref


def _insert_scenario_version(
    conn,
    *,
    space: dict[str, Any],
    epoch: int,
    doc: dict[str, Any],
    model: document.Model,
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
        series_id, version, parent_id = _next_scenario_version(
            conn, space, parent, base_version, overwrite_newer, viewer_min_epoch, viewer_labels
        )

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
        card_ref = _scenario_card(size_bytes, artifact_id, series_id, version, title, name, meta)
        message_id = post_artifact_card_message(
            conn,
            space_id=space["space_id"],
            epoch=epoch,
            actor_id=actor_id,
            text=message_text
            or (f"Created calculator: {title}" if version == 1 else f"Saved v{version} of {title}"),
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
