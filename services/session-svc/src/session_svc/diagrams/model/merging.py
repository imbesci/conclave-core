from __future__ import annotations

from collections import defaultdict
from copy import deepcopy
from typing import Any

from session_svc.diagrams.model.compiling import _wins_over, compile_semantic_spec
from session_svc.diagrams.model.compiling_nodes import sanitize_app_state
from session_svc.diagrams.model.indices import assign_missing_indices
from session_svc.diagrams.model.limits import (
    MAX_DESC_LEN,
    MAX_ELEMENTS,
    MAX_LIVE_TOMBSTONES,
    MAX_TITLE_LEN,
    MAX_VERSION_JUMP_EXISTING,
    MAX_VERSION_NEW,
    DiagramProblems,
)
from session_svc.diagrams.model.sanitizing import sanitize_raw_element


def normalize_document(
    raw_doc: dict[str, Any],
    *,
    fallback_title: str = "Untitled diagram",
    strip_deleted: bool = True,
) -> tuple[dict[str, Any], list[str]]:
    """Normalize a raw Excalidraw document or semantic spec. Returns ``(doc, warnings)`` (fixes M12, M15)."""
    if not isinstance(raw_doc, dict):
        raise DiagramProblems(["document must be a JSON object"])
    title = str(raw_doc.get("title") or fallback_title).strip()[:MAX_TITLE_LEN] or fallback_title
    description = str(raw_doc.get("description") or "").strip()[:MAX_DESC_LEN]
    nodes = raw_doc.get("nodes")
    edges = raw_doc.get("edges")
    raw_elements = raw_doc.get("elements")
    layout = str(raw_doc.get("layout") or "lr")
    app_state = (
        raw_doc.get("appState") if isinstance(raw_doc.get("appState"), dict) else raw_doc.get("app_state")
    )

    if nodes is not None or edges is not None:
        doc = compile_semantic_spec(
            title=title,
            description=description,
            nodes=nodes if isinstance(nodes, list) else [],
            edges=edges if isinstance(edges, list) else [],
            raw_elements=raw_elements if isinstance(raw_elements, list) else [],
            layout=layout,
            app_state=app_state,
        )
        return doc, []

    if raw_elements is None:
        raw_elements = []
    if not isinstance(raw_elements, list):
        raise DiagramProblems(["elements must be a list"])

    elements: list[dict[str, Any]] = []
    seen: dict[str, int] = {}
    dropped_types: dict[str, int] = defaultdict(int)
    for idx, item in enumerate(raw_elements):
        san = sanitize_raw_element(item, idx=idx)
        if san is None:
            if isinstance(item, dict) and item.get("type"):
                dropped_types[str(item.get("type"))[:32]] += 1
            continue
        eid = san["id"]
        if eid in seen:
            prev = elements[seen[eid]]
            if _wins_over(san, prev):
                elements[seen[eid]] = san
        else:
            seen[eid] = len(elements)
            elements.append(san)

    if strip_deleted:
        elements = [e for e in elements if not e.get("isDeleted")]
    if len(elements) > MAX_ELEMENTS:
        raise DiagramProblems([f"diagram has {len(elements)} active elements (limit {MAX_ELEMENTS})"])

    assign_missing_indices(elements)
    warnings: list[str] = []
    if dropped_types:
        summary = ", ".join(f"{cnt} {typ}" for typ, cnt in sorted(dropped_types.items()))
        warnings.append(f"Dropped unsupported element types: {summary}")
    return (
        {
            "type": "excalidraw",
            "version": 2,
            "source": "conclave",
            "title": title,
            "description": description,
            "elements": elements,
            "appState": sanitize_app_state(app_state),
        },
        warnings,
    )


def reconcile_elements_with_sync(
    base: list[dict[str, Any]],
    incoming: list[dict[str, Any]],
    *,
    clamp_version_jumps: bool = True,
    in_place: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Deterministic Excalidraw-identical LWW reconciliation returning ``(merged, changed, sync_back)`` (M8, L2, M12, H2, N3, N6).

    - Higher `version` wins; equal `version` keeps LOWER `versionNonce` (matches Excalidraw 0.18.1).
    - Clamps hostile version poisoning jumps (L2) and returns clamped/diverged elements in `sync_back` so sender converges (N3).
    - Ignores tombstones for elements that do not exist in `base` so post-save tombstones never dirty live state (N6).
    - Bounds tombstone retention so live edits never exhaust MAX_ELEMENTS (M12).
    """
    merged: list[dict[str, Any]] = base if in_place else [deepcopy(e) for e in base]
    index_by_id: dict[str, int] = {
        e["id"]: i for i, e in enumerate(merged) if isinstance(e, dict) and e.get("id")
    }
    active_count = sum(1 for e in merged if not e.get("isDeleted"))
    tombstone_count = len(merged) - active_count
    changed: list[dict[str, Any]] = []
    sync_back: list[dict[str, Any]] = []

    for raw_idx, raw in enumerate(incoming):
        el = sanitize_raw_element(raw, idx=raw_idx)
        if el is None:
            continue
        orig_version = el["version"]
        eid = el["id"]
        if eid not in index_by_id:
            if el.get("isDeleted"):
                continue
            clamped = False
            if clamp_version_jumps and el["version"] > MAX_VERSION_NEW:
                el["version"] = MAX_VERSION_NEW
                clamped = True
            if active_count >= MAX_ELEMENTS:
                continue
            active_count += 1
            index_by_id[eid] = len(merged)
            merged.append(el)
            changed.append(el)
            if clamped or el["version"] != orig_version:
                sync_back.append(el)
        else:
            pos = index_by_id[eid]
            cur = merged[pos]
            cur_v = int(cur.get("version", 1))
            clamped = False
            if clamp_version_jumps and el["version"] > cur_v + MAX_VERSION_JUMP_EXISTING:
                el["version"] = cur_v + MAX_VERSION_JUMP_EXISTING
                clamped = True
            if _wins_over(el, cur):
                was_del = bool(cur.get("isDeleted"))
                now_del = bool(el.get("isDeleted"))
                if was_del and not now_del:
                    if active_count >= MAX_ELEMENTS:
                        continue
                    tombstone_count = max(0, tombstone_count - 1)
                    active_count += 1
                elif not was_del and now_del:
                    active_count = max(0, active_count - 1)
                    tombstone_count += 1
                merged[pos] = el
                changed.append(el)
                if clamped or el["version"] != orig_version:
                    sync_back.append(el)
            elif (orig_version, int(el.get("versionNonce", 0))) != (cur_v, int(cur.get("versionNonce", 0))):
                sync_back.append(cur)

    if tombstone_count > MAX_LIVE_TOMBSTONES:
        excess = tombstone_count - MAX_LIVE_TOMBSTONES
        kept: list[dict[str, Any]] = []
        for e in merged:
            if excess > 0 and e.get("isDeleted"):
                excess -= 1
                continue
            kept.append(e)
        merged = kept

    return merged, changed, sync_back


def reconcile_elements(
    base: list[dict[str, Any]],
    incoming: list[dict[str, Any]],
    *,
    clamp_version_jumps: bool = True,
    in_place: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Backwards-compatible wrapper returning ``(merged_elements, changed_elements)``."""
    merged, changed, _ = reconcile_elements_with_sync(
        base, incoming, clamp_version_jumps=clamp_version_jumps, in_place=in_place
    )
    return merged, changed
