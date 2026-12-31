from __future__ import annotations

from copy import deepcopy
from typing import Any

from session_svc.diagrams.model.compiling_nodes import sanitize_app_state
from session_svc.diagrams.model.indices import assign_missing_indices
from session_svc.diagrams.model.limits import (
    MAX_DESC_LEN,
    MAX_ELEMENTS,
    MAX_TITLE_LEN,
    VALID_NODE_TYPES,
    DiagramProblems,
)
from session_svc.diagrams.model.merging import normalize_document
from session_svc.diagrams.model.patching.arrows import _recompute_bound_arrows, _remove_elements
from session_svc.diagrams.model.patching.edges import _add_edges, _update_edges
from session_svc.diagrams.model.patching.new_nodes import _normalize_added_nodes, _place_added_nodes
from session_svc.diagrams.model.patching.nodes import _update_node
from session_svc.diagrams.model.styling import _stable_int


def apply_patch(
    parent_doc: dict[str, Any],
    *,
    title: str | None = None,
    description: str | None = None,
    add_nodes: list[dict[str, Any]] | None = None,
    update_nodes: list[dict[str, Any]] | None = None,
    remove_ids: list[str] | None = None,
    add_edges: list[dict[str, Any]] | None = None,
    update_edges: list[dict[str, Any]] | None = None,
    replace_elements: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Surgically update an existing diagram while preserving untouched human-drawn elements (fixes M14)."""
    doc = deepcopy(parent_doc)
    if title is not None:
        clean_title = title.strip()[:MAX_TITLE_LEN]
        if not clean_title:
            raise DiagramProblems(["title cannot be empty"])
        doc["title"] = clean_title
    if description is not None:
        doc["description"] = description.strip()[:MAX_DESC_LEN]

    if replace_elements is not None:
        normalized, _ = normalize_document(
            {
                "title": doc.get("title") or "Untitled diagram",
                "description": doc.get("description") or "",
                "elements": replace_elements,
                "appState": doc.get("appState"),
            },
            strip_deleted=True,
        )
        return normalized

    elements: list[dict[str, Any]] = [deepcopy(e) for e in (doc.get("elements") or []) if isinstance(e, dict)]
    by_id: dict[str, dict[str, Any]] = {e["id"]: e for e in elements if isinstance(e.get("id"), str)}
    used_ids: set[str] = set(by_id.keys())
    problems: list[str] = []

    def _put_element(el: dict[str, Any], *, front: bool = False) -> None:
        """Insert or replace an existing (tombstoned) element in place with bumped version (fixes M14 duplicate IDs)."""
        eid = el["id"]
        if eid in by_id:
            old = by_id[eid]
            el["version"] = max(int(el.get("version", 1)), int(old.get("version", 1)) + 1)
            el["versionNonce"] = _stable_int(eid, f"readd-{el['version']}")
            elements[elements.index(old)] = el
            by_id[eid] = el
        else:
            if front:
                elements.insert(0, el)
            else:
                elements.append(el)
            by_id[eid] = el

    _remove_elements(remove_ids, elements, by_id)

    moved_ids: set[str] = set()
    touched_frames: set[str] = set()
    for idx, upd in enumerate(update_nodes or []):
        if not isinstance(upd, dict):
            problems.append(f"update_nodes[{idx}]: expected an object")
            continue
        nid = str(upd.get("id") or "").strip()
        target = by_id.get(nid)
        if not target or target.get("isDeleted"):
            problems.append(f"update_nodes[{idx}]: unknown node id {nid!r}")
            continue
        if target.get("type") not in VALID_NODE_TYPES:
            problems.append(
                f"update_nodes[{idx}]: element {nid!r} has type {target.get('type')!r} (use update_edges for arrows)"
            )
            continue
        _update_node(
            by_id, used_ids, problems, target, moved_ids, touched_frames, idx, upd, nid, _put_element
        )

    added_nodes_norm = _normalize_added_nodes(add_nodes, elements, by_id, used_ids, problems, touched_frames)

    _place_added_nodes(elements, by_id, used_ids, touched_frames, _put_element, added_nodes_norm)

    _update_edges(update_edges, by_id, used_ids, problems, _put_element)

    _add_edges(add_edges, by_id, used_ids, problems, _put_element)

    if moved_ids:
        _recompute_bound_arrows(elements, moved_ids)

    active_elements = [e for e in elements if not e.get("isDeleted")]
    if len(active_elements) > MAX_ELEMENTS:
        raise DiagramProblems([f"updated diagram has {len(active_elements)} elements (limit {MAX_ELEMENTS})"])

    assign_missing_indices(active_elements)
    doc["elements"] = active_elements
    doc["type"] = "excalidraw"
    doc["version"] = 2
    doc["source"] = "conclave"
    doc["appState"] = sanitize_app_state(doc.get("appState"))
    return doc
