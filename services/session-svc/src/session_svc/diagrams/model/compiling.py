from __future__ import annotations

from typing import Any

from session_svc.diagrams.model.compiling_nodes import (
    _connect_nodes,
    _normalize_nodes_and_edges,
    _place_nodes,
)
from session_svc.diagrams.model.layout import _fit_frames_to_children
from session_svc.diagrams.model.limits import (
    MAX_DESC_LEN,
    MAX_EDGES_PER_OP,
    MAX_ELEMENTS,
    MAX_NODES_PER_OP,
    MAX_TITLE_LEN,
    VALID_LAYOUTS,
)
from session_svc.diagrams.model.sanitizing import sanitize_raw_element


def compile_semantic_spec(
    *,
    title: str,
    description: str = "",
    nodes: list[dict[str, Any]] | None = None,
    edges: list[dict[str, Any]] | None = None,
    raw_elements: list[dict[str, Any]] | None = None,
    layout: str = "lr",
    app_state: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compile high-level semantic `nodes` + `edges` (and/or raw Excalidraw elements) into a canonical diagram doc."""
    problems: list[str] = []
    clean_title = (title or "").strip()[:MAX_TITLE_LEN]
    if not clean_title:
        problems.append("title must be a non-empty string")
    clean_desc = (description or "").strip()[:MAX_DESC_LEN]
    clean_layout = (layout or "lr").strip().lower()
    if clean_layout not in VALID_LAYOUTS:
        problems.append(f"layout must be one of {sorted(VALID_LAYOUTS)}; got {layout!r}")

    node_list = list(nodes or [])
    edge_list = list(edges or [])
    raw_list = list(raw_elements or [])

    if len(node_list) > MAX_NODES_PER_OP:
        problems.append(f"too many nodes ({len(node_list)} > {MAX_NODES_PER_OP})")
    if len(edge_list) > MAX_EDGES_PER_OP:
        problems.append(f"too many edges ({len(edge_list)} > {MAX_EDGES_PER_OP})")
    if len(raw_list) > MAX_ELEMENTS:
        problems.append(f"too many elements ({len(raw_list)} > {MAX_ELEMENTS})")

    used_ids: set[str] = set()
    elements: list[dict[str, Any]] = []
    by_id: dict[str, dict[str, Any]] = {}

    for idx, raw in enumerate(raw_list):
        san = sanitize_raw_element(raw, idx=idx)
        if san is None:
            problems.append(f"elements[{idx}]: unsupported or malformed Excalidraw element")
            continue
        if san["id"] in used_ids:
            existing = by_id[san["id"]]
            if _wins_over(san, existing):
                elements[elements.index(existing)] = san
                by_id[san["id"]] = san
            continue
        used_ids.add(san["id"])
        elements.append(san)
        by_id[san["id"]] = san

    norm_nodes, explicit_pos, explicit_frame_boxes, norm_edges, auto_pos = _normalize_nodes_and_edges(
        problems, clean_layout, node_list, edge_list, used_ids, elements
    )

    ordered_nodes = [n for n in norm_nodes if n["type"] == "frame"] + [
        n for n in norm_nodes if n["type"] != "frame"
    ]
    _place_nodes(used_ids, elements, by_id, explicit_pos, auto_pos, ordered_nodes)

    _fit_frames_to_children(elements, explicit_frame_boxes)

    return _connect_nodes(app_state, clean_title, clean_desc, used_ids, elements, by_id, norm_edges)


def _wins_over(incoming: dict[str, Any], current: dict[str, Any]) -> bool:
    """Exact Excalidraw 0.18.1 LWW tie-break rule (fixes M8): higher version wins; ties keep LOWER versionNonce."""
    inc_v = int(incoming.get("version", 1))
    cur_v = int(current.get("version", 1))
    if inc_v != cur_v:
        return inc_v > cur_v
    return int(incoming.get("versionNonce", 0)) < int(current.get("versionNonce", 0))
