from __future__ import annotations

from typing import Any

from session_svc.diagrams.model.arrows import _route_arrow_geometry
from session_svc.diagrams.model.indices import assign_missing_indices
from session_svc.diagrams.model.layout import _auto_layout_nodes, _fit_frames_to_children
from session_svc.diagrams.model.limits import (
    _HEX_COLOR_RE,
    _SAFE_ID_RE,
    MAX_DESC_LEN,
    MAX_EDGES_PER_OP,
    MAX_ELEMENTS,
    MAX_NODES_PER_OP,
    MAX_TEXT_LEN,
    MAX_TITLE_LEN,
    VALID_ARROWHEADS,
    VALID_LAYOUTS,
    VALID_NODE_TYPES,
    VALID_TEXT_ALIGNS,
    DiagramProblems,
)
from session_svc.diagrams.model.sanitizing import _ensure_binding_ref, sanitize_raw_element
from session_svc.diagrams.model.shapes import _auto_shape_size, _base_element, _clean_id, _make_bound_text
from session_svc.diagrams.model.styling import _num, _resolve_colors, _resolve_font_family


def _normalize_nodes_and_edges(
    problems: list[str],
    clean_layout,
    node_list,
    edge_list,
    used_ids: set[str],
    elements: list[dict[str, Any]],
):
    norm_nodes: list[dict[str, Any]] = []
    sizes: dict[str, tuple[float, float]] = {}
    explicit_pos: set[str] = set()
    explicit_frame_boxes: set[str] = set()
    seen_node_ids: set[str] = set(used_ids)

    for idx, n in enumerate(node_list):
        if not isinstance(n, dict):
            problems.append(f"nodes[{idx}]: expected an object")
            continue
        ntype = str(n.get("type") or "rectangle").strip().lower()
        if ntype not in VALID_NODE_TYPES:
            problems.append(
                f"nodes[{idx}]: unsupported node type {ntype!r}; allowed: {sorted(VALID_NODE_TYPES)}"
            )
            continue
        raw_id = n.get("id")
        if raw_id is not None and isinstance(raw_id, str) and raw_id.strip():
            nid = raw_id.strip()
            if not _SAFE_ID_RE.fullmatch(nid):
                problems.append(f"nodes[{idx}]: id {nid!r} contains invalid characters")
                continue
            if nid in seen_node_ids:
                problems.append(f"nodes[{idx}]: duplicate node id {nid!r}")
                continue
            seen_node_ids.add(nid)
            used_ids.add(nid)
        else:
            nid = _clean_id(None, "node", used_ids)
            seen_node_ids.add(nid)

        label = str(n.get("label") if n.get("label") is not None else n.get("text") or "").strip()[
            :MAX_TEXT_LEN
        ]
        font_size = _num(
            n.get("fontSize") or n.get("font_size"), 18.0 if ntype != "text" else 20.0, lo=10.0, hi=96.0
        )
        auto_w, auto_h = _auto_shape_size(ntype, label or nid, font_size)
        w = _num(n.get("width"), auto_w, lo=24.0, hi=4000.0) if n.get("width") is not None else auto_w
        h = _num(n.get("height"), auto_h, lo=20.0, hi=4000.0) if n.get("height") is not None else auto_h
        sizes[nid] = (w, h)
        has_xy = n.get("x") is not None and n.get("y") is not None
        if has_xy:
            explicit_pos.add(nid)
            if ntype == "frame" and n.get("width") is not None and n.get("height") is not None:
                explicit_frame_boxes.add(nid)
        norm_nodes.append(
            {
                **n,
                "id": nid,
                "type": ntype,
                "label": label,
                "fontSize": font_size,
                "width": w,
                "height": h,
                "frameId": str(n.get("frameId") or n.get("frame_id") or "").strip() or None,
            }
        )

    frame_ids = {n["id"] for n in norm_nodes if n["type"] == "frame"} | {
        el["id"] for el in elements if el.get("type") == "frame" and not el.get("isDeleted")
    }
    for n in norm_nodes:
        if n["frameId"] and n["frameId"] not in frame_ids:
            problems.append(
                f"node {n['id']!r}: unknown frameId {n['frameId']!r} (define a node with type='frame' and that id first)"
            )

    norm_edges: list[dict[str, Any]] = []
    for idx, e in enumerate(edge_list):
        if not isinstance(e, dict):
            problems.append(f"edges[{idx}]: expected an object")
            continue
        src_id = str(e.get("from") or e.get("source") or "").strip()
        dst_id = str(e.get("to") or e.get("target") or "").strip()
        if not src_id or src_id not in seen_node_ids:
            problems.append(f"edges[{idx}]: unknown 'from' node id {src_id!r}")
            continue
        if not dst_id or dst_id not in seen_node_ids:
            problems.append(f"edges[{idx}]: unknown 'to' node id {dst_id!r}")
            continue
        norm_edges.append({**e, "from": src_id, "to": dst_id})

    if problems:
        raise DiagramProblems(problems)

    needs_layout = [n for n in norm_nodes if n["id"] not in explicit_pos and n["type"] != "frame"]
    auto_pos = (
        _auto_layout_nodes(norm_nodes, norm_edges, sizes, clean_layout if clean_layout != "none" else "lr")
        if needs_layout
        else {}
    )
    return norm_nodes, explicit_pos, explicit_frame_boxes, norm_edges, auto_pos


def _place_nodes(
    used_ids: set[str],
    elements: list[dict[str, Any]],
    by_id: dict[str, dict[str, Any]],
    explicit_pos: set[str],
    auto_pos,
    ordered_nodes,
) -> None:
    for n in ordered_nodes:
        nid = n["id"]
        ntype = n["type"]
        w, h = n["width"], n["height"]
        if nid in explicit_pos:
            x, y = _num(n.get("x"), 80.0), _num(n.get("y"), 80.0)
        elif nid in auto_pos:
            x, y = auto_pos[nid]
        else:
            x, y = 40.0, 40.0

        default_bg = "transparent" if ntype in ("text", "frame") else "#f8fafc"
        bg, st = _resolve_colors(
            n.get("color"),
            n.get("backgroundColor") or n.get("background_color") or n.get("fill"),
            n.get("strokeColor") or n.get("stroke_color") or n.get("stroke"),
            default_bg=default_bg,
            default_stroke="#1e293b",
        )
        fill_style = str(n.get("fillStyle") or n.get("fill_style") or "solid").strip().lower()
        stroke_style = str(n.get("strokeStyle") or n.get("stroke_style") or "solid").strip().lower()
        stroke_width = _num(n.get("strokeWidth") or n.get("stroke_width"), 2.0, lo=0.5, hi=12.0)
        roughness = int(_num(n.get("roughness"), 1.0, lo=0.0, hi=2.0))
        font_family = _resolve_font_family(n.get("fontFamily") or n.get("font_family"))
        roundness = {"type": 3} if ntype == "rectangle" else ({"type": 2} if ntype == "diamond" else None)

        if ntype == "text":
            el = _base_element(
                el_id=nid,
                el_type="text",
                x=x,
                y=y,
                width=w,
                height=h,
                stroke_color=st,
                background_color="transparent",
                stroke_width=1.0,
                roughness=0,
                frame_id=n["frameId"],
            )
            txt = n["label"] or nid
            el.update(
                {
                    "text": txt,
                    "fontSize": n["fontSize"],
                    "fontFamily": font_family,
                    "textAlign": str(n.get("textAlign") or "left")
                    if n.get("textAlign") in VALID_TEXT_ALIGNS
                    else "left",
                    "verticalAlign": "top",
                    "containerId": None,
                    "originalText": txt,
                    "autoResize": True,
                    "lineHeight": 1.25,
                }
            )
            elements.append(el)
            by_id[nid] = el
        elif ntype == "frame":
            el = _base_element(
                el_id=nid,
                el_type="frame",
                x=x,
                y=y,
                width=w,
                height=h,
                stroke_color="#94a3b8",
                background_color="transparent",
                stroke_width=1.0,
                roughness=0,
            )
            el["name"] = n["label"] or nid
            elements.append(el)
            by_id[nid] = el
        else:
            shape = _base_element(
                el_id=nid,
                el_type=ntype,
                x=x,
                y=y,
                width=w,
                height=h,
                stroke_color=st,
                background_color=bg,
                fill_style=fill_style,
                stroke_width=stroke_width,
                stroke_style=stroke_style,
                roughness=roughness,
                roundness=roundness,
                frame_id=n["frameId"],
            )
            elements.append(shape)
            by_id[nid] = shape
            if n["label"]:
                tid = _clean_id(f"{nid}_label", "txt", used_ids)
                txt_el = _make_bound_text(
                    text_id=tid,
                    container_id=nid,
                    text=n["label"],
                    cx=x + w / 2.0,
                    cy=y + h / 2.0,
                    font_size=n["fontSize"],
                    font_family=font_family,
                    stroke_color=st if st != "transparent" else "#1e293b",
                    frame_id=n["frameId"],
                )
                _ensure_binding_ref(shape, tid, "text")
                elements.append(txt_el)
                by_id[tid] = txt_el


def _connect_nodes(
    app_state: dict[str, Any] | None,
    clean_title,
    clean_desc,
    used_ids: set[str],
    elements: list[dict[str, Any]],
    by_id: dict[str, dict[str, Any]],
    norm_edges: list[dict[str, Any]],
) -> dict[str, Any]:
    for e in norm_edges:
        eid = _clean_id(e.get("id"), "edge", used_ids)
        src = by_id[e["from"]]
        dst = by_id[e["to"]]
        sx, sy, aw, ah, pts = _route_arrow_geometry(src, dst)
        _, st = _resolve_colors(
            e.get("color"),
            None,
            e.get("strokeColor") or e.get("stroke_color") or e.get("stroke"),
            default_stroke="#334155",
        )
        stroke_style = str(e.get("strokeStyle") or e.get("stroke_style") or "solid").strip().lower()
        stroke_width = _num(e.get("strokeWidth") or e.get("stroke_width"), 2.0, lo=1.0, hi=8.0)
        start_head = e.get("startArrowhead") if "startArrowhead" in e else e.get("start_arrowhead")
        end_head = e.get("endArrowhead") if "endArrowhead" in e else e.get("end_arrowhead", "arrow")
        if start_head not in VALID_ARROWHEADS:
            start_head = None
        if end_head not in VALID_ARROWHEADS:
            end_head = "arrow"

        arrow = _base_element(
            el_id=eid,
            el_type="arrow",
            x=sx,
            y=sy,
            width=aw,
            height=ah,
            stroke_color=st,
            background_color="transparent",
            stroke_width=stroke_width,
            stroke_style=stroke_style,
            roundness={"type": 2},
        )
        arrow.update(
            {
                "points": pts,
                "lastCommittedPoint": None,
                "startBinding": {"elementId": src["id"], "focus": 0, "gap": 5},
                "endBinding": {"elementId": dst["id"], "focus": 0, "gap": 5},
                "startArrowhead": start_head,
                "endArrowhead": end_head,
            }
        )
        _ensure_binding_ref(src, eid, "arrow")
        _ensure_binding_ref(dst, eid, "arrow")
        elements.append(arrow)
        by_id[eid] = arrow

        elabel = str(e.get("label") or "").strip()[:400]
        if elabel:
            tid = _clean_id(f"{eid}_label", "etxt", used_ids)
            mx = sx + pts[-1][0] / 2.0
            my = sy + pts[-1][1] / 2.0
            txt_el = _make_bound_text(
                text_id=tid,
                container_id=eid,
                text=elabel,
                cx=mx,
                cy=my,
                font_size=14.0,
                stroke_color=st,
            )
            _ensure_binding_ref(arrow, tid, "text")
            elements.append(txt_el)
            by_id[tid] = txt_el

    if len(elements) > MAX_ELEMENTS:
        raise DiagramProblems([f"compiled diagram has {len(elements)} elements (limit {MAX_ELEMENTS})"])

    assign_missing_indices(elements)
    return {
        "type": "excalidraw",
        "version": 2,
        "source": "conclave",
        "title": clean_title,
        "description": clean_desc,
        "elements": elements,
        "appState": sanitize_app_state(app_state),
    }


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


def sanitize_app_state(raw: Any) -> dict[str, Any]:
    state: dict[str, Any] = {"viewBackgroundColor": "#ffffff", "gridSize": None}
    if not isinstance(raw, dict):
        return state
    bg = raw.get("viewBackgroundColor")
    if isinstance(bg, str) and (_HEX_COLOR_RE.fullmatch(bg.strip()) or bg.strip() == "transparent"):
        state["viewBackgroundColor"] = bg.strip()
    gs = raw.get("gridSize")
    if isinstance(gs, int) and not isinstance(gs, bool) and 4 <= gs <= 100:
        state["gridSize"] = gs
    return state


def _wins_over(incoming: dict[str, Any], current: dict[str, Any]) -> bool:
    """Exact Excalidraw 0.18.1 LWW tie-break rule (fixes M8): higher version wins; ties keep LOWER versionNonce."""
    inc_v = int(incoming.get("version", 1))
    cur_v = int(current.get("version", 1))
    if inc_v != cur_v:
        return inc_v > cur_v
    return int(incoming.get("versionNonce", 0)) < int(current.get("versionNonce", 0))
