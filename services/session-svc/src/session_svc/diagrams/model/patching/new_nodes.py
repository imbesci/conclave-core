from __future__ import annotations

from typing import Any

from session_svc.diagrams.model.layout import _fit_frames_to_children
from session_svc.diagrams.model.limits import _SAFE_ID_RE, MAX_TEXT_LEN, VALID_NODE_TYPES
from session_svc.diagrams.model.patching.arrows import _bump_version
from session_svc.diagrams.model.sanitizing import _ensure_binding_ref
from session_svc.diagrams.model.shapes import _auto_shape_size, _base_element, _clean_id, _make_bound_text
from session_svc.diagrams.model.styling import _num, _resolve_colors, _resolve_font_family


def _lay_out_added_nodes(
    add_nodes: list[dict[str, Any]] | None,
    elements: list[dict[str, Any]],
    by_id: dict[str, dict[str, Any]],
    used_ids: set[str],
    problems: list[str],
):
    active_boxes = [
        e
        for e in elements
        if not e.get("isDeleted") and not e.get("containerId") and e.get("type") != "arrow"
    ]
    base_x = (
        max((float(e.get("x", 0.0)) + float(e.get("width", 0.0)) for e in active_boxes), default=80.0) + 120.0
        if active_boxes
        else 80.0
    )
    base_y = min((float(e.get("y", 80.0)) for e in active_boxes), default=80.0) if active_boxes else 80.0

    added_nodes_norm: list[dict[str, Any]] = []
    pending_new_frames: set[str] = set()
    for idx, n in enumerate(add_nodes or []):
        if not isinstance(n, dict):
            problems.append(f"add_nodes[{idx}]: expected an object")
            continue
        ntype = str(n.get("type") or "rectangle").strip().lower()
        if ntype not in VALID_NODE_TYPES:
            problems.append(f"add_nodes[{idx}]: unsupported node type {ntype!r}")
            continue
        raw_id = n.get("id")
        if raw_id is not None and isinstance(raw_id, str) and raw_id.strip():
            nid = raw_id.strip()
            if not _SAFE_ID_RE.fullmatch(nid):
                problems.append(f"add_nodes[{idx}]: invalid id {nid!r}")
                continue
            if nid in by_id and not by_id[nid].get("isDeleted"):
                problems.append(
                    f"add_nodes[{idx}]: node id {nid!r} already exists (use update_nodes to modify it)"
                )
                continue
            used_ids.add(nid)
        else:
            nid = _clean_id(None, "node", used_ids)

        if ntype == "frame":
            pending_new_frames.add(nid)

        label = str(n.get("label") if n.get("label") is not None else n.get("text") or "").strip()[
            :MAX_TEXT_LEN
        ]
        font_size = _num(n.get("fontSize") or n.get("font_size"), 18.0, lo=10.0, hi=96.0)
        auto_w, auto_h = _auto_shape_size(ntype, label or nid, font_size)
        w = _num(n.get("width"), auto_w, lo=24.0, hi=4000.0) if n.get("width") is not None else auto_w
        h = _num(n.get("height"), auto_h, lo=20.0, hi=4000.0) if n.get("height") is not None else auto_h
        fid = str(n.get("frameId") or n.get("frame_id") or "").strip() or None

        def_x = base_x
        def_y = round(base_y + idx * 116.0, 1)
        if fid and fid in by_id and not by_id[fid].get("isDeleted") and by_id[fid].get("type") == "frame":
            fr = by_id[fid]
            def_x = round(float(fr.get("x", 80.0)) + float(fr.get("width", 240.0)) + 40.0, 1)
            def_y = round(float(fr.get("y", 80.0)) + 48.0 + idx * 100.0, 1)

        x = _num(n.get("x"), def_x) if n.get("x") is not None else def_x
        y = _num(n.get("y"), def_y) if n.get("y") is not None else def_y
        default_bg = "transparent" if ntype in ("text", "frame") else "#f8fafc"
        bg, st = _resolve_colors(
            n.get("color"),
            n.get("backgroundColor") or n.get("background_color") or n.get("fill"),
            n.get("strokeColor") or n.get("stroke_color") or n.get("stroke"),
            default_bg=default_bg,
            default_stroke="#1e293b",
        )
        added_nodes_norm.append(
            {
                "id": nid,
                "type": ntype,
                "label": label,
                "x": x,
                "y": y,
                "w": w,
                "h": h,
                "bg": bg,
                "st": st,
                "fontSize": font_size,
                "fontFamily": _resolve_font_family(n.get("fontFamily") or n.get("font_family")),
                "fillStyle": str(n.get("fillStyle") or "solid").lower(),
                "strokeStyle": str(n.get("strokeStyle") or "solid").lower(),
                "frameId": fid,
            }
        )
    return added_nodes_norm, pending_new_frames


def _normalize_added_nodes(
    add_nodes: list[dict[str, Any]] | None,
    elements: list[dict[str, Any]],
    by_id: dict[str, dict[str, Any]],
    used_ids: set[str],
    problems: list[str],
    touched_frames: set[str],
) -> list[dict[str, Any]]:
    added_nodes_norm, pending_new_frames = _lay_out_added_nodes(
        add_nodes, elements, by_id, used_ids, problems
    )

    valid_frames = pending_new_frames | {
        el["id"] for el in elements if el.get("type") == "frame" and not el.get("isDeleted")
    }
    for idx, item in enumerate(added_nodes_norm):
        if item["frameId"] and item["frameId"] not in valid_frames:
            problems.append(f"add_nodes[{idx}]: unknown frameId {item['frameId']!r}")
        elif item["frameId"]:
            touched_frames.add(item["frameId"])
    return added_nodes_norm


def _place_added_nodes(
    elements: list[dict[str, Any]],
    by_id: dict[str, dict[str, Any]],
    used_ids: set[str],
    touched_frames: set[str],
    _put_element,
    added_nodes_norm: list[dict[str, Any]],
) -> None:
    for item in [x for x in added_nodes_norm if x["type"] == "frame"] + [
        x for x in added_nodes_norm if x["type"] != "frame"
    ]:
        nid = item["id"]
        ntype = item["type"]
        if ntype == "text":
            el = _base_element(
                el_id=nid,
                el_type="text",
                x=item["x"],
                y=item["y"],
                width=item["w"],
                height=item["h"],
                stroke_color=item["st"],
                background_color="transparent",
                stroke_width=1.0,
                roughness=0,
                frame_id=item["frameId"],
            )
            txt = item["label"] or nid
            el.update(
                {
                    "text": txt,
                    "fontSize": item["fontSize"],
                    "fontFamily": item["fontFamily"],
                    "textAlign": "left",
                    "verticalAlign": "top",
                    "containerId": None,
                    "originalText": txt,
                    "autoResize": True,
                    "lineHeight": 1.25,
                }
            )
            _put_element(el)
        elif ntype == "frame":
            el = _base_element(
                el_id=nid,
                el_type="frame",
                x=item["x"],
                y=item["y"],
                width=item["w"],
                height=item["h"],
                stroke_color="#94a3b8",
                background_color="transparent",
                stroke_width=1.0,
                roughness=0,
            )
            el["name"] = item["label"] or nid
            _put_element(el, front=True)
            touched_frames.add(nid)
        else:
            roundness = {"type": 3} if ntype == "rectangle" else ({"type": 2} if ntype == "diamond" else None)
            shape = _base_element(
                el_id=nid,
                el_type=ntype,
                x=item["x"],
                y=item["y"],
                width=item["w"],
                height=item["h"],
                stroke_color=item["st"],
                background_color=item["bg"],
                fill_style=item["fillStyle"],
                stroke_style=item["strokeStyle"],
                roundness=roundness,
                frame_id=item["frameId"],
            )
            _put_element(shape)
            if item["label"]:
                tid = _clean_id(f"{nid}_label", "txt", used_ids)
                txt_el = _make_bound_text(
                    text_id=tid,
                    container_id=nid,
                    text=item["label"],
                    cx=item["x"] + item["w"] / 2.0,
                    cy=item["y"] + item["h"] / 2.0,
                    font_size=item["fontSize"],
                    font_family=item["fontFamily"],
                    stroke_color=item["st"],
                    frame_id=item["frameId"],
                )
                _ensure_binding_ref(shape, tid, "text")
                _put_element(txt_el)

    if touched_frames:
        untouched = {
            el["id"] for el in elements if el.get("type") == "frame" and el["id"] not in touched_frames
        }
        _fit_frames_to_children(elements, untouched)
        for fid in touched_frames:
            if fid in by_id:
                _bump_version(by_id[fid])
