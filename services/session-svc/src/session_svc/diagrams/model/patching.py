from __future__ import annotations

from copy import deepcopy
from typing import Any

from session_svc.diagrams.model.arrows import _route_arrow_geometry
from session_svc.diagrams.model.compiling import sanitize_app_state
from session_svc.diagrams.model.indices import assign_missing_indices
from session_svc.diagrams.model.layout import _fit_frames_to_children
from session_svc.diagrams.model.limits import (
    _SAFE_ID_RE,
    _UPDATE_EDGE_ALLOWED_KEYS,
    MAX_DESC_LEN,
    MAX_ELEMENTS,
    MAX_TEXT_LEN,
    MAX_TITLE_LEN,
    VALID_ARROWHEADS,
    VALID_FILL_STYLES,
    VALID_NODE_TYPES,
    VALID_STROKE_STYLES,
    DiagramProblems,
)
from session_svc.diagrams.model.merging import normalize_document
from session_svc.diagrams.model.sanitizing import _ensure_binding_ref, _remove_binding_ref
from session_svc.diagrams.model.shapes import (
    _auto_shape_size,
    _base_element,
    _clean_id,
    _estimate_text_box,
    _make_bound_text,
)
from session_svc.diagrams.model.styling import _num, _resolve_colors, _resolve_font_family, _stable_int


def _bump_version(el: dict[str, Any]) -> None:
    el["version"] = int(el.get("version", 1)) + 1
    el["versionNonce"] = _stable_int(
        el["id"], f"bump-{el['version']}-{el.get('x')}-{el.get('y')}-{el.get('text', '')}"
    )


def _recompute_bound_arrows(elements: list[dict[str, Any]], moved_ids: set[str]) -> None:
    """Re-route arrows magnetically bound to any node whose geometry changed."""
    by_id = {e["id"]: e for e in elements if not e.get("isDeleted")}
    for el in elements:
        if el.get("isDeleted") or el.get("type") != "arrow":
            continue
        sb = el.get("startBinding")
        eb = el.get("endBinding")
        sid = sb.get("elementId") if isinstance(sb, dict) and isinstance(sb.get("elementId"), str) else None
        eid = eb.get("elementId") if isinstance(eb, dict) and isinstance(eb.get("elementId"), str) else None
        if not ((sid and sid in moved_ids) or (eid and eid in moved_ids)):
            continue
        src = by_id.get(sid) if sid else None
        dst = by_id.get(eid) if eid else None
        if not src or not dst:
            continue
        sx, sy, aw, ah, pts = _route_arrow_geometry(src, dst)
        el["x"], el["y"], el["width"], el["height"], el["points"] = sx, sy, aw, ah, pts
        _bump_version(el)
        for b in el.get("boundElements") or []:
            if isinstance(b, dict) and b.get("type") == "text":
                t = by_id.get(str(b.get("id") or ""))
                if t:
                    t["x"] = round(sx + pts[-1][0] / 2.0 - float(t.get("width", 40.0)) / 2.0, 2)
                    t["y"] = round(sy + pts[-1][1] / 2.0 - float(t.get("height", 20.0)) / 2.0, 2)
                    _bump_version(t)


def _remove_elements(
    remove_ids: list[str] | None, elements: list[dict[str, Any]], by_id: dict[str, dict[str, Any]]
) -> None:
    if remove_ids:
        to_remove: set[str] = set()
        for rid in remove_ids:
            key = str(rid or "").strip()
            if not key or key not in by_id:
                continue
            to_remove.add(key)
            target = by_id[key]
            for b in target.get("boundElements") or []:
                if isinstance(b, dict) and isinstance(b.get("id"), str) and b.get("type") == "text":
                    to_remove.add(b["id"])
        for el in elements:
            if el.get("isDeleted") or el.get("type") != "arrow":
                continue
            sb = el.get("startBinding")
            eb = el.get("endBinding")
            s_eid = (
                sb.get("elementId") if isinstance(sb, dict) and isinstance(sb.get("elementId"), str) else None
            )
            e_eid = (
                eb.get("elementId") if isinstance(eb, dict) and isinstance(eb.get("elementId"), str) else None
            )
            if (s_eid and s_eid in to_remove) or (e_eid and e_eid in to_remove):
                to_remove.add(el["id"])
                for b in el.get("boundElements") or []:
                    if isinstance(b, dict) and isinstance(b.get("id"), str) and b.get("type") == "text":
                        to_remove.add(b["id"])
        for el in elements:
            if el["id"] in to_remove:
                el["isDeleted"] = True
                _bump_version(el)
            else:
                for rid in to_remove:
                    _remove_binding_ref(el, rid)


def _update_node(
    by_id: dict[str, dict[str, Any]],
    used_ids: set[str],
    problems: list[str],
    target,
    moved_ids: set[str],
    touched_frames: set[str],
    idx,
    upd,
    nid,
    _put_element,
) -> None:
    if upd.get("x") is not None:
        target["x"] = _num(upd["x"], target["x"])
        moved_ids.add(nid)
    if upd.get("y") is not None:
        target["y"] = _num(upd["y"], target["y"])
        moved_ids.add(nid)
    if upd.get("width") is not None:
        target["width"] = _num(upd["width"], target["width"], lo=24.0, hi=4000.0)
        moved_ids.add(nid)
    if upd.get("height") is not None:
        target["height"] = _num(upd["height"], target["height"], lo=20.0, hi=4000.0)
        moved_ids.add(nid)
    if any(
        k in upd
        for k in (
            "color",
            "backgroundColor",
            "background_color",
            "fill",
            "strokeColor",
            "stroke_color",
            "stroke",
        )
    ):
        bg, st = _resolve_colors(
            upd.get("color"),
            upd.get("backgroundColor") or upd.get("background_color") or upd.get("fill"),
            upd.get("strokeColor") or upd.get("stroke_color") or upd.get("stroke"),
            default_bg=str(target.get("backgroundColor") or "#ffffff"),
            default_stroke=str(target.get("strokeColor") or "#1e293b"),
        )
        if target["type"] not in ("text", "frame"):
            target["backgroundColor"] = bg
        target["strokeColor"] = st
    if upd.get("fillStyle") in VALID_FILL_STYLES:
        target["fillStyle"] = upd["fillStyle"]
    if upd.get("strokeStyle") in VALID_STROKE_STYLES:
        target["strokeStyle"] = upd["strokeStyle"]
    if "frameId" in upd or "frame_id" in upd:
        fid = str(upd.get("frameId") or upd.get("frame_id") or "").strip() or None
        if fid and (fid not in by_id or by_id[fid].get("type") != "frame" or by_id[fid].get("isDeleted")):
            problems.append(f"update_nodes[{idx}]: unknown frameId {fid!r}")
        else:
            target["frameId"] = fid
            if fid:
                touched_frames.add(fid)
    elif target.get("frameId"):
        touched_frames.add(str(target["frameId"]))
    new_label = upd.get("label") if "label" in upd else upd.get("text")
    if new_label is not None:
        txt = str(new_label).strip()[:MAX_TEXT_LEN]
        if target["type"] == "text":
            target["text"] = txt
            target["originalText"] = txt
            tw, th = _estimate_text_box(txt, float(target.get("fontSize", 18.0)))
            target["width"], target["height"] = tw, th
        elif target["type"] == "frame":
            target["name"] = txt or target.get("name") or nid
        else:
            bound_txt = None
            for b in target.get("boundElements") or []:
                if isinstance(b, dict) and b.get("type") == "text":
                    cand = by_id.get(str(b.get("id") or ""))
                    if cand and not cand.get("isDeleted"):
                        bound_txt = cand
                        break
            if bound_txt:
                bound_txt["text"] = txt
                bound_txt["originalText"] = txt
                tw, th = _estimate_text_box(txt, float(bound_txt.get("fontSize", 18.0)))
                bound_txt["width"], bound_txt["height"] = tw, th
                bound_txt["x"] = round(float(target["x"]) + float(target["width"]) / 2.0 - tw / 2.0, 2)
                bound_txt["y"] = round(float(target["y"]) + float(target["height"]) / 2.0 - th / 2.0, 2)
                bound_txt["strokeColor"] = str(target.get("strokeColor") or "#1e293b")
                _bump_version(bound_txt)
            elif txt:
                tid = _clean_id(f"{nid}_label", "txt", used_ids)
                bound_txt = _make_bound_text(
                    text_id=tid,
                    container_id=nid,
                    text=txt,
                    cx=float(target["x"]) + float(target["width"]) / 2.0,
                    cy=float(target["y"]) + float(target["height"]) / 2.0,
                    stroke_color=str(target.get("strokeColor") or "#1e293b"),
                    frame_id=target.get("frameId"),
                )
                _ensure_binding_ref(target, tid, "text")
                _put_element(bound_txt)
    elif nid in moved_ids:
        for b in target.get("boundElements") or []:
            if isinstance(b, dict) and b.get("type") == "text":
                cand = by_id.get(str(b.get("id") or ""))
                if cand and not cand.get("isDeleted"):
                    cand["x"] = round(
                        float(target["x"])
                        + float(target["width"]) / 2.0
                        - float(cand.get("width", 40.0)) / 2.0,
                        2,
                    )
                    cand["y"] = round(
                        float(target["y"])
                        + float(target["height"]) / 2.0
                        - float(cand.get("height", 20.0)) / 2.0,
                        2,
                    )
                    _bump_version(cand)
    _bump_version(target)


def _normalize_added_nodes(
    add_nodes: list[dict[str, Any]] | None,
    elements: list[dict[str, Any]],
    by_id: dict[str, dict[str, Any]],
    used_ids: set[str],
    problems: list[str],
    touched_frames: set[str],
) -> list[dict[str, Any]]:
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


def _update_edges(
    update_edges: list[dict[str, Any]] | None,
    by_id: dict[str, dict[str, Any]],
    used_ids: set[str],
    problems: list[str],
    _put_element,
) -> None:
    for idx, eu in enumerate(update_edges or []):
        if not isinstance(eu, dict):
            problems.append(f"update_edges[{idx}]: expected an object")
            continue
        unknown_keys = set(eu.keys()) - _UPDATE_EDGE_ALLOWED_KEYS
        if unknown_keys:
            problems.append(f"update_edges[{idx}]: unsupported fields {sorted(unknown_keys)}")
            continue
        eid = str(eu.get("id") or "").strip()
        arrow = by_id.get(eid)
        if not arrow or arrow.get("isDeleted") or arrow.get("type") != "arrow":
            problems.append(f"update_edges[{idx}]: unknown edge id {eid!r}")
            continue
        if any(k in eu for k in ("from", "source", "to", "target")):
            old_sb = arrow.get("startBinding")
            old_eb = arrow.get("endBinding")
            old_src_id = (
                old_sb.get("elementId")
                if isinstance(old_sb, dict) and isinstance(old_sb.get("elementId"), str)
                else None
            )
            old_dst_id = (
                old_eb.get("elementId")
                if isinstance(old_eb, dict) and isinstance(old_eb.get("elementId"), str)
                else None
            )
            new_src_id = str(eu.get("from") or eu.get("source") or old_src_id or "").strip()
            new_dst_id = str(eu.get("to") or eu.get("target") or old_dst_id or "").strip()
            src = by_id.get(new_src_id)
            dst = by_id.get(new_dst_id)
            if not src or src.get("isDeleted"):
                problems.append(f"update_edges[{idx}]: unknown 'from' node id {new_src_id!r}")
                continue
            if not dst or dst.get("isDeleted"):
                problems.append(f"update_edges[{idx}]: unknown 'to' node id {new_dst_id!r}")
                continue
            if old_src_id and old_src_id != new_src_id and old_src_id in by_id:
                _remove_binding_ref(by_id[old_src_id], eid)
                _bump_version(by_id[old_src_id])
            if old_dst_id and old_dst_id != new_dst_id and old_dst_id in by_id:
                _remove_binding_ref(by_id[old_dst_id], eid)
                _bump_version(by_id[old_dst_id])
            sx, sy, aw, ah, pts = _route_arrow_geometry(src, dst)
            arrow["x"], arrow["y"], arrow["width"], arrow["height"], arrow["points"] = sx, sy, aw, ah, pts
            arrow["startBinding"] = {"elementId": src["id"], "focus": 0, "gap": 5}
            arrow["endBinding"] = {"elementId": dst["id"], "focus": 0, "gap": 5}
            _ensure_binding_ref(src, eid, "arrow")
            _ensure_binding_ref(dst, eid, "arrow")
            _bump_version(src)
            _bump_version(dst)
        if any(k in eu for k in ("strokeColor", "stroke_color", "stroke", "color")):
            _, st = _resolve_colors(
                eu.get("color"),
                None,
                eu.get("strokeColor") or eu.get("stroke_color") or eu.get("stroke"),
                default_stroke=str(arrow.get("strokeColor") or "#334155"),
            )
            arrow["strokeColor"] = st
        ss = eu.get("strokeStyle") or eu.get("stroke_style")
        if ss in VALID_STROKE_STYLES:
            arrow["strokeStyle"] = ss
        if "startArrowhead" in eu or "start_arrowhead" in eu:
            sh = eu.get("startArrowhead") if "startArrowhead" in eu else eu.get("start_arrowhead")
            if sh in VALID_ARROWHEADS:
                arrow["startArrowhead"] = sh
        if "endArrowhead" in eu or "end_arrowhead" in eu:
            eh = eu.get("endArrowhead") if "endArrowhead" in eu else eu.get("end_arrowhead")
            if eh in VALID_ARROWHEADS:
                arrow["endArrowhead"] = eh
        if "label" in eu:
            txt = str(eu["label"] or "").strip()[:400]
            bound_txt = None
            for b in arrow.get("boundElements") or []:
                if isinstance(b, dict) and b.get("type") == "text":
                    cand = by_id.get(str(b.get("id") or ""))
                    if cand and not cand.get("isDeleted"):
                        bound_txt = cand
                        break
            if bound_txt:
                bound_txt["text"] = txt
                bound_txt["originalText"] = txt
                _bump_version(bound_txt)
            elif txt:
                pts = arrow.get("points") or [[0.0, 0.0], [100.0, 0.0]]
                tid = _clean_id(f"{eid}_label", "etxt", used_ids)
                txt_el = _make_bound_text(
                    text_id=tid,
                    container_id=eid,
                    text=txt,
                    cx=float(arrow["x"]) + float(pts[-1][0]) / 2.0,
                    cy=float(arrow["y"]) + float(pts[-1][1]) / 2.0,
                    font_size=14.0,
                    stroke_color=str(arrow.get("strokeColor") or "#334155"),
                )
                _ensure_binding_ref(arrow, tid, "text")
                _put_element(txt_el)
        _bump_version(arrow)


def _add_edges(
    add_edges: list[dict[str, Any]] | None,
    by_id: dict[str, dict[str, Any]],
    used_ids: set[str],
    problems: list[str],
    _put_element,
) -> None:
    for idx, e in enumerate(add_edges or []):
        if not isinstance(e, dict):
            problems.append(f"add_edges[{idx}]: expected an object")
            continue
        src_id = str(e.get("from") or e.get("source") or "").strip()
        dst_id = str(e.get("to") or e.get("target") or "").strip()
        src = by_id.get(src_id)
        dst = by_id.get(dst_id)
        if not src or src.get("isDeleted"):
            problems.append(f"add_edges[{idx}]: unknown 'from' node id {src_id!r}")
            continue
        if not dst or dst.get("isDeleted"):
            problems.append(f"add_edges[{idx}]: unknown 'to' node id {dst_id!r}")
            continue
        raw_eid = e.get("id")
        if isinstance(raw_eid, str) and raw_eid.strip():
            cand = raw_eid.strip()
            if not _SAFE_ID_RE.fullmatch(cand):
                problems.append(f"add_edges[{idx}]: invalid edge id {cand!r}")
                continue
            if cand in by_id and not by_id[cand].get("isDeleted"):
                problems.append(f"add_edges[{idx}]: edge id {cand!r} already exists")
                continue
            eid = cand
            used_ids.add(eid)
        else:
            eid = _clean_id(None, "edge", used_ids)
        sx, sy, aw, ah, pts = _route_arrow_geometry(src, dst)
        _, st = _resolve_colors(
            e.get("color"), None, e.get("strokeColor") or e.get("stroke"), default_stroke="#334155"
        )
        stroke_style = str(e.get("strokeStyle") or "solid").strip().lower()
        arrow = _base_element(
            el_id=eid,
            el_type="arrow",
            x=sx,
            y=sy,
            width=aw,
            height=ah,
            stroke_color=st,
            background_color="transparent",
            stroke_style=stroke_style,
            roundness={"type": 2},
        )
        arrow.update(
            {
                "points": pts,
                "lastCommittedPoint": None,
                "startBinding": {"elementId": src["id"], "focus": 0, "gap": 5},
                "endBinding": {"elementId": dst["id"], "focus": 0, "gap": 5},
                "startArrowhead": e.get("startArrowhead")
                if e.get("startArrowhead") in VALID_ARROWHEADS
                else None,
                "endArrowhead": e.get("endArrowhead")
                if e.get("endArrowhead") in VALID_ARROWHEADS
                else "arrow",
            }
        )
        _ensure_binding_ref(src, eid, "arrow")
        _ensure_binding_ref(dst, eid, "arrow")
        _bump_version(src)
        _bump_version(dst)
        _put_element(arrow)
        elabel = str(e.get("label") or "").strip()[:400]
        if elabel:
            tid = _clean_id(f"{eid}_label", "etxt", used_ids)
            txt_el = _make_bound_text(
                text_id=tid,
                container_id=eid,
                text=elabel,
                cx=sx + pts[-1][0] / 2.0,
                cy=sy + pts[-1][1] / 2.0,
                font_size=14.0,
                stroke_color=st,
            )
            _ensure_binding_ref(arrow, tid, "text")
            _put_element(txt_el)

    if problems:
        raise DiagramProblems(problems)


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
