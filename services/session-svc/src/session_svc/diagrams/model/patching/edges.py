from __future__ import annotations

from typing import Any

from session_svc.diagrams.model.arrows import _route_arrow_geometry
from session_svc.diagrams.model.limits import (
    _SAFE_ID_RE,
    _UPDATE_EDGE_ALLOWED_KEYS,
    VALID_ARROWHEADS,
    VALID_STROKE_STYLES,
    DiagramProblems,
)
from session_svc.diagrams.model.patching.arrows import _bump_version
from session_svc.diagrams.model.sanitizing import _ensure_binding_ref, _remove_binding_ref
from session_svc.diagrams.model.shapes import _base_element, _clean_id, _make_bound_text
from session_svc.diagrams.model.styling import _resolve_colors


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
