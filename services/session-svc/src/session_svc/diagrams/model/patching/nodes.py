from __future__ import annotations

from typing import Any

from session_svc.diagrams.model.limits import MAX_TEXT_LEN, VALID_FILL_STYLES, VALID_STROKE_STYLES
from session_svc.diagrams.model.patching.arrows import _bump_version
from session_svc.diagrams.model.sanitizing import _ensure_binding_ref
from session_svc.diagrams.model.shapes import _clean_id, _estimate_text_box, _make_bound_text
from session_svc.diagrams.model.styling import _num, _resolve_colors


def _relabel_node(
    by_id: dict[str, dict[str, Any]],
    used_ids: set[str],
    target,
    moved_ids: set[str],
    nid,
    _put_element,
    new_label,
) -> None:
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
    _relabel_node(by_id, used_ids, target, moved_ids, nid, _put_element, new_label)
    _bump_version(target)
