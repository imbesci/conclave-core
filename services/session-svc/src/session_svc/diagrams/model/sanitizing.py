from __future__ import annotations

from typing import Any

from session_svc.diagrams.model.limits import (
    _SAFE_ID_RE,
    _SAFE_INDEX_RE,
    MAX_FREEDRAW_POINTS,
    MAX_TEXT_LEN,
    VALID_ARROWHEADS,
    VALID_ELEMENT_TYPES,
    VALID_FILL_STYLES,
    VALID_STROKE_STYLES,
    VALID_TEXT_ALIGNS,
    VALID_VERTICAL_ALIGNS,
)
from session_svc.diagrams.model.styling import (
    _num,
    _resolve_font_family,
    _safe_color,
    _safe_link,
    _stable_int,
)


def _ensure_binding_ref(shape: dict[str, Any], ref_id: str, ref_type: str) -> None:
    bound = list(shape.get("boundElements") or [])
    if not any(isinstance(b, dict) and b.get("id") == ref_id for b in bound):
        bound.append({"id": ref_id, "type": ref_type})
    shape["boundElements"] = bound


def _remove_binding_ref(shape: dict[str, Any], ref_id: str) -> None:
    bound = shape.get("boundElements")
    if isinstance(bound, list):
        shape["boundElements"] = [b for b in bound if not (isinstance(b, dict) and b.get("id") == ref_id)]


def _sanitize_binding(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    eid = raw.get("elementId")
    if not isinstance(eid, str) or not _SAFE_ID_RE.fullmatch(eid.strip()):
        return None
    out: dict[str, Any] = {
        "elementId": eid.strip(),
        "focus": _num(raw.get("focus"), 0.0, lo=-10.0, hi=10.0),
        "gap": _num(raw.get("gap"), 4.0, lo=0.0, hi=200.0),
    }
    fp = raw.get("fixedPoint")
    if isinstance(fp, (list, tuple)) and len(fp) == 2:
        out["fixedPoint"] = [_num(fp[0], 0.5, lo=-2.0, hi=2.0), _num(fp[1], 0.5, lo=-2.0, hi=2.0)]
    return out


def _sanitize_roundness(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    rtype = raw.get("type")
    if not isinstance(rtype, int) or rtype not in (1, 2, 3):
        return None
    out: dict[str, Any] = {"type": rtype}
    if isinstance(raw.get("value"), (int, float)) and not isinstance(raw.get("value"), bool):
        out["value"] = _num(raw["value"], 0.0, lo=0.0, hi=500.0)
    return out


def _build_clean_element(
    raw: Any, el_type, el_id, frame_id, group_ids: list[str], bound_elements: list[dict[str, str]], index_val
) -> dict[str, Any] | None:
    el: dict[str, Any] = {
        "id": el_id,
        "type": el_type,
        "x": _num(raw.get("x"), 0.0),
        "y": _num(raw.get("y"), 0.0),
        "width": _num(raw.get("width"), 120.0 if el_type != "arrow" else 0.0),
        "height": _num(raw.get("height"), 60.0 if el_type != "arrow" else 0.0),
        "angle": _num(raw.get("angle"), 0.0, lo=-100.0, hi=100.0),
        "strokeColor": _safe_color(raw.get("strokeColor"), "#1e293b"),
        "backgroundColor": _safe_color(raw.get("backgroundColor"), "transparent"),
        "fillStyle": raw["fillStyle"] if raw.get("fillStyle") in VALID_FILL_STYLES else "solid",
        "strokeWidth": _num(raw.get("strokeWidth"), 2.0, lo=0.5, hi=32.0),
        "strokeStyle": raw["strokeStyle"] if raw.get("strokeStyle") in VALID_STROKE_STYLES else "solid",
        "roughness": int(_num(raw.get("roughness"), 1.0, lo=0.0, hi=3.0)),
        "opacity": int(_num(raw.get("opacity"), 100.0, lo=0.0, hi=100.0)),
        "groupIds": group_ids,
        "frameId": frame_id,
        "roundness": _sanitize_roundness(raw.get("roundness")),
        "seed": int(_num(raw.get("seed"), float(_stable_int(el_id, "sd")), lo=0.0, hi=2_147_483_647.0)),
        "version": max(1, int(_num(raw.get("version"), 1.0, lo=1.0, hi=2_000_000_000.0))),
        "versionNonce": int(
            _num(raw.get("versionNonce"), float(_stable_int(el_id, "vn")), lo=0.0, hi=2_147_483_647.0)
        ),
        "isDeleted": bool(raw.get("isDeleted", False)),
        "boundElements": bound_elements,
        "updated": int(_num(raw.get("updated"), 1.0, lo=0.0, hi=1e15)),
        "link": _safe_link(raw.get("link")),
        "locked": bool(raw.get("locked", False)),
    }
    if index_val is not None:
        el["index"] = index_val

    if el_type == "text":
        txt = str(raw.get("text") or "")[:MAX_TEXT_LEN]
        orig = str(raw.get("originalText") if raw.get("originalText") is not None else txt)[:MAX_TEXT_LEN]
        cid_raw = raw.get("containerId")
        cid = cid_raw.strip() if isinstance(cid_raw, str) and _SAFE_ID_RE.fullmatch(cid_raw.strip()) else None
        el.update(
            {
                "text": txt,
                "originalText": orig,
                "fontSize": _num(raw.get("fontSize"), 18.0, lo=8.0, hi=160.0),
                "fontFamily": _resolve_font_family(raw.get("fontFamily")),
                "textAlign": raw["textAlign"] if raw.get("textAlign") in VALID_TEXT_ALIGNS else "left",
                "verticalAlign": raw["verticalAlign"]
                if raw.get("verticalAlign") in VALID_VERTICAL_ALIGNS
                else "top",
                "containerId": cid,
                "autoResize": bool(raw.get("autoResize", True)),
                "lineHeight": _num(raw.get("lineHeight"), 1.25, lo=0.8, hi=3.0),
            }
        )
    elif el_type == "frame":
        name = raw.get("name")
        el["name"] = str(name)[:160] if isinstance(name, str) and name.strip() else "Group"
    elif el_type in ("arrow", "line", "freedraw"):
        limit = MAX_FREEDRAW_POINTS if el_type == "freedraw" else 2000
        pts = raw.get("points")
        clean_pts: list[list[float]] = []
        if isinstance(pts, list) and pts:
            for p in pts[:limit]:
                if isinstance(p, (list, tuple)) and len(p) >= 2:
                    clean_pts.append([_num(p[0], 0.0), _num(p[1], 0.0)])
        el["points"] = clean_pts or [[0.0, 0.0], [100.0, 0.0]]
        if el_type == "freedraw":
            pres = raw.get("pressures")
            if isinstance(pres, list):
                el["pressures"] = [_num(v, 0.5, lo=0.0, hi=1.0) for v in pres[: len(el["points"])]]
            else:
                el["pressures"] = []
            el["simulatePressure"] = bool(raw.get("simulatePressure", True))
        if el_type in ("arrow", "line"):
            el["lastCommittedPoint"] = None
            el["startBinding"] = _sanitize_binding(raw.get("startBinding"))
            el["endBinding"] = _sanitize_binding(raw.get("endBinding"))
            el["startArrowhead"] = (
                raw.get("startArrowhead") if raw.get("startArrowhead") in VALID_ARROWHEADS else None
            )
            default_end = "arrow" if el_type == "arrow" else None
            el["endArrowhead"] = (
                raw.get("endArrowhead") if raw.get("endArrowhead") in VALID_ARROWHEADS else default_end
            )
            if el_type == "arrow" and isinstance(raw.get("elbowed"), bool):
                el["elbowed"] = raw["elbowed"]
            if el_type == "line" and isinstance(raw.get("polygon"), bool):
                el["polygon"] = raw["polygon"]
    return el


def sanitize_raw_element(raw: Any, *, idx: int = 0) -> dict[str, Any] | None:
    """Strictly allow-list and sanitize an Excalidraw element (fixes H1, M5, L3 — drops unknown/customData fields)."""
    if not isinstance(raw, dict):
        return None
    el_type = str(raw.get("type") or "").strip().lower()
    if el_type not in VALID_ELEMENT_TYPES:
        return None
    raw_id = raw.get("id")
    if isinstance(raw_id, str) and _SAFE_ID_RE.fullmatch(raw_id.strip()):
        el_id = raw_id.strip()
    else:
        el_id = f"el_{idx}_{_stable_int(str(raw_id or idx), str(idx))}"

    frame_id_raw = raw.get("frameId")
    frame_id = (
        frame_id_raw.strip()
        if isinstance(frame_id_raw, str) and _SAFE_ID_RE.fullmatch(frame_id_raw.strip())
        else None
    )
    group_ids: list[str] = []
    if isinstance(raw.get("groupIds"), list):
        for g in raw["groupIds"][:20]:
            if isinstance(g, str) and _SAFE_ID_RE.fullmatch(g.strip()):
                group_ids.append(g.strip())

    bound_elements: list[dict[str, str]] = []
    if isinstance(raw.get("boundElements"), list):
        for b in raw["boundElements"][:64]:
            if (
                isinstance(b, dict)
                and isinstance(b.get("id"), str)
                and _SAFE_ID_RE.fullmatch(b["id"].strip())
                and b.get("type") in ("arrow", "text")
            ):
                bound_elements.append({"id": b["id"].strip(), "type": str(b["type"])})

    idx_raw = raw.get("index")
    index_val = idx_raw if isinstance(idx_raw, str) and _SAFE_INDEX_RE.fullmatch(idx_raw) else None

    return _build_clean_element(raw, el_type, el_id, frame_id, group_ids, bound_elements, index_val)
