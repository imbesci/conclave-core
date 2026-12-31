from __future__ import annotations

import re
from typing import Any

from session_svc.diagrams.model.limits import DEFAULT_FONT_FAMILY, VALID_FILL_STYLES, VALID_STROKE_STYLES
from session_svc.diagrams.model.styling import _stable_int


def _clean_id(raw: Any, fallback_prefix: str, used: set[str]) -> str:
    if isinstance(raw, str):
        cand = re.sub(r"[^A-Za-z0-9_.:-]", "_", raw.strip())[:72]
        if cand and cand not in used:
            used.add(cand)
            return cand
    i = 1
    while True:
        cand = f"{fallback_prefix}_{i}"
        if cand not in used:
            used.add(cand)
            return cand
        i += 1


def _estimate_text_box(text: str, font_size: float = 18.0) -> tuple[float, float]:
    lines = text.splitlines() or [""]
    max_chars = max((len(line) for line in lines), default=1)
    char_w = font_size * 0.58
    line_h = font_size * 1.32
    w = max(40.0, min(640.0, max_chars * char_w + 14.0))
    h = max(line_h, len(lines) * line_h + 6.0)
    return round(w, 1), round(h, 1)


def _auto_shape_size(shape_type: str, label: str, font_size: float) -> tuple[float, float]:
    if shape_type == "text":
        return _estimate_text_box(label, font_size)
    tw, th = _estimate_text_box(label, font_size)
    if shape_type == "diamond":
        return round(max(150.0, tw * 1.45 + 36.0), 1), round(max(100.0, th * 1.65 + 36.0), 1)
    if shape_type == "ellipse":
        return round(max(160.0, tw * 1.25 + 36.0), 1), round(max(78.0, th * 1.35 + 28.0), 1)
    if shape_type == "frame":
        return round(max(360.0, tw + 120.0), 1), round(max(240.0, th + 120.0), 1)
    return round(max(176.0, tw + 40.0), 1), round(max(72.0, th + 32.0), 1)


def _base_element(
    *,
    el_id: str,
    el_type: str,
    x: float,
    y: float,
    width: float,
    height: float,
    stroke_color: str = "#1e293b",
    background_color: str = "transparent",
    fill_style: str = "solid",
    stroke_width: float = 2.0,
    stroke_style: str = "solid",
    roughness: int = 1,
    opacity: int = 100,
    roundness: dict[str, Any] | None = None,
    group_ids: list[str] | None = None,
    frame_id: str | None = None,
    bound_elements: list[dict[str, str]] | None = None,
    version: int = 1,
    version_nonce: int | None = None,
    index: str | None = None,
) -> dict[str, Any]:
    el: dict[str, Any] = {
        "id": el_id,
        "type": el_type,
        "x": round(x, 2),
        "y": round(y, 2),
        "width": round(width, 2),
        "height": round(height, 2),
        "angle": 0,
        "strokeColor": stroke_color,
        "backgroundColor": background_color,
        "fillStyle": fill_style if fill_style in VALID_FILL_STYLES else "solid",
        "strokeWidth": stroke_width,
        "strokeStyle": stroke_style if stroke_style in VALID_STROKE_STYLES else "solid",
        "roughness": roughness,
        "opacity": opacity,
        "groupIds": list(group_ids or []),
        "frameId": frame_id,
        "roundness": roundness,
        "seed": _stable_int(el_id, "seed"),
        "version": max(1, int(version)),
        "versionNonce": version_nonce if version_nonce is not None else _stable_int(el_id, f"v{version}"),
        "isDeleted": False,
        "boundElements": list(bound_elements or []),
        "updated": 1,
        "link": None,
        "locked": False,
    }
    if index is not None:
        el["index"] = index
    return el


def _make_bound_text(
    *,
    text_id: str,
    container_id: str,
    text: str,
    cx: float,
    cy: float,
    font_size: float = 18.0,
    font_family: int = DEFAULT_FONT_FAMILY,
    stroke_color: str = "#1e293b",
    frame_id: str | None = None,
    version: int = 1,
) -> dict[str, Any]:
    tw, th = _estimate_text_box(text, font_size)
    el = _base_element(
        el_id=text_id,
        el_type="text",
        x=cx - tw / 2.0,
        y=cy - th / 2.0,
        width=tw,
        height=th,
        stroke_color=stroke_color,
        background_color="transparent",
        stroke_width=1.0,
        frame_id=frame_id,
        version=version,
    )
    el.update(
        {
            "text": text,
            "fontSize": font_size,
            "fontFamily": font_family,
            "textAlign": "center",
            "verticalAlign": "middle",
            "containerId": container_id,
            "originalText": text,
            "autoResize": True,
            "lineHeight": 1.25,
        }
    )
    return el
