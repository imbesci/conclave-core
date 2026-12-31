from __future__ import annotations

import math
from typing import Any


def _border_point(
    shape: dict[str, Any], target_cx: float, target_cy: float, gap: float = 4.0
) -> tuple[float, float]:
    """Compute an anchor point on a shape's perimeter facing `(target_cx, target_cy)`."""
    x = float(shape.get("x", 0.0))
    y = float(shape.get("y", 0.0))
    w = max(1.0, float(shape.get("width", 120.0)))
    h = max(1.0, float(shape.get("height", 60.0)))
    cx = x + w / 2.0
    cy = y + h / 2.0
    dx = target_cx - cx
    dy = target_cy - cy
    if abs(dx) < 1e-6 and abs(dy) < 1e-6:
        return cx + w / 2.0 + gap, cy
    stype = shape.get("type", "rectangle")
    if stype == "ellipse":
        rx, ry = w / 2.0, h / 2.0
        scale = 1.0 / math.hypot(dx / rx, dy / ry)
        px, py = cx + dx * scale, cy + dy * scale
    elif stype == "diamond":
        rx, ry = w / 2.0, h / 2.0
        scale = 1.0 / (abs(dx) / rx + abs(dy) / ry)
        px, py = cx + dx * scale, cy + dy * scale
    else:
        rx, ry = w / 2.0, h / 2.0
        tx = rx / abs(dx) if abs(dx) > 1e-6 else float("inf")
        ty = ry / abs(dy) if abs(dy) > 1e-6 else float("inf")
        t = min(tx, ty)
        px, py = cx + dx * t, cy + dy * t
    dist = math.hypot(dx, dy)
    return round(px + (dx / dist) * gap, 2), round(py + (dy / dist) * gap, 2)


def _route_arrow_geometry(
    src: dict[str, Any],
    dst: dict[str, Any],
) -> tuple[float, float, float, float, list[list[float]]]:
    scx = float(src.get("x", 0.0)) + float(src.get("width", 120.0)) / 2.0
    scy = float(src.get("y", 0.0)) + float(src.get("height", 60.0)) / 2.0
    dcx = float(dst.get("x", 0.0)) + float(dst.get("width", 120.0)) / 2.0
    dcy = float(dst.get("y", 0.0)) + float(dst.get("height", 60.0)) / 2.0
    sx, sy = _border_point(src, dcx, dcy, gap=5.0)
    ex, ey = _border_point(dst, scx, scy, gap=5.0)
    dx = round(ex - sx, 2)
    dy = round(ey - sy, 2)
    return sx, sy, abs(dx) or 1.0, abs(dy) or 1.0, [[0.0, 0.0], [dx, dy]]
