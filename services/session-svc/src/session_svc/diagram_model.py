"""Excalidraw v2 diagram model: semantic DSL compiler, auto-layout, strict allow-list sanitization, LWW merge, and templates.

Agents author diagrams using concise semantic primitives (`nodes`, `edges`, `frames`, optional `layout`) or raw
Excalidraw elements. This module compiles them into valid Excalidraw v2 scene JSON with valid fractional indices,
bound text labels, magnetically attached arrows (`startBinding`/`endBinding` + `boundElements`), clean typography,
and zero overlaps. Human edits made directly in Excalidraw (including freedraw strokes, custom curves, and styles)
are preserved safely through strict allow-listed fields and Excalidraw-identical LWW reconciliation.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections import defaultdict, deque
from copy import deepcopy
from typing import Any

from fastapi import HTTPException

MAX_ELEMENTS = 2000
MAX_LIVE_TOMBSTONES = 500
MAX_NODES_PER_OP = 250
MAX_EDGES_PER_OP = 400
MAX_TEXT_LEN = 8000
MAX_TITLE_LEN = 160
MAX_DESC_LEN = 1000
MAX_FREEDRAW_POINTS = 10_000
MAX_PAYLOAD_BYTES = 2_000_000
MAX_VERSION_JUMP_EXISTING = 200
MAX_VERSION_NEW = 10_000

VALID_NODE_TYPES = frozenset({"rectangle", "ellipse", "diamond", "text", "frame"})
VALID_ELEMENT_TYPES = frozenset(
    {"rectangle", "ellipse", "diamond", "text", "arrow", "line", "freedraw", "frame"}
)
VALID_FILL_STYLES = frozenset({"solid", "hachure", "cross-hatch"})
VALID_STROKE_STYLES = frozenset({"solid", "dashed", "dotted"})
VALID_ARROWHEADS = frozenset({None, "arrow", "bar", "dot", "triangle", "diamond", "crowfoot_one", "crowfoot_many"})
VALID_LAYOUTS = frozenset({"lr", "tb", "grid", "none"})
VALID_TEXT_ALIGNS = frozenset({"left", "center", "right"})
VALID_VERTICAL_ALIGNS = frozenset({"top", "middle", "bottom"})

# Cohesive light-friendly semantic palette (background, stroke) for clean agent diagrams.
COLOR_PALETTE: dict[str, tuple[str, str]] = {
    "blue": ("#dbeafe", "#1d4ed8"),
    "sky": ("#e0f2fe", "#0369a1"),
    "indigo": ("#e0e7ff", "#4338ca"),
    "purple": ("#f3e8ff", "#7e22ce"),
    "green": ("#dcfce7", "#15803d"),
    "emerald": ("#d1fae5", "#047857"),
    "teal": ("#ccfbf1", "#0f766e"),
    "amber": ("#fef3c7", "#b45309"),
    "yellow": ("#fef9c3", "#a16207"),
    "orange": ("#ffedd5", "#c2410c"),
    "red": ("#fee2e2", "#b91c1c"),
    "rose": ("#ffe4e6", "#be123c"),
    "pink": ("#fce7f3", "#be185d"),
    "slate": ("#f1f5f9", "#334155"),
    "gray": ("#f3f4f6", "#374151"),
    "neutral": ("#f5f5f5", "#262626"),
    "white": ("#ffffff", "#1e293b"),
    "transparent": ("transparent", "#1e293b"),
}

_HEX_COLOR_RE = re.compile(r"^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,80}$")
_SAFE_INDEX_RE = re.compile(r"^[A-Za-z0-9]{1,64}$")
_SAFE_REL_LINK_RE = re.compile(r"^/[A-Za-z0-9._~/?#=&%-]{0,512}$")

# Base-62 digits matching `fractional-indexing` (used by Excalidraw's `syncInvalidIndices`).
_B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

# Font family IDs in Excalidraw: 5 = Excalifont (hand-drawn), 6 = Nunito, 7 = Lilita, 8 = Comic Shanns, 1 = Virgil, 2 = Helvetica, 3 = Cascadia
DEFAULT_FONT_FAMILY = 5
FONT_FAMILIES: dict[str, int] = {
    "hand": 5,
    "excalifont": 5,
    "virgil": 1,
    "sans": 2,
    "helvetica": 2,
    "normal": 6,
    "nunito": 6,
    "code": 3,
    "mono": 3,
    "cascadia": 3,
}

_UPDATE_EDGE_ALLOWED_KEYS = frozenset(
    {
        "id",
        "from",
        "source",
        "to",
        "target",
        "label",
        "color",
        "strokeColor",
        "stroke_color",
        "stroke",
        "strokeStyle",
        "stroke_style",
        "strokeWidth",
        "stroke_width",
        "startArrowhead",
        "start_arrowhead",
        "endArrowhead",
        "end_arrowhead",
    }
)


class DiagramProblems(ValueError):
    """Structured validation errors returned as HTTP 422 so agents can self-correct."""

    def __init__(self, problems: list[str]) -> None:
        self.problems = problems
        super().__init__("; ".join(problems))


def fractional_index(seq: int) -> str:
    """Return a strictly ordered, Excalidraw-valid `fractional-indexing` key for ``seq >= 0`` (fixes M7).

    In `fractional-indexing`, keys starting with ``'b'`` have 2 base-62 integer digits (0..3843) and sort
    strictly lexicographically (`b00` < `b01` < ... < `bzz`), covering up to 3,844 elements cleanly.
    """
    n = max(0, int(seq))
    if n < 62:
        return "a" + _B62[n]
    n2 = n - 62
    if n2 < 62 * 62:
        hi, lo = divmod(n2, 62)
        return "b" + _B62[hi] + _B62[lo]
    n3 = n2 - 62 * 62
    d0, rem = divmod(n3, 62 * 62)
    d1, d2 = divmod(rem, 62)
    return "c" + _B62[d0 % 62] + _B62[d1] + _B62[d2]


def assign_missing_indices(elements: list[dict[str, Any]]) -> None:
    """Ensure every element has a valid, strictly increasing Excalidraw fractional index while preserving z-order (M7, N5)."""
    # Preserve existing z-order: elements that already carry valid fractional indices keep their relative index order
    # even if live ops appended them out of array order (e.g., after a human "Send to back").
    def _sort_key(pair: tuple[int, dict[str, Any]]) -> tuple[int, str, int]:
        pos, el = pair
        idx = el.get("index")
        if isinstance(idx, str) and _SAFE_INDEX_RE.fullmatch(idx):
            return (0, idx, pos)
        return (1, "", pos)

    ordered = [el for _, el in sorted(enumerate(elements), key=_sort_key)]
    elements[:] = ordered

    prev: str | None = None
    all_good = True
    for el in elements:
        idx = el.get("index")
        if not isinstance(idx, str) or not _SAFE_INDEX_RE.fullmatch(idx) or (prev is not None and idx <= prev):
            all_good = False
            break
        prev = idx
    if all_good:
        return
    for i, el in enumerate(elements):
        el["index"] = fractional_index(i)


def validate_diagram_payload(*values: Any, max_depth: int = 32, max_bytes: int = MAX_PAYLOAD_BYTES) -> None:
    """Validate diagram payloads bounded by byte budget & depth (fixes H5 — supports 2,000 elements & long strokes)."""
    total_str_bytes = 0
    stack: list[tuple[Any, int]] = [(v, 0) for v in values if v is not None]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            raise HTTPException(400, f"request payload exceeds maximum nesting depth ({max_depth})")
        if isinstance(cur, str):
            if "\x00" in cur:
                raise HTTPException(400, "NUL bytes are not permitted in text fields")
            try:
                encoded = cur.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise HTTPException(400, "invalid Unicode surrogate in text field") from exc
            total_str_bytes += len(encoded)
            if total_str_bytes > max_bytes:
                raise HTTPException(413, f"diagram payload exceeds {max_bytes // 1000} KB limit")
        elif isinstance(cur, float):
            if not math.isfinite(cur):
                raise HTTPException(400, "non-finite float (NaN/Infinity) is not permitted")
        elif isinstance(cur, int) and not isinstance(cur, bool):
            if cur.bit_length() > 64:
                raise HTTPException(400, "integer value out of supported 64-bit range")
        elif isinstance(cur, dict):
            nd = depth + 1
            for k, v in cur.items():
                stack.append((k, nd))
                stack.append((v, nd))
        elif isinstance(cur, (list, tuple)):
            nd = depth + 1
            # Fast-path dense numeric coordinate arrays ([x, y] pairs) without blowing up traversal overhead.
            for item in cur:
                if isinstance(item, (int, float)) and not isinstance(item, bool):
                    if isinstance(item, float) and not math.isfinite(item):
                        raise HTTPException(400, "non-finite float (NaN/Infinity) is not permitted")
                    if isinstance(item, int) and item.bit_length() > 64:
                        raise HTTPException(400, "integer value out of supported 64-bit range")
                else:
                    stack.append((item, nd))


def _stable_int(seed_text: str, salt: str = "") -> int:
    digest = hashlib.sha256(f"{seed_text}:{salt}".encode()).digest()
    val = int.from_bytes(digest[:4], "big") & 0x7FFFFFFF
    return val or 1


def _num(val: Any, default: float = 0.0, *, lo: float = -1e7, hi: float = 1e7, precision: int = 4) -> float:
    if isinstance(val, bool) or val is None:
        return default
    try:
        f = float(val)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(f):
        return default
    return max(lo, min(hi, round(f, precision)))


def _safe_color(val: Any, default: str) -> str:
    if not isinstance(val, str):
        return default
    s = val.strip()
    if s == "transparent" or _HEX_COLOR_RE.fullmatch(s):
        return s
    return default


def _safe_link(val: Any) -> str | None:
    """Only permit strict relative app paths with no backslashes, control chars, or protocol-relative `//` (fixes M5)."""
    if not isinstance(val, str):
        return None
    s = val.strip()
    if not s or "\\" in s or s.startswith("//"):
        return None
    if not _SAFE_REL_LINK_RE.fullmatch(s):
        return None
    return s


def _resolve_colors(
    color: Any = None,
    background: Any = None,
    stroke: Any = None,
    *,
    default_bg: str = "#ffffff",
    default_stroke: str = "#1e293b",
) -> tuple[str, str]:
    bg = default_bg
    st = default_stroke
    if isinstance(color, str) and color.strip():
        c = color.strip().lower()
        if c in COLOR_PALETTE:
            bg, st = COLOR_PALETTE[c]
        elif _HEX_COLOR_RE.fullmatch(color.strip()):
            bg = color.strip()
    if isinstance(background, str) and background.strip():
        b = background.strip().lower()
        if b in COLOR_PALETTE:
            bg = COLOR_PALETTE[b][0]
            if not stroke and not color:
                st = COLOR_PALETTE[b][1]
        elif _HEX_COLOR_RE.fullmatch(background.strip()):
            bg = background.strip()
    if isinstance(stroke, str) and stroke.strip():
        s = stroke.strip().lower()
        if s in COLOR_PALETTE:
            st = COLOR_PALETTE[s][1]
        elif _HEX_COLOR_RE.fullmatch(stroke.strip()):
            st = stroke.strip()
    return bg, st


def _resolve_font_family(val: Any) -> int:
    if isinstance(val, int) and val in (1, 2, 3, 5, 6, 7, 8, 9):
        return val
    if isinstance(val, str):
        key = val.strip().lower()
        if key in FONT_FAMILIES:
            return FONT_FAMILIES[key]
    return DEFAULT_FONT_FAMILY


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


def _border_point(shape: dict[str, Any], target_cx: float, target_cy: float, gap: float = 4.0) -> tuple[float, float]:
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


def _auto_layout_nodes(
    node_specs: list[dict[str, Any]],
    edge_specs: list[dict[str, Any]],
    sizes: dict[str, tuple[float, float]],
    layout: str,
) -> dict[str, tuple[float, float]]:
    """Deterministic layered DAG layout (LR / TB / grid) with cycle safety (fixes M13) and zero overlaps."""
    non_frames = [n for n in node_specs if n["type"] != "frame"]
    if not non_frames:
        return {}
    ids = [n["id"] for n in non_frames]
    id_set = set(ids)

    if layout == "grid":
        cols = max(1, math.ceil(math.sqrt(len(non_frames))))
        col_w = max((sizes[nid][0] for nid in ids), default=180.0) + 84.0
        row_h = max((sizes[nid][1] for nid in ids), default=80.0) + 72.0
        pos: dict[str, tuple[float, float]] = {}
        for idx, nid in enumerate(ids):
            r, c = divmod(idx, cols)
            w, _h = sizes[nid]
            pos[nid] = (round(80.0 + c * col_w + (col_w - 84.0 - w) / 2.0, 1), round(80.0 + r * row_h, 1))
        return pos

    # Topological layering via Kahn's algorithm; cycles broken deterministically via first unvisited node.
    adj: dict[str, list[str]] = defaultdict(list)
    indeg: dict[str, int] = {nid: 0 for nid in ids}
    for e in edge_specs:
        u, v = e.get("from"), e.get("to")
        if u in id_set and v in id_set and u != v:
            adj[u].append(v)
            indeg[v] += 1

    layer: dict[str, int] = {}
    q: deque[str] = deque(nid for nid in ids if indeg[nid] == 0)
    if not q:
        q.append(ids[0])
    for nid in q:
        layer[nid] = 0
    visited_set: set[str] = set()
    while len(visited_set) < len(ids):
        if not q:
            rem = next(nid for nid in ids if nid not in visited_set)
            layer.setdefault(rem, 0)
            q.append(rem)
        u = q.popleft()
        if u in visited_set:
            continue
        visited_set.add(u)
        for v in adj[u]:
            if v not in visited_set:
                layer[v] = max(layer.get(v, 0), layer.get(u, 0) + 1)
                indeg[v] -= 1
                if indeg[v] <= 0:
                    q.append(v)

    by_layer: dict[int, list[str]] = defaultdict(list)
    frame_of = {n["id"]: str(n.get("frameId") or "") for n in non_frames}
    order_of = {nid: idx for idx, nid in enumerate(ids)}
    for nid in ids:
        by_layer[layer.get(nid, 0)].append(nid)
    for layer_nodes in by_layer.values():
        layer_nodes.sort(key=lambda nid: (frame_of[nid], order_of[nid]))

    gap_primary = 128.0
    gap_secondary = 64.0
    pos = {}
    if layout == "tb":
        y_cursor = 80.0
        for l_idx in sorted(by_layer):
            row = by_layer[l_idx]
            row_h = max(sizes[nid][1] for nid in row)
            total_w = sum(sizes[nid][0] for nid in row) + gap_secondary * max(0, len(row) - 1)
            x_cursor = max(80.0, 560.0 - total_w / 2.0)
            for nid in row:
                w, h = sizes[nid]
                pos[nid] = (round(x_cursor, 1), round(y_cursor + (row_h - h) / 2.0, 1))
                x_cursor += w + gap_secondary
            y_cursor += row_h + gap_primary
    else:  # default "lr"
        x_cursor = 80.0
        for l_idx in sorted(by_layer):
            col = by_layer[l_idx]
            col_w = max(sizes[nid][0] for nid in col)
            total_h = sum(sizes[nid][1] for nid in col) + gap_secondary * max(0, len(col) - 1)
            y_cursor = max(80.0, 320.0 - total_h / 2.0)
            for nid in col:
                w, h = sizes[nid]
                pos[nid] = (round(x_cursor + (col_w - w) / 2.0, 1), round(y_cursor, 1))
                y_cursor += h + gap_secondary
            x_cursor += col_w + gap_primary
    return pos


def _fit_frames_to_children(elements: list[dict[str, Any]], explicit_frame_boxes: set[str]) -> None:
    """Automatically size frames around their member elements when frame dimensions weren't pinned."""
    by_frame: dict[str, list[dict[str, Any]]] = defaultdict(list)
    frames: dict[str, dict[str, Any]] = {}
    for el in elements:
        if el.get("isDeleted"):
            continue
        if el.get("type") == "frame":
            frames[el["id"]] = el
        elif el.get("frameId"):
            by_frame[str(el["frameId"])].append(el)
    pad = 44.0
    for fid, frame in frames.items():
        if fid in explicit_frame_boxes:
            continue
        children = [c for c in by_frame.get(fid, []) if not c.get("containerId")]
        if not children:
            continue
        min_x = min(float(c.get("x", 0.0)) for c in children)
        min_y = min(float(c.get("y", 0.0)) for c in children)
        max_x = max(float(c.get("x", 0.0)) + float(c.get("width", 0.0)) for c in children)
        max_y = max(float(c.get("y", 0.0)) + float(c.get("height", 0.0)) for c in children)
        frame["x"] = round(min_x - pad, 1)
        frame["y"] = round(min_y - pad - 14.0, 1)
        frame["width"] = round(max(240.0, (max_x - min_x) + pad * 2), 1)
        frame["height"] = round(max(160.0, (max_y - min_y) + pad * 2 + 14.0), 1)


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
        "versionNonce": int(_num(raw.get("versionNonce"), float(_stable_int(el_id, "vn")), lo=0.0, hi=2_147_483_647.0)),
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
                "verticalAlign": raw["verticalAlign"] if raw.get("verticalAlign") in VALID_VERTICAL_ALIGNS else "top",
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
                # Keep pressures strictly aligned to points length (fixes L3).
                el["pressures"] = [_num(v, 0.5, lo=0.0, hi=1.0) for v in pres[: len(el["points"])]]
            else:
                el["pressures"] = []
            el["simulatePressure"] = bool(raw.get("simulatePressure", True))
        if el_type in ("arrow", "line"):
            el["lastCommittedPoint"] = None
            el["startBinding"] = _sanitize_binding(raw.get("startBinding"))
            el["endBinding"] = _sanitize_binding(raw.get("endBinding"))
            el["startArrowhead"] = raw.get("startArrowhead") if raw.get("startArrowhead") in VALID_ARROWHEADS else None
            default_end = "arrow" if el_type == "arrow" else None
            el["endArrowhead"] = raw.get("endArrowhead") if raw.get("endArrowhead") in VALID_ARROWHEADS else default_end
            if el_type == "arrow" and isinstance(raw.get("elbowed"), bool):
                el["elbowed"] = raw["elbowed"]
            if el_type == "line" and isinstance(raw.get("polygon"), bool):
                el["polygon"] = raw["polygon"]
    return el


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

        label = str(n.get("label") if n.get("label") is not None else n.get("text") or "").strip()[:MAX_TEXT_LEN]
        font_size = _num(n.get("fontSize") or n.get("font_size"), 18.0 if ntype != "text" else 20.0, lo=10.0, hi=96.0)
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

    ordered_nodes = [n for n in norm_nodes if n["type"] == "frame"] + [
        n for n in norm_nodes if n["type"] != "frame"
    ]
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
                    "textAlign": str(n.get("textAlign") or "left") if n.get("textAlign") in VALID_TEXT_ALIGNS else "left",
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

    _fit_frames_to_children(elements, explicit_frame_boxes)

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


def normalize_document(
    raw_doc: dict[str, Any],
    *,
    fallback_title: str = "Untitled diagram",
    strip_deleted: bool = True,
) -> tuple[dict[str, Any], list[str]]:
    """Normalize a raw Excalidraw document or semantic spec. Returns ``(doc, warnings)`` (fixes M12, M15)."""
    if not isinstance(raw_doc, dict):
        raise DiagramProblems(["document must be a JSON object"])
    title = str(raw_doc.get("title") or fallback_title).strip()[:MAX_TITLE_LEN] or fallback_title
    description = str(raw_doc.get("description") or "").strip()[:MAX_DESC_LEN]
    nodes = raw_doc.get("nodes")
    edges = raw_doc.get("edges")
    raw_elements = raw_doc.get("elements")
    layout = str(raw_doc.get("layout") or "lr")
    app_state = raw_doc.get("appState") if isinstance(raw_doc.get("appState"), dict) else raw_doc.get("app_state")

    if nodes is not None or edges is not None:
        doc = compile_semantic_spec(
            title=title,
            description=description,
            nodes=nodes if isinstance(nodes, list) else [],
            edges=edges if isinstance(edges, list) else [],
            raw_elements=raw_elements if isinstance(raw_elements, list) else [],
            layout=layout,
            app_state=app_state,
        )
        return doc, []

    if raw_elements is None:
        raw_elements = []
    if not isinstance(raw_elements, list):
        raise DiagramProblems(["elements must be a list"])

    elements: list[dict[str, Any]] = []
    seen: dict[str, int] = {}
    dropped_types: dict[str, int] = defaultdict(int)
    for idx, item in enumerate(raw_elements):
        san = sanitize_raw_element(item, idx=idx)
        if san is None:
            if isinstance(item, dict) and item.get("type"):
                dropped_types[str(item.get("type"))[:32]] += 1
            continue
        eid = san["id"]
        if eid in seen:
            prev = elements[seen[eid]]
            if _wins_over(san, prev):
                elements[seen[eid]] = san
        else:
            seen[eid] = len(elements)
            elements.append(san)

    if strip_deleted:
        elements = [e for e in elements if not e.get("isDeleted")]
    if len(elements) > MAX_ELEMENTS:
        raise DiagramProblems([f"diagram has {len(elements)} active elements (limit {MAX_ELEMENTS})"])

    assign_missing_indices(elements)
    warnings: list[str] = []
    if dropped_types:
        summary = ", ".join(f"{cnt} {typ}" for typ, cnt in sorted(dropped_types.items()))
        warnings.append(f"Dropped unsupported element types: {summary}")
    return (
        {
            "type": "excalidraw",
            "version": 2,
            "source": "conclave",
            "title": title,
            "description": description,
            "elements": elements,
            "appState": sanitize_app_state(app_state),
        },
        warnings,
    )


def reconcile_elements_with_sync(
    base: list[dict[str, Any]],
    incoming: list[dict[str, Any]],
    *,
    clamp_version_jumps: bool = True,
    in_place: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Deterministic Excalidraw-identical LWW reconciliation returning ``(merged, changed, sync_back)`` (M8, L2, M12, H2, N3, N6).

    - Higher `version` wins; equal `version` keeps LOWER `versionNonce` (matches Excalidraw 0.18.1).
    - Clamps hostile version poisoning jumps (L2) and returns clamped/diverged elements in `sync_back` so sender converges (N3).
    - Ignores tombstones for elements that do not exist in `base` so post-save tombstones never dirty live state (N6).
    - Bounds tombstone retention so live edits never exhaust MAX_ELEMENTS (M12).
    """
    merged: list[dict[str, Any]] = base if in_place else [deepcopy(e) for e in base]
    index_by_id: dict[str, int] = {e["id"]: i for i, e in enumerate(merged) if isinstance(e, dict) and e.get("id")}
    active_count = sum(1 for e in merged if not e.get("isDeleted"))
    tombstone_count = len(merged) - active_count
    changed: list[dict[str, Any]] = []
    sync_back: list[dict[str, Any]] = []

    for raw_idx, raw in enumerate(incoming):
        el = sanitize_raw_element(raw, idx=raw_idx)
        if el is None:
            continue
        orig_version = el["version"]
        eid = el["id"]
        if eid not in index_by_id:
            # N6: Ignore tombstones for elements that don't exist on the server.
            if el.get("isDeleted"):
                continue
            clamped = False
            if clamp_version_jumps and el["version"] > MAX_VERSION_NEW:
                el["version"] = MAX_VERSION_NEW
                clamped = True
            if active_count >= MAX_ELEMENTS:
                continue
            active_count += 1
            index_by_id[eid] = len(merged)
            merged.append(el)
            changed.append(el)
            if clamped or el["version"] != orig_version:
                sync_back.append(el)
        else:
            pos = index_by_id[eid]
            cur = merged[pos]
            cur_v = int(cur.get("version", 1))
            clamped = False
            if clamp_version_jumps and el["version"] > cur_v + MAX_VERSION_JUMP_EXISTING:
                el["version"] = cur_v + MAX_VERSION_JUMP_EXISTING
                clamped = True
            if _wins_over(el, cur):
                was_del = bool(cur.get("isDeleted"))
                now_del = bool(el.get("isDeleted"))
                if was_del and not now_del:
                    if active_count >= MAX_ELEMENTS:
                        continue
                    tombstone_count = max(0, tombstone_count - 1)
                    active_count += 1
                elif not was_del and now_del:
                    active_count = max(0, active_count - 1)
                    tombstone_count += 1
                merged[pos] = el
                changed.append(el)
                if clamped or el["version"] != orig_version:
                    sync_back.append(el)
            elif (orig_version, int(el.get("versionNonce", 0))) != (cur_v, int(cur.get("versionNonce", 0))):
                # N3: Sender had a stale or clamped losing version — send back the authoritative winner so sender converges.
                sync_back.append(cur)

    # Trim oldest tombstones if live tombstones grow past cap.
    if tombstone_count > MAX_LIVE_TOMBSTONES:
        excess = tombstone_count - MAX_LIVE_TOMBSTONES
        kept: list[dict[str, Any]] = []
        for e in merged:
            if excess > 0 and e.get("isDeleted"):
                excess -= 1
                continue
            kept.append(e)
        merged = kept

    return merged, changed, sync_back


def reconcile_elements(
    base: list[dict[str, Any]],
    incoming: list[dict[str, Any]],
    *,
    clamp_version_jumps: bool = True,
    in_place: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Backwards-compatible wrapper returning ``(merged_elements, changed_elements)``."""
    merged, changed, _ = reconcile_elements_with_sync(
        base, incoming, clamp_version_jumps=clamp_version_jumps, in_place=in_place
    )
    return merged, changed


def _bump_version(el: dict[str, Any]) -> None:
    el["version"] = int(el.get("version", 1)) + 1
    el["versionNonce"] = _stable_int(el["id"], f"bump-{el['version']}-{el.get('x')}-{el.get('y')}-{el.get('text', '')}")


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

    # 1. Remove specified elements (and bound text labels / orphaned arrows) safely.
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
            s_eid = sb.get("elementId") if isinstance(sb, dict) and isinstance(sb.get("elementId"), str) else None
            e_eid = eb.get("elementId") if isinstance(eb, dict) and isinstance(eb.get("elementId"), str) else None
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

    # 2. Update existing nodes in place (strictly rejecting arrows/lines/freedraw).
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
        if any(k in upd for k in ("color", "backgroundColor", "background_color", "fill", "strokeColor", "stroke_color", "stroke")):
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
                            float(target["x"]) + float(target["width"]) / 2.0 - float(cand.get("width", 40.0)) / 2.0, 2
                        )
                        cand["y"] = round(
                            float(target["y"]) + float(target["height"]) / 2.0 - float(cand.get("height", 20.0)) / 2.0, 2
                        )
                        _bump_version(cand)
        _bump_version(target)

    # 3. Add new nodes (validate frameId and place frame children inside or refit frame).
    active_boxes = [e for e in elements if not e.get("isDeleted") and not e.get("containerId") and e.get("type") != "arrow"]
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
                problems.append(f"add_nodes[{idx}]: node id {nid!r} already exists (use update_nodes to modify it)")
                continue
            used_ids.add(nid)
        else:
            nid = _clean_id(None, "node", used_ids)

        if ntype == "frame":
            pending_new_frames.add(nid)

        label = str(n.get("label") if n.get("label") is not None else n.get("text") or "").strip()[:MAX_TEXT_LEN]
        font_size = _num(n.get("fontSize") or n.get("font_size"), 18.0, lo=10.0, hi=96.0)
        auto_w, auto_h = _auto_shape_size(ntype, label or nid, font_size)
        w = _num(n.get("width"), auto_w, lo=24.0, hi=4000.0) if n.get("width") is not None else auto_w
        h = _num(n.get("height"), auto_h, lo=20.0, hi=4000.0) if n.get("height") is not None else auto_h
        fid = str(n.get("frameId") or n.get("frame_id") or "").strip() or None

        # Place new frame children neatly beside existing children inside that frame if x/y omitted.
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

    # Emit new frames before non-frames.
    for item in [x for x in added_nodes_norm if x["type"] == "frame"] + [x for x in added_nodes_norm if x["type"] != "frame"]:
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

    # Refit any touched frames so newly added or moved children are never clipped by Excalidraw (fixes M14).
    if touched_frames:
        untouched = {el["id"] for el in elements if el.get("type") == "frame" and el["id"] not in touched_frames}
        _fit_frames_to_children(elements, untouched)
        for fid in touched_frames:
            if fid in by_id:
                _bump_version(by_id[fid])

    # 4. Update existing edges (supports reconnecting `from`/`to` and rejects unknown keys — fixes M14).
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
            old_src_id = old_sb.get("elementId") if isinstance(old_sb, dict) and isinstance(old_sb.get("elementId"), str) else None
            old_dst_id = old_eb.get("elementId") if isinstance(old_eb, dict) and isinstance(old_eb.get("elementId"), str) else None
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

    # 5. Add new edges.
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
        _, st = _resolve_colors(e.get("color"), None, e.get("strokeColor") or e.get("stroke"), default_stroke="#334155")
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
                "startArrowhead": e.get("startArrowhead") if e.get("startArrowhead") in VALID_ARROWHEADS else None,
                "endArrowhead": e.get("endArrowhead") if e.get("endArrowhead") in VALID_ARROWHEADS else "arrow",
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

    if moved_ids:
        _recompute_bound_arrows(elements, moved_ids)

    # Strip tombstones before persisting the new version so deleted elements don't accumulate toward MAX_ELEMENTS (M12).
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


def summarize_semantic(doc: dict[str, Any]) -> dict[str, Any]:
    """Produce a compact, LLM-friendly semantic summary of an Excalidraw diagram."""
    elements = [e for e in (doc.get("elements") or []) if isinstance(e, dict) and not e.get("isDeleted")]
    text_by_container: dict[str, str] = {}
    for e in elements:
        if e.get("type") == "text" and e.get("containerId"):
            cid = str(e["containerId"])
            existing = text_by_container.get(cid, "")
            txt = str(e.get("text") or "").strip()
            text_by_container[cid] = f"{existing}\n{txt}".strip() if existing else txt

    frames: list[dict[str, Any]] = []
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    other_count = 0

    for e in elements:
        etype = e.get("type")
        if etype == "text" and e.get("containerId"):
            continue
        if etype == "frame":
            frames.append(
                {
                    "id": e["id"],
                    "name": e.get("name") or e["id"],
                    "x": round(float(e.get("x", 0.0)), 1),
                    "y": round(float(e.get("y", 0.0)), 1),
                    "width": round(float(e.get("width", 0.0)), 1),
                    "height": round(float(e.get("height", 0.0)), 1),
                }
            )
        elif etype in ("rectangle", "ellipse", "diamond", "text"):
            label = str(e.get("text") or "").strip() if etype == "text" else text_by_container.get(e["id"], "")
            entry: dict[str, Any] = {
                "id": e["id"],
                "type": etype,
                "label": label,
                "x": round(float(e.get("x", 0.0)), 1),
                "y": round(float(e.get("y", 0.0)), 1),
                "width": round(float(e.get("width", 0.0)), 1),
                "height": round(float(e.get("height", 0.0)), 1),
            }
            if e.get("backgroundColor") and e.get("backgroundColor") != "transparent":
                entry["backgroundColor"] = e["backgroundColor"]
            if e.get("strokeColor"):
                entry["strokeColor"] = e["strokeColor"]
            if e.get("frameId"):
                entry["frameId"] = e["frameId"]
            nodes.append(entry)
        elif etype == "arrow":
            sb = e.get("startBinding") or {}
            eb = e.get("endBinding") or {}
            edge: dict[str, Any] = {
                "id": e["id"],
                "from": sb.get("elementId") if isinstance(sb, dict) else None,
                "to": eb.get("elementId") if isinstance(eb, dict) else None,
            }
            lbl = text_by_container.get(e["id"], "")
            if lbl:
                edge["label"] = lbl
            edges.append(edge)
        else:
            other_count += 1

    return {
        "frames": frames,
        "nodes": nodes,
        "edges": edges,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "frame_count": len(frames),
        "other_elements_count": other_count,
        "element_count": len(elements),
    }


def build_preview(doc: dict[str, Any], *, max_items: int = 80) -> list[dict[str, Any]]:
    """Build a compact schematic preview stored in `meta.preview` so feed cards render thumbnails without `inline_content` (fixes L5)."""
    out: list[dict[str, Any]] = []
    for el in (doc.get("elements") or []):
        if not isinstance(el, dict) or el.get("isDeleted") or el.get("type") == "freedraw":
            continue
        item: dict[str, Any] = {
            "id": el["id"],
            "type": el["type"],
            "x": round(float(el.get("x", 0.0)), 1),
            "y": round(float(el.get("y", 0.0)), 1),
            "width": round(float(el.get("width", 0.0)), 1),
            "height": round(float(el.get("height", 0.0)), 1),
            "strokeColor": el.get("strokeColor", "#334155"),
            "backgroundColor": el.get("backgroundColor", "transparent"),
        }
        if el["type"] == "text":
            item["text"] = str(el.get("text") or "")[:120]
            item["fontSize"] = round(float(el.get("fontSize", 14.0)), 1)
            if el.get("containerId"):
                item["containerId"] = el["containerId"]
            if el.get("textAlign"):
                item["textAlign"] = el["textAlign"]
        elif el["type"] == "frame":
            item["name"] = str(el.get("name") or "")[:80]
        elif el["type"] in ("arrow", "line"):
            pts = el.get("points") or [[0.0, 0.0], [100.0, 0.0]]
            item["points"] = [[round(float(p[0]), 1), round(float(p[1]), 1)] for p in pts[:8]]
            if el["type"] == "arrow":
                item["endArrowhead"] = el.get("endArrowhead")
        out.append(item)
        if len(out) >= max_items:
            break
    return out


def describe_plain_text(doc: dict[str, Any]) -> str:
    """Human-readable plain text summary stored in `space_file_chunk` for full-text search and diffs."""
    sem = summarize_semantic(doc)
    lines: list[str] = []
    title = str(doc.get("title") or "Untitled diagram").strip()
    desc = str(doc.get("description") or "").strip()
    lines.append(title)
    if desc:
        lines.append(desc)

    label_by_id: dict[str, str] = {}
    if sem["frames"]:
        lines.append("")
        lines.append("Frames")
        for f in sem["frames"]:
            lines.append(f"- {f['name']} ({f['id']})")
    if sem["nodes"]:
        lines.append("")
        lines.append("Elements")
        for n in sem["nodes"]:
            lbl = n["label"] or n["id"]
            label_by_id[n["id"]] = lbl.replace("\n", " ")
            frame_note = f" [in {n['frameId']}]" if n.get("frameId") else ""
            lines.append(f"- {n['type']} ({n['id']}): {lbl.replace(chr(10), ' ')}{frame_note}")
    if sem["edges"]:
        lines.append("")
        lines.append("Connections")
        for e in sem["edges"]:
            src = label_by_id.get(str(e.get("from") or ""), str(e.get("from") or "?"))
            dst = label_by_id.get(str(e.get("to") or ""), str(e.get("to") or "?"))
            lbl = f" [{e['label']}]" if e.get("label") else ""
            lines.append(f"- {src} -> {dst}{lbl}")
    return "\n".join(lines).strip()


def dlp_scan_corpus(
    *,
    raw_input: Any = None,
    canonical_doc: dict[str, Any] | None = None,
    elements: list[dict[str, Any]] | None = None,
    extra: tuple[str, ...] = (),
) -> list[str]:
    """Build a comprehensive DLP scan corpus covering raw input, tombstones, canonical JSON, and split text (fixes H1)."""
    out: list[str] = [s for s in extra if s]
    el_texts: list[str] = []

    def _collect_strings(obj: Any, *, include_text_concat: bool = False) -> None:
        stack = [obj]
        while stack:
            cur = stack.pop()
            if isinstance(cur, str):
                if cur.strip():
                    out.append(cur)
            elif isinstance(cur, dict):
                if include_text_concat:
                    for k in ("text", "originalText", "name"):
                        v = cur.get(k)
                        if isinstance(v, str) and v:
                            el_texts.append(v)
                stack.extend(cur.values())
            elif isinstance(cur, list):
                stack.extend(cur)

    if raw_input is not None:
        _collect_strings(raw_input)
    if canonical_doc is not None:
        _collect_strings(canonical_doc, include_text_concat=True)
        out.append(json.dumps(canonical_doc, ensure_ascii=False, separators=(",", ":")))
    if elements is not None:
        _collect_strings(elements, include_text_concat=True)
        out.append(json.dumps(elements, ensure_ascii=False, separators=(",", ":")))
    # Catch secrets split across multiple text elements (adjacent AND non-adjacent with decoy boxes in between — H1).
    if len(el_texts) > 1:
        out.append(" ".join(el_texts))
        out.append("".join(el_texts))
        # Deduplicate short fragments and check ordered pairs so a decoy element between halves cannot evade DLP.
        short_frags: list[str] = []
        seen_frag: set[str] = set()
        for t in el_texts:
            s = t.strip()
            if s and len(s) <= 64 and s not in seen_frag:
                seen_frag.add(s)
                short_frags.append(s)
                if len(short_frags) >= 40:
                    break
        if len(short_frags) > 1:
            pairs: list[str] = []
            for i, a in enumerate(short_frags):
                for j, b in enumerate(short_frags):
                    if i != j:
                        pairs.append(a + b)
            out.append("\n".join(pairs))
    return out


# ------------------------------------------------------------------ Built-in starter templates

_TEMPLATES: list[dict[str, Any]] = [
    {
        "template_id": "blank",
        "title": "Blank canvas",
        "description": "Start from a clean whiteboard ready for live human + agent co-editing.",
        "category": "General",
        "spec": {"title": "Untitled diagram", "description": "", "nodes": [], "edges": [], "layout": "lr"},
    },
    {
        "template_id": "system-architecture",
        "title": "System Architecture",
        "description": "Layered client, gateway, services, and data-plane architecture diagram.",
        "category": "Architecture",
        "spec": {
            "title": "System Architecture",
            "description": "Client, edge API, control plane, and storage layers.",
            "layout": "lr",
            "nodes": [
                {"id": "clients", "type": "rectangle", "label": "Web & Mobile\nClients", "color": "blue"},
                {"id": "edge", "type": "rectangle", "label": "Edge API &\nAuth Gateway", "color": "indigo"},
                {"id": "core", "type": "rectangle", "label": "Core Control\nPlane", "color": "green"},
                {"id": "workers", "type": "rectangle", "label": "Async Workers &\nAgent Runtime", "color": "purple"},
                {"id": "db", "type": "ellipse", "label": "PostgreSQL\n(RLS + Audit)", "color": "amber"},
                {"id": "storage", "type": "ellipse", "label": "Object Storage\n(Artifacts)", "color": "slate"},
            ],
            "edges": [
                {"from": "clients", "to": "edge", "label": "HTTPS / WS"},
                {"from": "edge", "to": "core", "label": "Service JWT"},
                {"from": "edge", "to": "workers", "label": "Start runs"},
                {"from": "core", "to": "db", "label": "SQL + LISTEN"},
                {"from": "workers", "to": "core", "label": "Scoped tokens"},
                {"from": "workers", "to": "storage", "label": "Signed artifacts"},
            ],
        },
    },
    {
        "template_id": "decision-flow",
        "title": "Approval & Decision Flow",
        "description": "Review workflow with decision gates, escalation path, and sign-off.",
        "category": "Workflow",
        "spec": {
            "title": "Approval & Decision Flow",
            "description": "Standard review and compliance sign-off process.",
            "layout": "lr",
            "nodes": [
                {"id": "intake", "type": "ellipse", "label": "Draft Proposal", "color": "blue"},
                {"id": "review", "type": "rectangle", "label": "Desk Review &\nEvidence Check", "color": "slate"},
                {"id": "gate", "type": "diamond", "label": "Policy &\nRisk Pass?", "color": "amber"},
                {"id": "escalate", "type": "rectangle", "label": "Compliance\nSign-Off", "color": "rose"},
                {"id": "approved", "type": "ellipse", "label": "Approved &\nPublished", "color": "green"},
            ],
            "edges": [
                {"from": "intake", "to": "review", "label": "Submit"},
                {"from": "review", "to": "gate"},
                {"from": "gate", "to": "approved", "label": "Yes"},
                {"from": "gate", "to": "escalate", "label": "Exception"},
                {"from": "escalate", "to": "approved", "label": "Cleared"},
            ],
        },
    },
    {
        "template_id": "entity-structure",
        "title": "Entity & Capital Structure",
        "description": "Holding company, operating subsidiaries, and credit facility map.",
        "category": "Finance",
        "spec": {
            "title": "Entity & Capital Structure",
            "description": "Parent HoldCo, OpCo subsidiaries, and debt waterfall.",
            "layout": "tb",
            "nodes": [
                {"id": "sponsor", "type": "rectangle", "label": "Equity Sponsor /\nShareholders", "color": "slate"},
                {"id": "holdco", "type": "rectangle", "label": "TopCo / HoldCo\n(Unsecured Notes)", "color": "amber"},
                {"id": "opco_us", "type": "rectangle", "label": "US OpCo\n(Senior Secured)", "color": "blue"},
                {"id": "opco_eu", "type": "rectangle", "label": "EU OpCo\n(Guarantor)", "color": "blue"},
                {"id": "revolver", "type": "ellipse", "label": "Revolving Credit\nFacility", "color": "green"},
            ],
            "edges": [
                {"from": "sponsor", "to": "holdco", "label": "100% Equity"},
                {"from": "holdco", "to": "opco_us", "label": "100%"},
                {"from": "holdco", "to": "opco_eu", "label": "100%"},
                {"from": "opco_us", "to": "revolver", "label": "1st Lien"},
                {"from": "opco_eu", "to": "revolver", "label": "Guarantee"},
            ],
        },
    },
]


def list_templates() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for tpl in _TEMPLATES:
        spec = tpl["spec"]
        doc = compile_semantic_spec(
            title=spec["title"],
            description=spec["description"],
            nodes=spec["nodes"],
            edges=spec["edges"],
            layout=spec["layout"],
        )
        sem = summarize_semantic(doc)
        out.append(
            {
                "template_id": tpl["template_id"],
                "title": tpl["title"],
                "description": tpl["description"],
                "category": tpl["category"],
                "node_count": sem["node_count"],
                "edge_count": sem["edge_count"],
                "document": doc,
            }
        )
    return out


def get_template(template_id: str) -> dict[str, Any] | None:
    for tpl in _TEMPLATES:
        if tpl["template_id"] == template_id:
            spec = tpl["spec"]
            return {
                **tpl,
                "document": compile_semantic_spec(
                    title=spec["title"],
                    description=spec["description"],
                    nodes=spec["nodes"],
                    edges=spec["edges"],
                    layout=spec["layout"],
                ),
            }
    return None
