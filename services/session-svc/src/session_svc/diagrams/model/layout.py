from __future__ import annotations

import math
from collections import defaultdict, deque
from typing import Any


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
    else:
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
