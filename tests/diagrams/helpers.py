"""Core unit + integration tests for collaborative Excalidraw diagrams: model, auto-layout, live sync, agent tools, IFC, DLP, and search."""

from __future__ import annotations


def _rect(eid: str, x: int = 10, y: int = 10, w: int = 80, h: int = 40, **kw) -> dict:
    return {"id": eid, "type": "rectangle", "x": x, "y": y, "width": w, "height": h, **kw}
