"""Real-time multiplayer presence and pub/sub broker for collaborative Excalidraw diagrams.

Authoritative live canvas state (`elements`, `seq`, `dirty`, `vis_epoch`, `vis_labels`) lives in PostgreSQL
(`diagram_live_state`) so every EKS replica and every agent `diagrams.read`/`diagrams.update` observes identical,
atomic state (H3). This in-memory hub is strictly limited to ephemeral collaborator cursors/presence and SSE
fan-out over `live.py`'s `LISTEN/NOTIFY` channel, with bounded room/collaborator caps (L8, M4), `client_id`
principal ownership binding (M4), and defensive pointer sanitization (C3).
"""

from __future__ import annotations

import hashlib
import math
from typing import Any

CURSOR_TTL_SECONDS = 35.0


ROOM_TTL_SECONDS = 1800.0


SWEEP_INTERVAL_SECONDS = 5.0


MAX_COLLABORATORS_PER_ROOM = 64


MAX_LIVE_ROOMS = 2000


MAX_POINTER_COORD = 1_000_000.0


_COLLAB_COLORS: list[tuple[str, str]] = [
    ("#2563eb", "#dbeafe"),
    ("#059669", "#d1fae5"),
    ("#d97706", "#fef3c7"),
    ("#dc2626", "#fee2e2"),
    ("#7c3aed", "#ede9fe"),
    ("#0891b2", "#cffafe"),
    ("#db2777", "#fce7f3"),
    ("#4f46e5", "#e0e7ff"),
]


def color_for_principal(principal_id: str) -> dict[str, str]:
    idx = int(hashlib.sha256(principal_id.encode("utf-8")).hexdigest()[:8], 16) % len(_COLLAB_COLORS)
    stroke, bg = _COLLAB_COLORS[idx]
    return {"stroke": stroke, "background": bg}


def sanitize_pointer(raw: Any) -> dict[str, Any] | None:
    """Defensively coerce an untrusted cursor pointer dict into finite bounded floats (fixes C3)."""
    if not isinstance(raw, dict):
        return None
    rx = raw.get("x")
    ry = raw.get("y")
    if isinstance(rx, bool) or isinstance(ry, bool) or rx is None or ry is None:
        return None
    try:
        fx = float(rx)
        fy = float(ry)
    except (TypeError, ValueError, OverflowError):
        return None
    if not (math.isfinite(fx) and math.isfinite(fy)):
        return None
    if abs(fx) > MAX_POINTER_COORD or abs(fy) > MAX_POINTER_COORD:
        return None
    tool = "laser" if raw.get("tool") == "laser" else "pointer"
    return {"x": round(fx, 2), "y": round(fy, 2), "tool": tool}
