from __future__ import annotations

import hashlib
import math
from typing import Any

from session_svc.diagrams.model.limits import (
    _HEX_COLOR_RE,
    _SAFE_REL_LINK_RE,
    COLOR_PALETTE,
    DEFAULT_FONT_FAMILY,
    FONT_FAMILIES,
)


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
