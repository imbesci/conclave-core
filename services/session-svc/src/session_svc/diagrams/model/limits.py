"""Excalidraw v2 diagram model: semantic DSL compiler, auto-layout, strict allow-list sanitization, LWW merge, and templates.

Agents author diagrams using concise semantic primitives (`nodes`, `edges`, `frames`, optional `layout`) or raw
Excalidraw elements. This module compiles them into valid Excalidraw v2 scene JSON with valid fractional indices,
bound text labels, magnetically attached arrows (`startBinding`/`endBinding` + `boundElements`), clean typography,
and zero overlaps. Human edits made directly in Excalidraw (including freedraw strokes, custom curves, and styles)
are preserved safely through strict allow-listed fields and Excalidraw-identical LWW reconciliation.
"""

from __future__ import annotations

import re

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


VALID_ARROWHEADS = frozenset(
    {None, "arrow", "bar", "dot", "triangle", "diamond", "crowfoot_one", "crowfoot_many"}
)


VALID_LAYOUTS = frozenset({"lr", "tb", "grid", "none"})


VALID_TEXT_ALIGNS = frozenset({"left", "center", "right"})


VALID_VERTICAL_ALIGNS = frozenset({"top", "middle", "bottom"})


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


_B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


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
