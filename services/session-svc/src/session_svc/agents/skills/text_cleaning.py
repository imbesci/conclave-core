from __future__ import annotations

import re

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,47}$")


_PARAM_NAME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]{0,31}$")


_PLACEHOLDER_RE = re.compile(r"\{\{\s*([a-zA-Z][a-zA-Z0-9_]{0,31})\s*\}\}")


_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


_WS_RUN_RE = re.compile(r"[\r\n\t]+")


def _clean_single_line(val: str, max_len: int) -> str:
    """Collapse newlines/tabs and strip control chars so skill metadata cannot inject prompt paragraphs."""
    cleaned = _CONTROL_RE.sub("", val)
    cleaned = _WS_RUN_RE.sub(" ", cleaned)
    cleaned = re.sub(r" {2,}", " ", cleaned).strip()
    return cleaned[:max_len]
