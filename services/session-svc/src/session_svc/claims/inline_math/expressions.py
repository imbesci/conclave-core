from __future__ import annotations

import re

_INLINE_BINOP_RE = re.compile(r"^\s*([+\-−*/×])\s*$")


_INLINE_BEFORE_PAREN_RE = re.compile(r"^\s*\(\s*$")


_INLINE_EQ_AFTER_RE = re.compile(r"^\s*\)?\s*[=≈]\s*$")


_INLINE_EQ_BEFORE_RE = re.compile(r"^\s*[=≈]\s*\(?\s*$")
