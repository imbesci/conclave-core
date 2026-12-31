from __future__ import annotations

import functools
import unicodedata

import re2

from session_svc.governance.content_guard.normalizing import _HOMOGLYPH_TABLE

_DASH_HOMOGLYPHS = frozenset({"\u2010", "\u2011", "\u2012", "\u2013", "\u2014", "\u2212"})


_PATTERN_HOMOGLYPH_TABLE = {k: v for k, v in _HOMOGLYPH_TABLE.items() if chr(k) not in _DASH_HOMOGLYPHS}


_REGEX_META_CHARS = frozenset(r"()[]{}.*+?^$|\-")


def _nfkc_preserve_regex(pattern: str) -> str:
    """Apply NFKC only to non-ASCII characters and escape any resulting regex metacharacters like full-width （） (R4-N11)."""
    out: list[str] = []
    for ch in pattern:
        if ord(ch) < 128:
            out.append(ch)
            continue
        norm = unicodedata.normalize("NFKC", ch)
        for nc in norm:
            if nc in _REGEX_META_CHARS and nc not in _DASH_HOMOGLYPHS:
                out.append("\\" + nc)
            else:
                out.append(nc)
    return "".join(out)


def _fold_segment(seg: str) -> str:
    """Strip combining marks, fold homoglyph letters, and safely escape Unicode dashes in a pattern segment."""
    decomposed = unicodedata.normalize("NFD", seg)
    stripped = "".join(ch for ch in decomposed if unicodedata.category(ch) not in ("Mn", "Mc", "Me"))
    folded = unicodedata.normalize("NFC", stripped).translate(_PATTERN_HOMOGLYPH_TABLE)
    if not any(ch in _DASH_HOMOGLYPHS for ch in folded):
        return folded
    out: list[str] = []
    backslashes = 0
    for ch in folded:
        if ch == "\\":
            backslashes += 1
            out.append(ch)
            continue
        if ch in _DASH_HOMOGLYPHS:
            out.append("-" if (backslashes % 2 == 1) else r"\-")
        else:
            out.append(ch)
        backslashes = 0
    return "".join(out)


def _class_has_range(inner: str) -> bool:
    """True if character-class body (between '[' and ']') contains an unescaped range operator '-' (R4-N5)."""
    i = 0
    n = len(inner)
    if n > 0 and inner[0] == "^":
        i = 1
    first_item = True
    while i < n:
        ch = inner[i]
        if ch == "\\":
            i += 2
            first_item = False
            continue
        if ch == "-" and not first_item and i + 1 < n:
            return True
        first_item = False
        i += 1
    return False


def _fold_dlp_pattern(pattern: str) -> str:
    """Fold non-ASCII homoglyphs/dashes/diacritics while preserving character-class letter ranges like [А-Я] (R3-5, R4-N5)."""
    base = _nfkc_preserve_regex(pattern)
    out: list[str] = []
    buf: list[str] = []
    i = 0
    n = len(base)
    while i < n:
        ch = base[i]
        if ch == "\\":
            buf.append(base[i : i + 2])
            i += 2
            continue
        if ch == "[":
            if buf:
                out.append(_fold_segment("".join(buf)))
                buf.clear()
            j = i + 1
            if j < n and base[j] == "^":
                j += 1
            if j < n and base[j] == "]":
                j += 1
            while j < n:
                if base[j] == "\\":
                    j += 2
                    continue
                if base[j] == "]":
                    break
                j += 1
            if j < n and base[j] == "]":
                inner = base[i + 1 : j]
                if _class_has_range(inner):
                    out.append(base[i : j + 1])
                else:
                    out.append("[" + _fold_segment(inner) + "]")
                i = j + 1
                continue
        buf.append(ch)
        i += 1
    if buf:
        out.append(_fold_segment("".join(buf)))
    return "".join(out)


@functools.lru_cache(maxsize=1024)
def _compile_pattern(pattern: str, *, folded: bool = False):
    from session_svc.config.safe_regex import compile_safe_regex

    eff = _fold_dlp_pattern(pattern) if folded else _nfkc_preserve_regex(pattern)
    try:
        return compile_safe_regex(eff, case_sensitive=False)
    except re2.error:
        return None
