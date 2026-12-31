from __future__ import annotations

import re
from collections.abc import Iterable

from session_svc.claims.subjects.words import (
    _LIGHT,
    _METRICS,
    _MODIFIERS,
    _MOVES,
    _NAME_RE,
    _NOT_NAMES,
    _POSSESSIVE_RE,
    _STANDING,
    _STARTS_RE,
    _WORD_RE,
)


def _tokens(text: str) -> list[str]:
    plain = text.casefold().replace("_", " ").replace("’", "'")
    return [w.strip("-&") for w in _WORD_RE.findall(re.sub(r"'s\b|'", "", plain))]


def _stem(w: str) -> str:
    if w.endswith("ated") and len(w) >= 5:
        return w[:-1]
    for tail in ("ings", "ing", "al", "ies", "ied", "ed", "es", "s", "y", "e"):
        if w.endswith(tail) and len(w) - len(tail) >= 4:
            return w[: -len(tail)]
    return w


def _stems(words: Iterable[str]) -> set[str]:
    return {_stem(w) for w in words}


def names_in(text: str, *, sure: bool = False) -> set[str]:
    """Company and people names in ``text``. ``sure`` leaves out a capital that may only start a sentence or a cell."""
    out: set[str] = set()
    for m in _NAME_RE.finditer(text):
        raw = m[0]
        owns = bool(_POSSESSIVE_RE.search(raw))
        w = _POSSESSIVE_RE.sub("", raw).strip("-'’&")
        low = w.casefold()
        if (
            len(w) < 2
            or any(c.isdigit() for c in w)
            or low in _NOT_NAMES
            or low in _MODIFIERS
            or low in _METRICS
        ):
            continue
        if low in _LIGHT or low in _MOVES or any(low in s for s in _STANDING):
            continue
        if low.endswith("s") and low[:-1] in _NOT_NAMES:
            continue
        if sure and not owns and _STARTS_RE.search(text[max(0, m.start() - 12) : m.start()]):
            continue
        out.add(low)
    return out


def owners_in(text: str) -> set[str]:
    """Whoever the text says something belongs to, also when the name is a common word: "Total's revenue"."""
    owners = {m[1].casefold() for m in re.finditer(r"(?<!\w)([A-Z][\w&-]*)[’']s\b", text)}
    return owners - {
        "it",
        "that",
        "there",
        "company",
        "group",
        "management",
        "borrower",
        "issuer",
        "today",
        "year",
        "here",
    }


def words_of(text: str) -> set[str]:
    return set(_tokens(text.replace("_", " ").replace("-", " ")))
