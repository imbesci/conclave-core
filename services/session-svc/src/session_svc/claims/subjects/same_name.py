from __future__ import annotations

import re
from collections.abc import Collection

from session_svc.claims.subjects.names import _tokens, names_in
from session_svc.claims.subjects.words import _METRICS, _POSSESSIVE_RE


def same_name(
    mine: str,
    theirs: str,
    *,
    about: Collection[str],
    source: str,
    title: str,
    at: int,
    after: str,
    in_table: bool,
) -> bool:
    """Whether the source's figure at ``at`` is about the company the claim names, or the one the answer was already
    talking about (``about``) when the claim names nobody."""
    named = names_in(mine)
    their_tokens = set(_tokens(theirs))
    named = {n for n in named if n in names_in(mine, sure=True) or n not in their_tokens}
    here = names_in(theirs)
    if (named or about) and names_in(after, sure=True) - (named or set(about)) - beside(
        f"{theirs} {after}", named or set(about)
    ):
        return False
    if named:
        if named <= here | their_tokens:
            return not (names_in(theirs, sure=True) - named - beside(theirs, named))
        if here - named:
            return False
        return _context_names(named, source, title, at, in_table)
    sure = names_in(theirs, sure=True)
    if not sure:
        return not about or _context_names(set(about), source, title, at, in_table, strict=False)
    if about:
        return not sure.isdisjoint(about)
    return not _rival(sure, theirs, source)


def beside(text: str, names: set[str]) -> set[str]:
    """Capitalised words in one run with a name: "Logistics" in "Northwind Logistics"."""
    out: set[str] = set()
    for run in re.finditer(r"[A-Z][\w&’'-]*(?:\s+(?:of\s+)?[A-Z][\w&’'-]*)*", text):
        words = {_POSSESSIVE_RE.sub("", w).casefold() for w in run[0].split()}
        if words & names:
            out |= words
    return out


def _context_names(
    named: set[str], source: str, title: str, at: int, in_table: bool, *, strict: bool = True
) -> bool:
    """A figure whose own clause names nobody is about whoever was named last before it, or whom the title names."""
    head = source[:at]
    if in_table:
        head = "\n".join(ln for ln in head.split("\n") if "|" not in ln)
    for sentence in reversed(re.split(r"(?<=[.!?])\s+|\n", head[-4000:])):
        sure = names_in(sentence, sure=True)
        low = set(_tokens(sentence))
        if named <= low:
            return not (sure - named - beside(sentence, named))
        if sure:
            return False
    in_title = names_in(title.replace("_", " ").replace("-", " "))
    if named <= in_title | set(_tokens(title.replace("-", " "))):
        return True
    return not strict and not in_title


def _rival(sure: set[str], theirs: str, source: str) -> bool:
    """The claim names nobody and the source gives the same metric for someone else too."""
    metrics = _METRICS & set(_tokens(theirs))
    if not metrics:
        return False
    for part in re.split(r"(?<=[.!?;])\s+|\n", source):
        if not metrics.isdisjoint(_tokens(part)):
            other = names_in(part, sure=True)
            if other and other.isdisjoint(sure):
                return True
    return False
