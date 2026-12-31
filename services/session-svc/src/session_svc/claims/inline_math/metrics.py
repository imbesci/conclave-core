from __future__ import annotations

import re
from collections.abc import Sequence

from session_svc.claims.evidence.dates import dates_in
from session_svc.claims.evidence.figures import Figure, figures_in
from session_svc.claims.excerpts import _stem
from session_svc.claims.hits.positions import _ClaimSubject
from session_svc.claims.inline_math.vocabulary import (
    _INLINE_CHANGE_WORDS,
    _INLINE_GRAMMAR_WORDS,
    _INLINE_TARGET_DIR_WORDS,
)
from session_svc.claims.periods.patterns import (
    _INLINE_MOM_RE,
    _INLINE_PP_RE,
    _INLINE_QOQ_RE,
    _INLINE_SERIES_NOUN_RE,
    _INLINE_YOY_RE,
    _NON_SERIES_FOLLOWERS,
)
from session_svc.claims.subjects.names import names_in, owners_in


def _strip_clause_literals(
    txt: str,
    *,
    fig: Figure | None = None,
    extra_figs: Sequence[Figure] = (),
    strip_cadence: bool = False,
) -> str:
    """Erase matched date spans and ONLY the clause's own figure span(s) by exact character offsets (L-3).

    Preserves unrelated numbers in segment/series names (e.g. ``Level 2 assets``, ``Table 1 revenue``, ``Fund 1``).
    """
    spans: list[tuple[int, int]] = []
    for dm in dates_in(txt):
        spans.append((dm.start, dm.end))
    target_raws = {f.raw for f in extra_figs}
    if fig is not None:
        target_raws.add(fig.raw)
    for fg in figures_in(txt):
        if fig is None or fg.raw in target_raws:
            spans.append((fg.start, fg.end))
    if spans:
        spans.sort()
        merged: list[list[int]] = []
        for s, e in spans:
            if merged and s <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], e)
            else:
                merged.append([s, e])
        parts: list[str] = []
        cur = 0
        for s, e in merged:
            parts.append(txt[cur:s])
            parts.append(" ")
            cur = e
        parts.append(txt[cur:])
        txt = "".join(parts)
    if strip_cadence:
        txt = _INLINE_YOY_RE.sub(" ", txt)
        txt = _INLINE_QOQ_RE.sub(" ", txt)
        txt = _INLINE_MOM_RE.sub(" ", txt)
    return txt


def _exact_clause_tokens(
    subj: _ClaimSubject,
    fig: Figure | None = None,
    *,
    extra_figs: Sequence[Figure] = (),
    use_own: bool = False,
    keep_tokens: frozenset[str] = frozenset(),
) -> frozenset[str]:
    """Strictly closed residual token set for Strategy A calculator identities: ignores ONLY `_INLINE_GRAMMAR_WORDS`,
    the clause's matched figure/dates, and verified company names (`sure=True` / possessives) not declared by the
    calculator's own symbols (so metric acronyms like `LTV CAC` or `NOI` are never stripped as company names)."""
    src_txt = (subj.own_near or subj.near) if use_own else subj.near
    ent = (names_in(src_txt, sure=True) | owners_in(src_txt)) - keep_tokens
    cleaned = _strip_clause_literals(src_txt, fig=fig, extra_figs=extra_figs)
    out: set[str] = set()
    for m in re.finditer(r"[^\W_]+", cleaned):
        tok = m.group(0)
        low = tok.casefold()
        if low in ent or low in _INLINE_GRAMMAR_WORDS:
            continue
        out.add(low)
    for m in _INLINE_SERIES_NOUN_RE.finditer(cleaned):
        sv = m.group(1).casefold()
        if sv not in _NON_SERIES_FOLLOWERS:
            out.add(f"series:{sv}")
    return frozenset(out)


def _metric_signature(
    subj: _ClaimSubject,
    fig: Figure | None = None,
    *,
    extra_figs: Sequence[Figure] = (),
    is_target: bool = False,
    allow_pp_words: bool = False,
    allow_change_nouns: bool = False,
) -> frozenset[str]:
    """Closed stemmed residual signature for Strategy B and same-metric differences.

    Operands keep ALL non-grammar words (including Unicode letters, segment numbers like ``Level 2`` / ``Fund 1``,
    ``us``, ``other``, ``new``, ``growth``, ``increase``, ``ratio``, ``b1``, ``I``, ``net``, ``profit``, ``loss``).
    Target clauses use strictly ``subj.own_near`` (never ``mine_lead`` from an earlier clause!) and strip ONLY pure
    directional verbs/adverbs (`_INLINE_TARGET_DIR_WORDS`), NEVER metric nouns like `spread`, `gap`, `variance`,
    `swing`, or `growth` (H-1, M-2).
    """
    src_txt = (subj.own_near or subj.near) if is_target else subj.near
    ent = names_in(src_txt, sure=True) | owners_in(src_txt)
    cleaned = _strip_clause_literals(src_txt, fig=fig, extra_figs=extra_figs, strip_cadence=is_target)
    if is_target and allow_pp_words:
        cleaned = _INLINE_PP_RE.sub(" ", cleaned)
    ignore = set(_INLINE_GRAMMAR_WORDS) | ent
    if is_target:
        ignore |= _INLINE_CHANGE_WORDS if allow_change_nouns else _INLINE_TARGET_DIR_WORDS
    sig: set[str] = set()
    for m in re.finditer(r"[^\W_]+", cleaned):
        tok = m.group(0)
        low = tok.casefold()
        if low in ignore:
            continue
        sig.add(_stem(low) if low.isalpha() and len(low) >= 4 else low)
    for m in _INLINE_SERIES_NOUN_RE.finditer(cleaned):
        sv = m.group(1).casefold()
        if sv not in _NON_SERIES_FOLLOWERS:
            sig.add(f"series:{sv}")
    return frozenset(sig)
