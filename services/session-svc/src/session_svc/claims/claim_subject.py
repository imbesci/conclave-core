from __future__ import annotations

import re
from collections.abc import Sequence

from session_svc.claims.clauses import _SENT_STOP_RE, _clause, _has_exclusion, _has_negation
from session_svc.claims.evidence.dates import DateMention, dates_in, matching_dates
from session_svc.claims.evidence.figures import Figure
from session_svc.claims.evidence.number_patterns import _RANGE_GAP_RE
from session_svc.claims.excerpts import _stem, _words
from session_svc.claims.hits.positions import _WORD_ALPHA_RE, _ClaimSubject, _HitSubject
from session_svc.claims.inline_math.expressions import _INLINE_BINOP_RE
from session_svc.claims.inline_math.vocabulary import _INLINE_LEVEL_BEFORE_TARGET_RE, _INLINE_TARGET_DIR_WORDS
from session_svc.claims.vocabulary import (
    _ABOVE,
    _BELOW,
    _CLAUSE_SEP_RE,
    _DOWN,
    _FINANCIAL_NOUNS,
    _GROSS,
    _HARD_LIMIT_ROLES,
    _NET,
    _QUALIFIERS,
    _STOP,
    _TARGET_ROLES,
    _UP,
    Claim,
)


def _topic_stems(text: str, *, allow_proper_nouns: bool) -> set[str]:
    """Substantive metric/subject stems in ``text``.

    Excludes company proper nouns (unless they are financial nouns like 'Revolving Credit Facility') and avoids
    matching solely on generic qualifiers like 'net' or 'adjusted' ('Net debt' must not match 'Net revenue').
    """
    all_words = _words(text)
    if not all_words:
        return set()
    if allow_proper_nouns:
        substantive = {_stem(w) for w in all_words if w not in _QUALIFIERS}
        return substantive or {_stem(w) for w in all_words}
    proper = {
        w.casefold()
        for w in re.findall(r"\b[A-Z][a-z][\w&'-]*\b", text)
        if w.casefold() not in _STOP and w.casefold() not in _FINANCIAL_NOUNS
    }
    non_proper = [w for w in all_words if w not in proper]
    substantive = {_stem(w) for w in non_proper if w not in _QUALIFIERS}
    if substantive:
        return substantive
    if non_proper:
        return {_stem(w) for w in non_proper}
    return {_stem(w) for w in all_words}


def _strip_cited_refs(text: str, cited: Sequence[str]) -> str:
    """Remove inline citation tokens (and empty surrounding parens/brackets) so doc IDs like `doc-q4#0` never
    pollute subject words, dates, or metric comparisons inside ``_claim_subject``."""
    if not cited:
        return text
    out = text
    for cid in sorted(cited, key=len, reverse=True):
        if dates_in(cid) and not re.search(r"[-_#:/]", cid):
            pat = rf"(?:(?<=`)|(?<=\[)|(?<=\()){re.escape(cid)}(?:#\d+)?(?=[`\]\)])"
        else:
            pat = rf"(?<![\w-]){re.escape(cid)}(?:#\d+)?(?![\w-])"
        out = re.sub(pat, "", out)
    out = re.sub(r"[\(\[]\s*(?:[,;]\s*)*[\)\]]", "", out)
    return re.sub(r"\s{2,}", " ", out).strip()


def _locate_claim_parts(clean_text: str, parts: Sequence[Figure | DateMention]) -> list[tuple[int, int]]:
    """Monotonically locate every figure/date in ``clean_text`` so repeated values get distinct offsets (H3)."""
    spans: list[tuple[int, int]] = []
    cursor = 0
    for part in parts:
        idx = clean_text.find(part.raw, cursor)
        if idx < 0:
            idx = clean_text.find(part.raw)
        if idx >= 0:
            end = idx + len(part.raw)
            spans.append((idx, end))
            cursor = max(cursor, end)
        else:
            spans.append((-1, -1))
    return spans


def _bare_arith_operand_indices(clean_text: str, fig_spans: Sequence[tuple[int, int]]) -> frozenset[int]:
    """Identify indices of bare parenthetical arithmetic operands like `($500M - $100M)` that echo earlier figures."""
    out: set[int] = set()
    for i in range(len(fig_spans) - 1):
        s1, e1 = fig_spans[i]
        s2, e2 = fig_spans[i + 1]
        if s1 < 0 or s2 < 0 or s2 < e1:
            continue
        if not _INLINE_BINOP_RE.match(clean_text[e1:s2]):
            continue
        before_s1 = clean_text[:s1].rstrip()
        after_e2 = clean_text[e2:].lstrip()
        if (
            (before_s1.endswith("(") and after_e2.startswith(")"))
            or before_s1.endswith(("=", "≈"))
            or after_e2.startswith(("=", "≈"))
        ):
            out.add(i)
            out.add(i + 1)
    return frozenset(out)


def _trailing_gap_after_pos(
    text: str,
    end: int,
    other_spans: Sequence[tuple[int, int]],
) -> str:
    """H4: Capture any orphaned trailing qualifier sitting between `end` and the start of the NEXT figure's clause."""
    if end < 0 or end >= len(text):
        return ""
    line_hi = text.find("\n", end)
    line_hi = len(text) if line_hi < 0 else line_hi
    stop = _SENT_STOP_RE.search(text, end, line_hi)
    sent_hi = stop.end() if stop else line_hi
    next_start = min((os_ for os_, _ in other_spans if os_ >= end and os_ < sent_hi), default=-1)
    if next_start < 0:
        return ""
    between = text[end:next_start]
    if _RANGE_GAP_RE.fullmatch(between):
        return ""
    seps = list(_CLAUSE_SEP_RE.finditer(between))
    if len(seps) < 2:
        return ""
    inner = between[seps[0].end() : seps[-1].start()].strip()
    if not inner:
        return ""
    return between[seps[0].start() : seps[-1].start()].strip()


def _claim_subject(
    claim: Claim,
    part: Figure | DateMention,
    *,
    span: tuple[int, int] | None = None,
    all_spans: Sequence[tuple[int, int]] | None = None,
    clean_text: str | None = None,
) -> _ClaimSubject | None:
    """Extract claim-side subject/polarity metadata once per (claim, part); returns ``None`` if it can never pass."""
    is_figure = isinstance(part, Figure)
    claim_span = (-1, -1)
    trailing_gap = ""
    if claim.kind == "cell":
        near_mine = _strip_cited_refs(claim.context, claim.cited)
        own_clause = near_mine
    else:
        ct = clean_text if clean_text is not None else _strip_cited_refs(claim.text, claim.cited)
        if span is not None:
            at, end = span
        else:
            at = ct.find(part.raw)
            end = at + len(part.raw) if at >= 0 else -1
        if at >= 0:
            claim_span = (at, end)
            if all_spans is not None:
                claim_others = [sp for sp in all_spans if sp[0] >= 0]
            else:
                claim_others = _locate_claim_parts(ct, claim.figures if is_figure else claim.dates)
                claim_others = [sp for sp in claim_others if sp[0] >= 0]
            near_mine, _, mine_lead = _clause(ct, at, end, claim_others)
            own_clause = near_mine
            if is_figure:
                trailing_gap = _trailing_gap_after_pos(ct, end, claim_others)
            if mine_lead and not _topic_stems(near_mine, allow_proper_nouns=False):
                near_mine = f"{mine_lead} {near_mine}"
        else:
            near_mine = ct
            own_clause = ct

    if _has_negation(near_mine):
        return None
    topics = frozenset(_topic_stems(near_mine, allow_proper_nouns=claim.kind == "cell"))
    if not topics:
        return None
    close_mine = frozenset(_WORD_ALPHA_RE.findall(near_mine.casefold())) if is_figure else frozenset()
    is_directional_delta = False
    if is_figure:
        for one, other in ((_UP, _DOWN), (_BELOW, _ABOVE), (_GROSS, _NET)):
            if (close_mine & one) and (close_mine & other):
                return None
        own_words = frozenset(_WORD_ALPHA_RE.findall(own_clause.casefold()))
        pos_raw = own_clause.find(part.raw)
        has_leading_plus = part.raw.lstrip().startswith("+") or (
            pos_raw > 0 and own_clause[pos_raw - 1] == "+"
        )
        if has_leading_plus:
            is_directional_delta = True
        elif own_words & _INLINE_TARGET_DIR_WORDS:
            dir_hits = own_words & _INLINE_TARGET_DIR_WORDS
            is_comp_level = (
                dir_hits <= {"higher", "lower", "greater", "smaller", "larger"}
                and pos_raw >= 0
                and bool(
                    re.search(
                        r"\b(?:higher|lower|greater|smaller|larger)\s+\w+(?:\s+\w+){0,3}\s+of\s*$",
                        own_clause[:pos_raw],
                        re.IGNORECASE,
                    )
                )
            )
            if not is_comp_level and (
                pos_raw < 0 or not _INLINE_LEVEL_BEFORE_TARGET_RE.search(own_clause[:pos_raw])
            ):
                is_directional_delta = True
    return _ClaimSubject(
        is_figure=is_figure,
        topics=topics,
        has_exclusion=_has_exclusion(near_mine),
        mine_dates=tuple(dates_in(near_mine)) if is_figure else (),
        close_mine=close_mine,
        hard_limit=bool(close_mine & _HARD_LIMIT_ROLES),
        has_target_or_limit=bool(close_mine & (_TARGET_ROLES | _HARD_LIMIT_ROLES)),
        near=near_mine,
        own_dates=tuple(dates_in(own_clause)) if is_figure else (),
        own_near=own_clause,
        claim_span=claim_span,
        trailing_gap=trailing_gap,
        is_directional_delta=is_directional_delta,
        whole=near_mine if claim.kind == "cell" else ct,
    )


_SOURCE_CHANGE_CUE_WORDS = (
    _UP | _DOWN | frozenset({"change", "changed", "delta", "growth", "yoy", "qoq", "mom"})
)


def _subjects_match(subj: _ClaimSubject, hit: _HitSubject) -> bool:
    if not hit.clear or hit.has_negation or subj.has_exclusion != hit.has_exclusion:
        return False
    if not (subj.topics & hit.theirs):
        return False
    if subj.is_figure:
        if (
            subj.mine_dates
            and hit.hit_dates
            and not any(matching_dates(md, hit.hit_dates) for md in subj.mine_dates)
        ):
            return False
        if subj.hard_limit != bool(hit.close_hit & _HARD_LIMIT_ROLES):
            return False
        if (hit.close_hit & _TARGET_ROLES) and not subj.has_target_or_limit:
            return False
        if (
            subj.is_directional_delta
            and not (hit.close_hit & _SOURCE_CHANGE_CUE_WORDS)
            and not re.search(r"(?<!\w)\+\s*[$€£¥]?\d", hit.near)
        ):
            return False
        for one, other in ((_UP, _DOWN), (_BELOW, _ABOVE), (_GROSS, _NET)):
            if (hit.close_hit & one) and (hit.close_hit & other):
                return False
            for a, b in ((one, other), (other, one)):
                if (
                    subj.close_mine & a
                    and not subj.close_mine & b
                    and hit.close_hit & b
                    and not hit.close_hit & a
                ):
                    return False
    return True
