from __future__ import annotations

import re

from session_svc.claims.clauses import _SENT_BREAK_RE, _SENT_STOP_RE
from session_svc.claims.evidence.figures import figures_in
from session_svc.claims.excerpts import _stem
from session_svc.claims.hits.positions import _HitMeta
from session_svc.claims.scope.passages import _CONTRAST_CONJ_RE, _PROSE_SCOPE_IGNORE, _strip_dates_only


def _prose_hits_adjacent_same_scope(text: str, start1: int, end1: int, start2: int, end2: int) -> bool:
    """H2 (fail-closed): In prose within a single passage, allow inline arithmetic ONLY when both figures sit in
    the same sentence OR in immediately adjacent sentences/lines of the same paragraph (zero blank lines, zero
    intervening headings/titles/sections, zero intervening sentences)."""
    if start1 < 0 or start2 < 0 or not text:
        return False
    if start1 > start2:
        start1, end1, start2, end2 = start2, end2, start1, end1
    if end1 > start2:
        return True
    gap = text[end1:start2]
    if re.search(r"\n[ \t]*\n", gap):
        return False
    if "\n" not in gap:
        line_hi = text.find("\n", end1)
        line_hi = len(text) if line_hi < 0 else line_hi
        stop1 = _SENT_STOP_RE.search(text, end1, min(start2, line_hi))
        if stop1 is None:
            return True
        return _SENT_BREAK_RE.search(text, stop1.end(), start2) is None
    if gap.count("\n") > 1:
        return False
    nl_pos = text.index("\n", end1, start2)
    stop1 = _SENT_STOP_RE.search(text, end1, nl_pos)
    if stop1 is not None and text[stop1.end() : nl_pos].strip():
        return False
    return _SENT_BREAK_RE.search(text, nl_pos + 1, start2) is None


def _prose_clause_residual(
    txt: str,
    *,
    erase_fig_raw: str,
    metric_allow: frozenset[str],
    strip_dates: bool = False,
) -> frozenset[str]:
    """M-1: Residual scope tokens of a full prose clause/sentence (preserving pre-comma/pre-colon lead-ins,
    store/fund numbers, and unmatched month names like `March` vs `June`!)."""
    cleaned = _strip_dates_only(txt, erase_fig_raw=erase_fig_raw) if strip_dates else txt
    if not strip_dates and erase_fig_raw:
        spans = [(fg.start, fg.end) for fg in figures_in(cleaned) if fg.raw == erase_fig_raw]
        if spans:
            parts: list[str] = []
            cur = 0
            for s, e in spans:
                parts.append(cleaned[cur:s])
                parts.append(" ")
                cur = e
            parts.append(cleaned[cur:])
            cleaned = "".join(parts)
    allow_stems = frozenset(_stem(w) if w.isalpha() and len(w) >= 4 else w for w in metric_allow)
    out: set[str] = set()
    for m in re.finditer(r"[^\W_]+", cleaned):
        low = m.group(0).casefold()
        if low in _PROSE_SCOPE_IGNORE or low in metric_allow:
            continue
        st = _stem(low) if low.isalpha() and len(low) >= 4 else low
        if st in allow_stems:
            continue
        out.add(st)
    return frozenset(out)


_PROSE_CLAUSE_BOUND_RE = re.compile(
    r"(?:;\s*(?:and|while|whereas|but)?\b|,\s*(?:and|while|whereas|but)\b|[;,]|(?:\b(?:and|while|whereas|but)\b))",
    re.IGNORECASE,
)


def _prose_own_scope_clause(
    text: str,
    hit_start: int,
    hit_end: int,
    sent_lo: int,
    sent_hi: int,
    *,
    extra_spans: tuple[tuple[int, int], ...] = (),
) -> tuple[str, int, int]:
    """M-1: Extract the hit's own clause INCLUDING any figure-free scope lead-in (`For the retail arm,`,
    `In retail,`, `Store 1042:`, `at unrestricted subsidiaries,`) and post-figure qualifier (`in March`),
    stopping at the delimiter separating any OTHER metric figure (or the sibling hit span) in the same sentence."""
    other_figs: list[tuple[int, int]] = [
        (sent_lo + f.start, sent_lo + f.end)
        for f in figures_in(text[sent_lo:sent_hi])
        if (sent_lo + f.start, sent_lo + f.end) != (hit_start, hit_end)
        and (f.has_unit or f.has_currency or f.kind != "amount" or f.step < 1)
    ]
    for es, ee in extra_spans:
        if (
            (es, ee) != (hit_start, hit_end)
            and sent_lo <= es
            and ee <= sent_hi
            and (es, ee) not in other_figs
        ):
            other_figs.append((es, ee))
    other_figs.sort()
    lo = sent_lo
    for fs, fe in other_figs:
        if fe <= hit_start:
            between = text[fe:hit_start]
            m_sep = _PROSE_CLAUSE_BOUND_RE.search(between)
            if m_sep is not None:
                lo = max(lo, fe + m_sep.end())
    hi = sent_hi
    for fs, fe in other_figs:
        if fs >= hit_end:
            between = text[hit_end:fs]
            m_sep = _PROSE_CLAUSE_BOUND_RE.search(between)
            if m_sep is not None:
                hi = min(hi, hit_end + m_sep.start())
            break
    return text[lo:hi].strip(), lo, hi


def _prose_clauses_compatible(
    meta1: _HitMeta,
    meta2: _HitMeta,
    *,
    same_metric: bool,
    claim_allow1: frozenset[str],
    claim_allow2: frozenset[str],
) -> bool:
    """M-1: Compare full prose clauses/sentences (including pre-comma/pre-colon lead-ins and unmatched month names)."""
    m_first, m_second, a_first, a_second = (
        (meta1, meta2, claim_allow1, claim_allow2)
        if (meta1.source_idx != meta2.source_idx or meta1.hit_start <= meta2.hit_start)
        else (meta2, meta1, claim_allow2, claim_allow1)
    )
    same_sent = (
        m_first.source_idx == m_second.source_idx
        and m_first.hit_sent_bounds[0] >= 0
        and m_first.hit_sent_bounds == m_second.hit_sent_bounds
    )
    strip_dates = same_metric or bool(m_first.src_dates and m_second.src_dates)
    if same_sent:
        src_txt = m_first.source_text
        s_lo, s_hi = m_first.hit_sent_bounds
        between = src_txt[m_first.hit_end : m_second.hit_start]
        both_spans = ((m_first.hit_start, m_first.hit_end), (m_second.hit_start, m_second.hit_end))
        c1, c1_lo, c1_hi = _prose_own_scope_clause(
            src_txt, m_first.hit_start, m_first.hit_end, s_lo, s_hi, extra_spans=both_spans
        )
        c2, _c2_lo, _c2_hi = _prose_own_scope_clause(
            src_txt, m_second.hit_start, m_second.hit_end, s_lo, s_hi, extra_spans=both_spans
        )
        r1 = _prose_clause_residual(
            c1, erase_fig_raw=m_first.near_raw_fig, metric_allow=a_first, strip_dates=strip_dates
        )
        r2 = _prose_clause_residual(
            c2, erase_fig_raw=m_second.near_raw_fig, metric_allow=a_second, strip_dates=strip_dates
        )
        if r1 == r2:
            return True
        if not r2 and ";" not in between and not _CONTRAST_CONJ_RE.search(between) and c1_lo == s_lo:
            post1 = src_txt[m_first.hit_end : c1_hi]
            if not _prose_clause_residual(
                post1, erase_fig_raw="", metric_allow=a_first, strip_dates=strip_dates
            ):
                return True
        return False

    c1 = m_first.hit_full_sentence or m_first.near
    c2 = m_second.hit_full_sentence or m_second.near
    r1 = _prose_clause_residual(
        c1, erase_fig_raw=m_first.near_raw_fig, metric_allow=a_first, strip_dates=strip_dates
    )
    r2 = _prose_clause_residual(
        c2, erase_fig_raw=m_second.near_raw_fig, metric_allow=a_second, strip_dates=strip_dates
    )
    return r1 == r2
