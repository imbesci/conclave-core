from __future__ import annotations

import re
from collections.abc import Sequence

from session_svc.claims.excerpts import _stem
from session_svc.claims.notes.patterns import (
    _BARE_PERIOD_SUBJ_RE,
    _BENIGN_NOTE_NOISE_WORDS,
    _CLEAN_METRIC_CLAUSE_RE,
    _CLEAN_METRIC_CONT_RE,
    _CLEAN_METRIC_SPLIT_RE,
    _QUALIFIER_CAVEAT_RE,
    _SHORT_LABEL_VERB_RE,
)
from session_svc.claims.periods.patterns import (
    _ASOF_YEAR_END_RE,
    _BENIGN_TERMS_DAYS_RE,
    _FULL_YEAR_POS_RE,
    _PUB_DATE_SPAN_RE,
    _STANDALONE_QTR_FACT_RE,
)
from session_svc.claims.scope.passages import _PROSE_SCOPE_IGNORE, _PURE_UNIT_CAPTION_RE, _has_metric_figure


def _is_benign_non_qualifier_sentence(
    sp: str,
    *,
    hit_metric_sets: Sequence[frozenset[str]],
    is_before_hits: bool = False,
    allow_other_section_metric: bool = False,
) -> bool:
    """M-1 / M-3 (reversed default): Defer to Stage-2 whenever ANY unexplained text sits anywhere in the document
    (above/below tables, earlier/later paragraphs, blank-row sibling chunks, or `## Notes` sections)!
    Allow ONLY pure unit captions, standalone unrelated metric facts (`EBITDA was $100M in FY2024.`), standalone
    quarter facts, pure publication-date / payment-terms / year-end lines, or a short verb-free, figure-free,
    hit-metric-free label strictly BEFORE the hits (`Borrower: Acme Corp.`, `Acme Corp`)."""
    s = sp.strip()
    if not s or _PURE_UNIT_CAPTION_RE.match(s):
        return True
    if _STANDALONE_QTR_FACT_RE.fullmatch(s):
        return True
    if not _QUALIFIER_CAVEAT_RE.search(s):
        body = s.rstrip(".!?").strip()
        parts = _CLEAN_METRIC_SPLIT_RE.split(body)
        if parts and len(parts) <= 6:
            subjs: list[frozenset[str]] = []
            ok_all = True
            for i_p, part in enumerate(parts):
                p_clean = part.strip()
                mc = _CLEAN_METRIC_CLAUSE_RE.fullmatch(p_clean)
                if mc:
                    sb = mc.group("subj").strip()
                    if _BARE_PERIOD_SUBJ_RE.fullmatch(sb):
                        ok_all = False
                        break
                    s_toks = frozenset(
                        (
                            _stem(m.group(0).casefold())
                            if m.group(0).isalpha() and len(m.group(0)) >= 4
                            else m.group(0).casefold()
                        )
                        for m in re.finditer(r"[^\W_]+", sb)
                        if m.group(0).casefold() not in _PROSE_SCOPE_IGNORE
                    )
                    if not s_toks:
                        ok_all = False
                        break
                    subjs.append(s_toks)
                elif i_p > 0 and _CLEAN_METRIC_CONT_RE.fullmatch(p_clean):
                    continue
                else:
                    ok_all = False
                    break
            if ok_all and subjs:
                if allow_other_section_metric:
                    return True
                conflict = any(bool(ms) and (st <= ms or ms <= st) for st in subjs for ms in hit_metric_sets)
                if not conflict:
                    return True
    stripped = _PUB_DATE_SPAN_RE.sub(" ", s)
    stripped = _BENIGN_TERMS_DAYS_RE.sub(" ", stripped)
    stripped = _ASOF_YEAR_END_RE.sub(" ", stripped)
    stripped = _FULL_YEAR_POS_RE.sub(" ", stripped)
    if stripped != s:
        rem_toks = [
            m.group(0).casefold()
            for m in re.finditer(r"[^\W_]+", stripped)
            if m.group(0).casefold() not in _BENIGN_NOTE_NOISE_WORDS
        ]
        if not rem_toks:
            return True
    if (
        re.match(r"^sources?\s*:", s, re.IGNORECASE)
        and not _has_metric_figure(s)
        and not _QUALIFIER_CAVEAT_RE.search(s)
        and not _SHORT_LABEL_VERB_RE.search(s)
        and len(re.findall(r"[^\W_]+", s)) <= 10
    ):
        return True
    if (
        is_before_hits
        and not _has_metric_figure(s)
        and not _QUALIFIER_CAVEAT_RE.search(s)
        and not _SHORT_LABEL_VERB_RE.search(s)
    ):
        words_s = re.findall(r"[^\W_]+", s)
        if 1 <= len(words_s) <= 6:
            stems_s = {
                (_stem(w.casefold()) if w.isalpha() and len(w) >= 4 else w.casefold())
                for w in words_s
                if w.casefold() not in _PROSE_SCOPE_IGNORE
            }
            if not any(bool(ms) and (stems_s & ms) for ms in hit_metric_sets):
                return True
    return False
