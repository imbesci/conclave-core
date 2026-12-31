from __future__ import annotations

import re

from session_svc.memory.clauses import (
    _ATTRIB_TAIL_RE,
    _ATTRIB_VERB_RE,
    _FIRST_PERSON_SUBJ_RE,
    _NEGATION_CLAUSE_RE,
    _NEGATION_IMMEDIATE_RE,
    _enclosing_clauses,
    _normalize_apostrophes,
)
from session_svc.memory.text_safety import _clean_invisible


def _has_third_party_attribution(clause_prefix: str) -> bool:
    for m in _ATTRIB_VERB_RE.finditer(clause_prefix):
        if not _ATTRIB_TAIL_RE.fullmatch(clause_prefix[m.end() :]):
            continue
        if not _FIRST_PERSON_SUBJ_RE.search(clause_prefix[: m.start()]):
            return True
    return False


def _extract_verbatim_quote_with_clauses(raw_text: str, quote: str) -> tuple[str, list[str]] | None:
    """Extract the exact verbatim substring from ``raw_text`` matching ``quote`` token-for-token,
    along with the enclosing clause(s) from ``raw_text`` overlapping that span (H2).

    Enforces word boundaries and rejects matches immediately preceded in the same clause by an
    unincluded negation, prohibition, or third-party attribution cue (normalizing apostrophes).
    """
    clean_raw = _clean_invisible(raw_text)
    q_tokens = [t for t in re.split(r"\s+", _clean_invisible(quote).strip()) if t]
    if not q_tokens:
        return None
    pattern = r"\s+".join(re.escape(tok) for tok in q_tokens)
    for m in re.finditer(pattern, clean_raw, re.IGNORECASE):
        if m.start() > 0 and clean_raw[m.start() - 1].isalnum() and clean_raw[m.start()].isalnum():
            continue
        if m.end() < len(clean_raw) and clean_raw[m.end() - 1].isalnum() and clean_raw[m.end()].isalnum():
            continue
        prefix = clean_raw[max(0, m.start() - 72) : m.start()]
        clause_prefix = _normalize_apostrophes(re.split(r"[.!?;:\n]", prefix)[-1])
        if (
            _NEGATION_IMMEDIATE_RE.search(clause_prefix)
            or _NEGATION_CLAUSE_RE.search(clause_prefix)
            or _has_third_party_attribution(clause_prefix)
        ):
            continue
        matched = re.sub(r"\s+", " ", clean_raw[m.start() : m.end()]).strip()
        clauses = _enclosing_clauses(clean_raw, m.start(), m.end())
        return matched, clauses
    return None


def _extract_verbatim_quote(raw_text: str, quote: str) -> str | None:
    res = _extract_verbatim_quote_with_clauses(raw_text, quote)
    return res[0] if res else None
