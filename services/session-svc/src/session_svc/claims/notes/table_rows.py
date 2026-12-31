from __future__ import annotations

import re
from collections.abc import Sequence

from session_svc.claims.evidence.dates import dates_in
from session_svc.claims.evidence.figures import figures_in
from session_svc.claims.excerpts import _stem
from session_svc.claims.hits.headings import _TABLE_RULE_ROW_RE
from session_svc.claims.hits.tables import _is_pure_metric_value_cell
from session_svc.claims.notes.benign import _is_benign_non_qualifier_sentence
from session_svc.claims.notes.framing import _GENERIC_KV_HEADER_KEYS, _split_any_pipe_or_tab_row
from session_svc.claims.notes.patterns import _QUALIFIER_CAVEAT_RE, _SHORT_LABEL_VERB_RE
from session_svc.claims.scope.passages import _PROSE_SCOPE_IGNORE, _PURE_UNIT_CAPTION_RE, _strip_dates_only

_TABLE_NOTE_KEY_RE = re.compile(
    r"^(?:notes?|footnotes?|basis|caveats?|comments?|remarks?|memo|disclosure|disclosures)\s*:?"
    r"|^\(\s*\d{1,2}\s*\)$|^\[\s*\d{1,2}\s*\]$|^[*†‡§#]+$",
    re.IGNORECASE,
)


def _is_clean_numeric_table_row(raw_cells: Sequence[str]) -> bool:
    if len(raw_cells) < 2 or not raw_cells[0].strip():
        return False
    first = raw_cells[0].strip()
    if _TABLE_NOTE_KEY_RE.fullmatch(first) or _SHORT_LABEL_VERB_RE.search(first) or "." in first:
        return False
    if len(re.findall(r"[A-Za-z]+", first)) > 5:
        return False
    tail_non_empty = [c.strip() for c in raw_cells[1:] if c.strip()]
    if not tail_non_empty:
        return False
    return all(
        _is_pure_metric_value_cell(c) or c.casefold() in ("-", "—", "–", "n/a", "nm", "nil")
        for c in tail_non_empty
    )


def _is_pure_period_or_unit_cell(c: str) -> bool:
    s = c.strip()
    if not s:
        return False
    if _PURE_UNIT_CAPTION_RE.match(s):
        return True
    if not dates_in(s):
        return False
    rem = _strip_dates_only(s).strip(" ()[]|,-–—")
    return not rem


_QUALIFIER_HEADER_KEY_RE = re.compile(
    r"\b(?:status|scenario|currency|perimeter|audit|basis|case|version|standard|scope|segment|entity|"
    r"region|division|accounting|reporting|assumptions?|notes?|footnotes?|caveats?)\b",
    re.IGNORECASE,
)


_CLEAN_HEADER_FIRST_CELLS = _GENERIC_KV_HEADER_KEYS | frozenset(
    {
        "name",
        "field",
        "kpi",
        "indicator",
        "parameter",
        "component",
        "label",
        "period",
        "year",
        "date",
        "quarter",
    }
)


def _is_clean_column_header_row(
    raw_cells: Sequence[str],
    *,
    is_block_top_or_before_rule: bool = False,
) -> bool:
    """M-1 (v21): Exempt a non-numeric multi-cell row ONLY when every non-first cell is a pure period/unit, OR when
    it sits at the top of a numeric table block (or before `|---|`) AND its first cell is blank or a generic header
    noun (`Metric`, `Item`, etc.) — NEVER exempts qualifier rows (`Scenario | Downside case`, `Status | Draft`,
    `Audit status | Not audited`, `Perimeter | Ex-Acme`, `Currency | EUR`) even when followed by `| Tax rate | 25% |`!"""
    non_empty = [c.strip() for c in raw_cells if c.strip()]
    if len(non_empty) < 2:
        return False
    first_raw = raw_cells[0].strip()
    if _TABLE_NOTE_KEY_RE.fullmatch(non_empty[0]) or (
        first_raw and _QUALIFIER_HEADER_KEY_RE.search(first_raw)
    ):
        return False
    for c in non_empty:
        if _QUALIFIER_CAVEAT_RE.search(c) or _SHORT_LABEL_VERB_RE.search(c):
            return False
        if any(fg.has_currency or fg.kind in ("percent", "bps", "multiple") for fg in figures_in(c)):
            return False
        if "." in c or len(re.findall(r"[A-Za-z]+", c)) > 4:
            return False
    tail_non_empty = [c.strip() for c in raw_cells[1:] if c.strip()]
    if tail_non_empty and all(_is_pure_period_or_unit_cell(c) for c in tail_non_empty):
        return True
    return bool(
        is_block_top_or_before_rule
        and (not first_raw or " ".join(first_raw.split()).casefold() in _CLEAN_HEADER_FIRST_CELLS)
    )


def _table_row_has_unexplained_qualifier(
    ln_body: str,
    *,
    hit_metric_sets: Sequence[frozenset[str]],
    is_notes_sheet: bool,
    is_block_top_or_before_rule: bool = False,
) -> bool:
    """H-1 + M-1 (v19, reversed default): Inspect ANY non-numeric, non-header pipe/tab table row (including 1-cell
    rows and multi-cell qualifier rows like `| Currency | USD | EUR |`, `| Status | Actual | Draft |`,
    `| Perimeter | Ex-Acme | Incl Acme |`, `| Lease standard | IAS 17 | IFRS 16 |`) and defer by default unless
    proven benign! Unrelated numeric data rows (`| Adjusted EBITDA | $120M |`) remain allowed unless their caveat
    label shares a metric stem with the claim."""
    if _TABLE_RULE_ROW_RE.match(ln_body.strip()):
        return False
    raw_cells = _split_any_pipe_or_tab_row(ln_body)
    cells = [c.strip() for c in raw_cells if c.strip()]
    if not cells:
        return False
    is_note_or_basis_key = bool(_TABLE_NOTE_KEY_RE.fullmatch(cells[0]))
    if is_note_or_basis_key or is_notes_sheet:
        payload = " ".join(cells[1:]) if (is_note_or_basis_key and len(cells) > 1) else " ".join(cells)
        if not payload or _PURE_UNIT_CAPTION_RE.match(payload):
            return False
        if _QUALIFIER_CAVEAT_RE.search(payload):
            return True
        for m_s in re.finditer(r"[^.!?\n]+(?:[.!?]+|$)", payload):
            sp = m_s.group(0).strip()
            if sp and not _is_benign_non_qualifier_sentence(
                sp, hit_metric_sets=hit_metric_sets, is_before_hits=False
            ):
                return True
        return False

    if _is_clean_numeric_table_row(raw_cells):
        if _QUALIFIER_CAVEAT_RE.search(raw_cells[0]):
            lbl_stems = {
                (_stem(w.casefold()) if w.isalpha() and len(w) >= 4 else w.casefold())
                for w in re.findall(r"[^\W_]+", raw_cells[0])
                if w.casefold() not in _PROSE_SCOPE_IGNORE
            }
            if any(bool(ms) and (lbl_stems & ms) for ms in hit_metric_sets):
                return True
        return False

    if _is_clean_column_header_row(raw_cells, is_block_top_or_before_rule=is_block_top_or_before_rule):
        return False

    for cell in cells:
        if _PURE_UNIT_CAPTION_RE.match(cell):
            continue
        if _QUALIFIER_CAVEAT_RE.search(cell):
            return True
        for m_s in re.finditer(r"[^.!?\n]+(?:[.!?]+|$)", cell):
            sp = m_s.group(0).strip()
            if sp and not _is_benign_non_qualifier_sentence(
                sp, hit_metric_sets=hit_metric_sets, is_before_hits=False
            ):
                return True
    return False


_TABLE_FN_KEY_PREFIX_RE = re.compile(
    r"^[|\s]*(?:\(\s*\d{1,2}\s*\)|\[\s*\d{1,2}\s*\]|[*†‡§#]+)\s*[|\t]",
    re.MULTILINE,
)
