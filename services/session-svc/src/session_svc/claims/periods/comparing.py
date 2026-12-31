from __future__ import annotations

import re

from session_svc.claims.evidence.dates import DateMention, dates_in
from session_svc.claims.hits.positions import _base_sheet_name, _ClaimSubject, _HitMeta
from session_svc.claims.periods.patterns import (
    _ANNUAL_DAYS_PREFIX_RE,
    _ANNUAL_END_TAIL_NEED_VERB_RE,
    _ANNUAL_END_TAIL_WITH_VERB_RE,
    _ANNUAL_MONTHS_PREFIX_RE,
    _ANNUAL_WEEKS_PREFIX_RE,
    _ASOF_YEAR_END_RE,
    _BENIGN_TERMS_DAYS_RE,
    _CAP_MAY_HEADER_RE,
    _CAP_MAY_PROSE_RE,
    _CORP_3M_RE,
    _CORP_MONTH_FIRM_RE,
    _DATE_HINT_RE,
    _DATE_RANGE_BEFORE_RE,
    _DURATION_UNIT_RE,
    _FOREIGN_MONTH_RE,
    _FRACTIONAL_YEAR_RE,
    _FULL_YEAR_END_DATE_RE,
    _FULL_YEAR_HAS_END_RE,
    _FULL_YEAR_POS_RE,
    _GLUED_MONTH_DATE_RE,
    _HEADER_SHORT_DATE_RE,
    _INLINE_SUBANNUAL_WORD_RE,
    _MIXED_ALNUM_TOK_RE,
    _MONTH_NAME_RE,
    _NUMERIC_SUBANNUAL_DATE_RE,
    _PERIOD_ENDING_RE,
    _PROJECT_MONTH_RE,
    _PUB_DATE_SPAN_RE,
    _ROMAN_QTR_RE,
    _SAFE_ANNUAL_ALNUM_RE,
    _SPACED_SUBANNUAL_M_HEADER_RE,
    _SPACED_SUBANNUAL_M_PROSE_RE,
    _SPLIT_12M_RE,
    _SUBANNUAL_ALNUM_CODE_RE,
    _YYMMDD_HEADER_RE,
    _strip_non_date_ids,
)


def _date_granularity(d: DateMention) -> str | None:
    if d.year is None or d.either_order:
        return None
    if d.day is not None:
        return "day"
    if d.month is not None:
        return "month"
    if d.quarter is not None:
        return "quarter"
    if d.half is not None:
        return "half"
    return "year"


def _date_interval(d: DateMention) -> tuple[tuple[int, int, int], tuple[int, int, int]] | None:
    """Return a strict inclusive ``(start_ymd, end_ymd)`` interval for chronological comparison, or ``None`` if ambiguous."""
    if d.year is None or d.either_order:
        return None
    y = d.year
    if d.month is not None:
        if d.day is not None:
            return ((y, d.month, d.day), (y, d.month, d.day))
        return ((y, d.month, 1), (y, d.month, 31))
    if d.quarter is not None:
        return ((y, 3 * d.quarter - 2, 1), (y, 3 * d.quarter, 31))
    if d.half is not None:
        return ((y, 1, 1), (y, 6, 30)) if d.half == 1 else ((y, 7, 1), (y, 12, 31))
    return ((y, 1, 1), (y, 12, 31))


def _same_date(d1: DateMention, d2: DateMention) -> bool:
    iv1, iv2 = _date_interval(d1), _date_interval(d2)
    return iv1 is not None and iv1 == iv2 and _date_granularity(d1) == _date_granularity(d2)


def _are_consecutive_periods(d_earlier: DateMention, d_later: DateMention) -> bool:
    """True when ``d_earlier`` and ``d_later`` are immediately consecutive periods of identical granularity."""
    gran = _date_granularity(d_earlier)
    if gran is None or gran != _date_granularity(d_later) or d_earlier.year is None or d_later.year is None:
        return False
    if gran == "year":
        return d_later.year - d_earlier.year == 1
    if gran == "half" and d_earlier.half is not None and d_later.half is not None:
        return (d_later.year * 2 + d_later.half) - (d_earlier.year * 2 + d_earlier.half) == 1
    if gran == "quarter" and d_earlier.quarter is not None and d_later.quarter is not None:
        return (d_later.year * 4 + d_later.quarter) - (d_earlier.year * 4 + d_earlier.quarter) == 1
    if gran == "month" and d_earlier.month is not None and d_later.month is not None:
        return (d_later.year * 12 + d_later.month) - (d_earlier.year * 12 + d_earlier.month) == 1
    return False


def _has_positive_annual_before(txt: str, pos: int) -> bool:
    """H-3: Require the month/date to follow `ended`, `ending`, `to`, or `through` directly after the full-year
    phrase (blocking `FY2024 September results` and `Full-year and September results`)."""
    before = txt[max(0, pos - 60) : pos]
    if _DATE_RANGE_BEFORE_RE.search(before):
        return False
    fy_matches = list(_FULL_YEAR_POS_RE.finditer(before))
    if not fy_matches:
        return False
    last_m = fy_matches[-1]
    tail_after_fy = before[last_m.end() :]
    if _FULL_YEAR_HAS_END_RE.search(last_m.group(0)):
        return bool(_ANNUAL_END_TAIL_WITH_VERB_RE.fullmatch(tail_after_fy))
    return bool(_ANNUAL_END_TAIL_NEED_VERB_RE.fullmatch(tail_after_fy))


def _text_has_non_annual_period(txt: str, *, is_scope_header: bool = False) -> bool:
    """H-2 + H-3 + L-2 + Low 5 (inverted positive-annual check): Reject ANY sub-annual marker, non-full-year
    duration, unqualified `period ended/ending`, multilingual sub-annual period/month, fractional year (`¾ year`),
    sub-annual numeric/short/compact date (`30-09`, `30.09`, `PnL_24_09`, `PnL_2409`, `15/09`, `2024 09 30`), or
    non-annual period code (`9M24A`, `3Q24A`, `1H24PF`, `FY24H1A`, `KW39`, `2024W39`, `3T24`), while allowing
    exact Dec-31 full-year-end dates (`2024-12-31`, `31/12/2024`), `Project March`, and IDs (`Store 200115`)."""
    if not txt:
        return False
    base_txt = _CORP_MONTH_FIRM_RE.sub(
        " ", _CORP_3M_RE.sub(" ", _PROJECT_MONTH_RE.sub(" ", _strip_non_date_ids(txt)))
    )
    base_txt = _FULL_YEAR_END_DATE_RE.sub(
        lambda m: (
            m.group(0) if _DATE_RANGE_BEFORE_RE.search(base_txt[max(0, m.start() - 25) : m.start()]) else " "
        ),
        base_txt,
    )
    raw_cleaned = (
        _ASOF_YEAR_END_RE.sub(" ", base_txt)
        if is_scope_header
        else _BENIGN_TERMS_DAYS_RE.sub(" ", _ASOF_YEAR_END_RE.sub(" ", _PUB_DATE_SPAN_RE.sub(" ", base_txt)))
    )
    for m in _NUMERIC_SUBANNUAL_DATE_RE.finditer(raw_cleaned):
        if not _has_positive_annual_before(raw_cleaned, m.start()):
            return True
    if is_scope_header:
        for m in _HEADER_SHORT_DATE_RE.finditer(raw_cleaned):
            if not _has_positive_annual_before(raw_cleaned, m.start()):
                return True
    if is_scope_header:
        raw_cleaned = re.sub(
            r"(?i)\.(?:xlsx|xlsm|xlsb|xls|csv|tsv|pdf|docx|pptx|md|txt|ods|odt|odp)\b", " ", raw_cleaned
        )
        raw_cleaned = re.sub(r"((?:19|20)\d{2}|[A-Za-z]+\d{1,4}|[A-Za-z]{2,})[.,]", r"\1 ", raw_cleaned)
    cleaned = raw_cleaned.replace("_", " ")
    if (
        _INLINE_SUBANNUAL_WORD_RE.search(cleaned)
        or _ROMAN_QTR_RE.search(cleaned)
        or _FRACTIONAL_YEAR_RE.search(cleaned)
        or _FOREIGN_MONTH_RE.search(cleaned)
    ):
        return True
    if is_scope_header and _YYMMDD_HEADER_RE.search(cleaned):
        return True
    spaced_m_re = _SPACED_SUBANNUAL_M_HEADER_RE if is_scope_header else _SPACED_SUBANNUAL_M_PROSE_RE
    if spaced_m_re.search(cleaned):
        return True
    for m in _DURATION_UNIT_RE.finditer(cleaned):
        unit = m.group(1).casefold()
        before = cleaned[max(0, m.start() - 45) : m.start()]
        if unit.startswith(("month", "mo", "mth", "mnth")):
            if not _ANNUAL_MONTHS_PREFIX_RE.search(before):
                return True
        elif unit.startswith(("week", "wk")):
            if not _ANNUAL_WEEKS_PREFIX_RE.search(before):
                return True
        elif unit.startswith("day") and not _ANNUAL_DAYS_PREFIX_RE.search(before):
            return True
    for m in _PERIOD_ENDING_RE.finditer(cleaned):
        if not _has_positive_annual_before(cleaned, m.start()):
            return True
    for m in _MONTH_NAME_RE.finditer(cleaned):
        if not _has_positive_annual_before(cleaned, m.start()):
            return True
    for m in _GLUED_MONTH_DATE_RE.finditer(cleaned):
        if not _has_positive_annual_before(cleaned, m.start()):
            return True
    for m in _SPLIT_12M_RE.finditer(cleaned):
        a_s = m.group(1) or m.group(3)
        b_s = m.group(2) or m.group(4)
        if a_s and b_s and int(a_s) + int(b_s) == 12:
            return True
    may_re = _CAP_MAY_HEADER_RE if is_scope_header else _CAP_MAY_PROSE_RE
    for m in may_re.finditer(cleaned):
        if not _has_positive_annual_before(cleaned, m.start()):
            return True
    for m in _NUMERIC_SUBANNUAL_DATE_RE.finditer(cleaned):
        if not _has_positive_annual_before(cleaned, m.start()):
            return True
    if is_scope_header:
        for m in _HEADER_SHORT_DATE_RE.finditer(cleaned):
            if not _has_positive_annual_before(cleaned, m.start()):
                return True
    if _DATE_HINT_RE.search(cleaned):
        for dm in dates_in(cleaned):
            if dm.quarter is not None or dm.half is not None:
                return True
            if (dm.month is not None or dm.day is not None) and not _has_positive_annual_before(
                cleaned, dm.start
            ):
                return True
    for m in _MIXED_ALNUM_TOK_RE.finditer(cleaned):
        tok = m.group(0)
        if not _SAFE_ANNUAL_ALNUM_RE.fullmatch(tok) and _SUBANNUAL_ALNUM_CODE_RE.fullmatch(tok):
            return True
    return False


def _meta_has_subannual_cue(meta: _HitMeta) -> bool:
    """H-1 + H-2 + M-1 + M-5: Use the cached whole-passage + sheet-wide scan (`title`, base `sheet`, `extra_header`,
    ALL lines of `source.text`, AND sibling chunks of the same sheet) so NO period note is ever missed."""
    if meta.passage_has_subannual:
        return True
    for txt in (
        meta.title,
        _base_sheet_name(meta.sheet),
        *meta.heading_path,
        *meta.table_captions,
        meta.table_corner,
        meta.col_name,
        meta.row_label,
        *(cv for _, cv in meta.non_metric_cells),
        *meta.table_col_subheaders,
        *meta.table_sec_banners,
    ):
        if txt and _text_has_non_annual_period(txt, is_scope_header=True):
            return True
    for txt in (meta.near, meta.hit_sentence):
        if txt and _text_has_non_annual_period(txt, is_scope_header=False):
            return True
    return False


def _same_period_or_undated(
    subj1: _ClaimSubject,
    meta1: _HitMeta,
    subj2: _ClaimSubject,
    meta2: _HitMeta,
    target_subj: _ClaimSubject,
    *,
    require_annual_if_dated: bool = False,
) -> bool:
    """Require both claim dates AND evidence source dates (plus all scope layers) to be undated or share the exact
    same single period. When ``require_annual_if_dated`` is True or claim dates are annual, sub-annual dates OR
    sub-annual period wording anywhere in the claim or source scope path are rejected (H-2, H-3, M-3, M-B)."""
    d1, d2, dt = subj1.own_dates, subj2.own_dates, target_subj.own_dates
    hd1 = (
        tuple(dates_in(meta1.heading))
        if meta1.heading
        else (tuple(dates_in(meta1.title)) if meta1.title else ())
    )
    hd2 = (
        tuple(dates_in(meta2.heading))
        if meta2.heading
        else (tuple(dates_in(meta2.title)) if meta2.title else ())
    )
    sd1 = meta1.src_dates if meta1.src_dates else hd1
    sd2 = meta2.src_dates if meta2.src_dates else hd2
    eff1 = d1 if d1 else sd1
    eff2 = d2 if d2 else sd2
    claim_is_annual = any(_date_granularity(dm) == "year" for dm in (*d1, *d2, *dt))
    if require_annual_if_dated or claim_is_annual:
        for dm in (*d1, *d2, *dt, *sd1, *sd2):
            if dm.quarter is not None or dm.half is not None or dm.month is not None or dm.day is not None:
                return False
        for txt in (subj1.near, subj2.near, target_subj.near):
            if txt and _text_has_non_annual_period(txt):
                return False
        if _meta_has_subannual_cue(meta1) or _meta_has_subannual_cue(meta2):
            return False
    if d1 or d2:
        if len(d1) != 1 or len(d2) != 1 or not _same_date(d1[0], d2[0]):
            return False
        if dt and not (len(dt) == 1 and _same_date(dt[0], d1[0])):
            return False
    elif dt:
        return False
    if sd1 or sd2:
        if not eff1 or not eff2:
            return False
        if len(eff1) != 1 or len(eff2) != 1 or not _same_date(eff1[0], eff2[0]):
            return False
        if d1 and not any(_same_date(d1[0], s) for s in sd1):
            return False
        if d2 and not any(_same_date(d2[0], s) for s in sd2):
            return False
    return True


def _source_date_matches_claim(meta: _HitMeta, claim_date: DateMention) -> bool:
    """H-2 / H-B / M-2 / M4: Require exact interval & granularity match on source/heading/title dates AND reject
    sub-annual wording anywhere in the passage on annual claims."""
    if _date_granularity(claim_date) == "year" and _meta_has_subannual_cue(meta):
        return False
    sd = (
        meta.src_dates
        if meta.src_dates
        else (
            tuple(dates_in(meta.heading))
            if meta.heading
            else (tuple(dates_in(meta.title)) if meta.title else ())
        )
    )
    if not sd:
        return True
    return len(sd) == 1 and _same_date(sd[0], claim_date)
