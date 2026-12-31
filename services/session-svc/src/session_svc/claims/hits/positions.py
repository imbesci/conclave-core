from __future__ import annotations

import re
from dataclasses import dataclass
from decimal import Decimal

from session_svc.claims.evidence.dates import DateMention
from session_svc.claims.evidence.sources import Source

_INDEX_MAX = Decimal("1e290")


_WORD_ALPHA_RE = re.compile(r"[a-z]+")


@dataclass(frozen=True)
class _ClaimSubject:
    """Claim-side subject metadata computed once per (claim, part) across all candidate sources."""

    is_figure: bool
    topics: frozenset[str]
    has_exclusion: bool
    mine_dates: tuple[DateMention, ...]
    close_mine: frozenset[str]
    hard_limit: bool
    has_target_or_limit: bool
    near: str = ""
    own_dates: tuple[DateMention, ...] = ()
    own_near: str = ""
    claim_span: tuple[int, int] = (-1, -1)
    trailing_gap: str = ""
    is_directional_delta: bool = False
    bound_dates: tuple[DateMention, ...] = ()
    range_end: int = 0
    bounds: frozenset[str] = frozenset()
    compared: bool = False
    whole: str = ""


@dataclass(frozen=True)
class _HitMeta:
    """Source-side metadata materialized lazily for Strategy A / B period, scope-path, doc, and table checks."""

    src_dates: tuple[DateMention, ...] = ()
    near: str = ""
    near_raw_fig: str = ""
    hit_start: int = -1
    hit_end: int = -1
    source_text: str = ""
    hit_sentence: str = ""
    section_notes: tuple[str, ...] = ()
    heading: str = ""
    heading_path: tuple[str, ...] = ()
    in_table: bool = False
    col_name: str = ""
    row_label: str = ""
    non_metric_cells: tuple[tuple[int, str], ...] = ()
    table_col_subheaders: tuple[str, ...] = ()
    table_sec_banners: tuple[str, ...] = ()
    table_row_label_dup: bool = False
    hit_full_sentence: str = ""
    hit_sent_bounds: tuple[int, int] = (-1, -1)
    sec_bounds: tuple[int, int] = (0, 0)
    passage_has_subannual: bool = False
    passage_scope_fp: frozenset[str] = frozenset()
    passage_dates: tuple[tuple[tuple[int, int, int], tuple[int, int, int], str], ...] = ()
    passage_note_dates: tuple[tuple[tuple[int, int, int], tuple[int, int, int], str], ...] = ()
    doc_all_texts: tuple[str, ...] = ()
    doc_all_entries: tuple[tuple[str, str, str], ...] = ()
    table_footnotes: tuple[str, ...] = ()
    value_marker: str = ""
    doc: str = ""
    title: str = ""
    sheet: str = ""
    source_idx: int = -1
    sheet_or_loc: str = ""
    table_start: int = -1
    table_idx: int = -1
    row_idx: int = -1
    table_non_data_prefix: tuple[int, ...] = ()
    table_captions: tuple[str, ...] = ()
    table_corner: str = ""
    table_cols: tuple[str, ...] = ()
    passage_entities: frozenset[str] = frozenset()


_SHEET_ROW_SPAN_RE = re.compile(
    r"\s*(?:·|\(|\[|-|–|—)?\s*rows?\s+\d+(?:\s*[-–—]\s*\d+)?\s*[\)\]]?$",
    re.IGNORECASE,
)


_SHEET_ROW_START_RE = re.compile(r"\brows?\s+(\d+)", re.IGNORECASE)


_REF_ORD_RE = re.compile(r"#(\d+)$")


def _chunk_order_key(s: Source, idx: int) -> tuple[int, int, int, int]:
    """M-1: Deterministic document-order sort key independent of search-rank retrieval order."""
    m_row = _SHEET_ROW_START_RE.search(s.sheet) if s.sheet else None
    if m_row:
        return (0, int(m_row.group(1)), s.page if s.page is not None else 0, idx)
    m_ord = _REF_ORD_RE.search(s.object_ref or "")
    if m_ord:
        return (1, s.page if s.page is not None else 0, int(m_ord.group(1)), idx)
    return (2, s.page if s.page is not None else 0, 0, idx)


def _base_sheet_name(sheet: str | None) -> str:
    """H-1 + Low 2 (v20): Normalize real uploader sheet headings (`P&L · rows 1-2`, `Income Statement (rows 1–50)`)
    to base sheet name, preserving standalone sheet names like `Rows 2024-09` if stripping would empty them!"""
    if not sheet:
        return ""
    s_strip = sheet.strip()
    base = _SHEET_ROW_SPAN_RE.sub("", s_strip).strip()
    return base if base else s_strip


@dataclass(frozen=True)
class _HitSubject:
    """Source-side subject metadata cached per unique hit span on a ReadySource."""

    clear: bool
    has_negation: bool
    has_exclusion: bool
    theirs: frozenset[str]
    hit_dates: tuple[DateMention, ...]
    close_hit: frozenset[str]
    col_dates: tuple[DateMention, ...]
    near: str = ""
