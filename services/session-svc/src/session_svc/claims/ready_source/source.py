from __future__ import annotations

from dataclasses import dataclass, field

from session_svc.claims.evidence.dates import DateMention
from session_svc.claims.evidence.figures import Figure
from session_svc.claims.evidence.sources import Source
from session_svc.claims.evidence.tables import TableIndex
from session_svc.claims.hits.positions import _HitSubject
from session_svc.claims.hits.tables import _TableBlockIndex
from session_svc.claims.ready_source.candidates import Candidates
from session_svc.claims.ready_source.passage_facts import PassageFacts
from session_svc.claims.ready_source.tables import TableFacts


@dataclass
class ReadySource(PassageFacts, TableFacts, Candidates):
    """A source with its figures, dates, and tables read once, since every claim is compared with every source."""

    source: Source
    figures: list[Figure]
    dates: list[DateMention]
    extra_header: str = ""
    sheet_sibling_texts: tuple[str, ...] = field(default=(), repr=False, compare=False)
    preceding_sheet_texts: tuple[str, ...] = field(default=(), repr=False, compare=False)
    preceding_col_subs: tuple[tuple[str, ...], ...] = field(default=(), repr=False, compare=False)
    doc_all_entries: tuple[tuple[str, str, str], ...] = field(default=(), repr=False, compare=False)
    _doc_subannual_box: list[bool | None] | None = field(default=None, repr=False, compare=False)
    doc_passages: list[ReadySource] = field(default_factory=list, repr=False, compare=False)
    tables: TableIndex | None = field(default=None, repr=False, compare=False)
    primary: bool = field(default=False, repr=False, compare=False)
    other_figs: list[tuple[int, int]] = field(default_factory=list, repr=False, compare=False)
    other_fig_starts: list[int] = field(default_factory=list, repr=False, compare=False)
    other_fig_max_len: int = field(default=0, repr=False, compare=False)
    other_dates: list[tuple[int, int]] = field(default_factory=list, repr=False, compare=False)
    other_date_starts: list[int] = field(default_factory=list, repr=False, compare=False)
    other_date_max_len: int = field(default=0, repr=False, compare=False)
    _fig_abs: list[float] = field(default_factory=list, repr=False, compare=False)
    _fig_entries: list[tuple[int, Figure]] = field(default_factory=list, repr=False, compare=False)
    _overflow_figs: list[tuple[int, Figure]] = field(default_factory=list, repr=False, compare=False)
    _all_header_scales: frozenset[int] = field(default_factory=frozenset, repr=False, compare=False)
    _has_header_bps: bool = field(default=False, repr=False, compare=False)
    _has_small_frac: bool = field(default=False, repr=False, compare=False)
    _dates_by_year: dict[int | None, list[DateMention]] = field(
        default_factory=dict, repr=False, compare=False
    )
    _col_dates: dict[str, tuple[DateMention, ...]] = field(default_factory=dict, repr=False, compare=False)
    _hit_cache: dict[tuple[int, int, bool], _HitSubject] = field(
        default_factory=dict, repr=False, compare=False
    )
    _heading_idx: tuple[list[int], list[tuple[str, ...]], list[int]] | None = field(
        default=None, repr=False, compare=False
    )
    _passage_ents: frozenset[str] | None = field(default=None, repr=False, compare=False)
    _passage_scope_fp: frozenset[str] | None = field(default=None, repr=False, compare=False)
    _passage_dates_fp: tuple[tuple[tuple[int, int, int], tuple[int, int, int], str], ...] | None = field(
        default=None, repr=False, compare=False
    )
    _passage_note_dates_fp: tuple[tuple[tuple[int, int, int], tuple[int, int, int], str], ...] | None = field(
        default=None, repr=False, compare=False
    )
    _has_subannual: bool | None = field(default=None, repr=False, compare=False)
    _table_blk_idx: _TableBlockIndex | None = field(default=None, repr=False, compare=False)
    _indexed: bool = field(default=False, repr=False, compare=False)
