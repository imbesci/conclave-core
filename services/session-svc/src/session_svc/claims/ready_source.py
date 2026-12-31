from __future__ import annotations

import re
import time
from bisect import bisect_left, bisect_right
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from decimal import Decimal
from functools import cached_property

from session_svc.claims.claim_subject import _topic_stems
from session_svc.claims.clauses import _clause, _has_exclusion, _has_negation
from session_svc.claims.evidence.dates import DateMention, dates_in
from session_svc.claims.evidence.figures import Figure, figures_in, fold_width
from session_svc.claims.evidence.headers import TableRowContext, header_context
from session_svc.claims.evidence.sources import Source
from session_svc.claims.evidence.tables import TableIndex, parse_tables
from session_svc.claims.excerpts import _stem, _words
from session_svc.claims.hits.headings import _build_heading_index
from session_svc.claims.hits.positions import (
    _INDEX_MAX,
    _WORD_ALPHA_RE,
    _base_sheet_name,
    _chunk_order_key,
    _HitSubject,
)
from session_svc.claims.hits.tables import (
    _build_table_block_index,
    _extract_col_subheaders_from_chunk,
    _TableBlockIndex,
)
from session_svc.claims.periods.comparing import (
    _date_granularity,
    _date_interval,
    _text_has_non_annual_period,
)
from session_svc.claims.periods.patterns import _STANDALONE_QTR_FACT_RE
from session_svc.claims.scope.passages import (
    _GENERIC_DOC_TITLE_WORDS,
    _extract_passage_scope_fp,
    _source_entities_or_segments,
)
from session_svc.claims.subjects import names_in


@dataclass(frozen=True)
class _HitRef:
    """Lightweight reference to a matched figure hit; full `_HitMeta` is materialized lazily only for inline arithmetic."""

    src_idx: int = -1
    passage: ReadySource | None = None
    hit: Figure | None = None
    hit_info: _HitSubject | None = None
    cell_ctx: TableRowContext | None = None
    src_dates: tuple[DateMention, ...] = ()


@dataclass
class ReadySource:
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

    def heading_context_at(self, pos: int) -> tuple[tuple[str, ...], int, int]:
        """Lazily build the heading index once per passage and return ``(heading_path, sec_start, sec_end)`` in O(log H)."""
        if self._heading_idx is None:
            self._heading_idx = _build_heading_index(self.source.text)
        ends, paths, starts = self._heading_idx
        idx = bisect_right(ends, pos) - 1
        hpath = paths[idx] if idx >= 0 else ()
        sec_start = ends[idx] if idx >= 0 else 0
        sec_end = starts[idx + 1] if (idx + 1) < len(starts) else len(self.source.text)
        return hpath, sec_start, sec_end

    def passage_entities(self) -> frozenset[str]:
        if self._passage_ents is None:
            text_ents = _source_entities_or_segments(self.source.text)
            title_ents = (
                _source_entities_or_segments(self.source.title, ignore_tokens=_GENERIC_DOC_TITLE_WORDS)
                if self.source.title
                else frozenset()
            )
            self._passage_ents = text_ents | title_ents
        return self._passage_ents

    def passage_scope_fp(self) -> frozenset[str]:
        if self._passage_scope_fp is None:
            combined = "\n".join(
                x
                for x in (
                    self.source.title,
                    _base_sheet_name(self.source.sheet),
                    self.extra_header,
                    self.source.text,
                )
                if x
            )
            self._passage_scope_fp = _extract_passage_scope_fp(combined)
        return self._passage_scope_fp

    def passage_dates_fp(self) -> tuple[tuple[tuple[int, int, int], tuple[int, int, int], str], ...]:
        if self._passage_dates_fp is None:
            pts: set[tuple[tuple[int, int, int], tuple[int, int, int], str]] = set()
            for dm in self.dates:
                iv = _date_interval(dm)
                gr = _date_granularity(dm)
                if iv is not None and gr is not None:
                    pts.add((iv[0], iv[1], gr))
            self._passage_dates_fp = tuple(sorted(pts))
        return self._passage_dates_fp

    def passage_note_dates_fp(self) -> tuple[tuple[tuple[int, int, int], tuple[int, int, int], str], ...]:
        if self._passage_note_dates_fp is None:
            pts: set[tuple[tuple[int, int, int], tuple[int, int, int], str]] = set()
            texts = [t for _, _, t in self.doc_all_entries] if self.doc_all_entries else [self.source.text]
            for blk in texts:
                for raw_ln in blk.splitlines():
                    if "|" in raw_ln or "\t" in raw_ln.strip():
                        continue
                    for dm in dates_in(raw_ln):
                        iv = _date_interval(dm)
                        gr = _date_granularity(dm)
                        if iv is not None and gr is not None:
                            pts.add((iv[0], iv[1], gr))
            self._passage_note_dates_fp = tuple(sorted(pts))
        return self._passage_note_dates_fp

    def has_subannual_cue(self, *, deadline: float | None = None) -> bool:
        """H-1 + H-2 + M-1: Cached document-wide scan across ALL chunks of the same `doc` (`Cover` + `P&L` sheets,
        PDF page 1 + page 2, plain doc `#0` + `#1`, and 600-chunk sheets with zero chunk-count cap!) — computed at most
        ONCE per document via `_doc_subannual_box`."""
        if self._doc_subannual_box is not None and self._doc_subannual_box[0] is not None:
            return self._doc_subannual_box[0]
        if self._has_subannual is not None:
            return self._has_subannual

        def _store(val: bool) -> bool:
            self._has_subannual = val
            if self._doc_subannual_box is not None:
                self._doc_subannual_box[0] = val
            return val

        entries: Sequence[tuple[str, str, str]] = (
            self.doc_all_entries
            if self.doc_all_entries
            else ((self.source.title or "", _base_sheet_name(self.source.sheet), self.source.text),)
        )
        seen_hdrs: set[str] = set()
        seen_blocks: set[str] = set()
        for title_s, sheet_s, blk_s in entries:
            for hdr_txt in (title_s, sheet_s):
                if hdr_txt and hdr_txt not in seen_hdrs:
                    seen_hdrs.add(hdr_txt)
                    if _text_has_non_annual_period(hdr_txt, is_scope_header=True):
                        return _store(True)
            if blk_s and blk_s not in seen_blocks:
                seen_blocks.add(blk_s)
                for idx_ln, raw_ln in enumerate(blk_s.splitlines()):
                    if (idx_ln & 255) == 0 and deadline is not None and time.monotonic() >= deadline:
                        return True
                    ln = raw_ln.strip()
                    if not ln:
                        continue
                    is_hdr = ("|" in ln) or ("\t" in ln) or ln.startswith("#") or not ln.endswith(".")
                    if is_hdr:
                        if _text_has_non_annual_period(ln, is_scope_header=True):
                            return _store(True)
                    else:
                        for sent in re.split(r"(?<=[.!?])\s+", ln):
                            sp = sent.strip()
                            if not sp or _STANDALONE_QTR_FACT_RE.fullmatch(sp):
                                continue
                            if _text_has_non_annual_period(sp, is_scope_header=False):
                                return _store(True)
        for extra_blk in (self.extra_header, *self.sheet_sibling_texts):
            if extra_blk and extra_blk not in seen_blocks:
                seen_blocks.add(extra_blk)
                for idx_ln, raw_ln in enumerate(extra_blk.splitlines()):
                    if (idx_ln & 255) == 0 and deadline is not None and time.monotonic() >= deadline:
                        return True
                    ln = raw_ln.strip()
                    if not ln:
                        continue
                    is_hdr = ("|" in ln) or ("\t" in ln) or ln.startswith("#") or not ln.endswith(".")
                    if is_hdr:
                        if _text_has_non_annual_period(ln, is_scope_header=True):
                            return _store(True)
                    else:
                        for sent in re.split(r"(?<=[.!?])\s+", ln):
                            sp = sent.strip()
                            if not sp or _STANDALONE_QTR_FACT_RE.fullmatch(sp):
                                continue
                            if _text_has_non_annual_period(sp, is_scope_header=False):
                                return _store(True)
        return _store(False)

    def table_block_info(
        self, hit_start: int, row_label: str = "", *, deadline: float | None = None
    ) -> tuple[
        int,
        int,
        int,
        tuple[str, ...],
        tuple[int, ...],
        tuple[tuple[str, ...], ...],
        tuple[tuple[str, ...], ...],
        tuple[bool, ...],
        bool,
        tuple[str, ...],
    ]:
        """H-1 + H-2 + M-1 + M-3 + L-1: O(1) lookup of table block, captions, non-data prefix, sub-headers (including
        order-independent, uncapped preceding sheet sub-headers), section banners, value-column mask, dup flag, and
        table footnotes underneath."""
        if self._table_blk_idx is None:
            self.ensure_indexed()
            self._table_blk_idx = _build_table_block_index(
                self.source.text,
                self.tables,
                extra_header=self.extra_header,
                preceding_col_subs=self.preceding_col_subs,
                preceding_sheet_texts=self.preceding_sheet_texts,
                deadline=deadline,
            )
        line_start = self.source.text.rfind("\n", 0, hit_start) + 1
        hit_loc = self._table_blk_idx.row_lookup.get(line_start)
        if hit_loc is None:
            return -1, -1, -1, (), (), (), (), (), False, ()
        t_idx, r_idx = hit_loc
        if t_idx < 0 or t_idx >= len(self._table_blk_idx.blocks):
            return -1, -1, -1, (), (), (), (), (), False, ()
        blk = self._table_blk_idx.blocks[t_idx]
        lbl_key = " ".join(row_label.split()).casefold() if row_label else ""
        lbl_dup = bool(lbl_key and blk.label_counts.get(lbl_key, 0) > 1)
        sec_rows = blk.row_sec_rows[r_idx] if r_idx < len(blk.row_sec_rows) else ()
        return (
            blk.table_start,
            t_idx,
            r_idx,
            blk.captions,
            blk.non_data_prefix,
            blk.top_col_subheaders,
            sec_rows,
            blk.col_is_hdr_val,
            lbl_dup,
            blk.footnotes,
        )

    @cached_property
    def _rows_by_label(self) -> dict[str, list[tuple[int, int]]]:
        out: dict[str, list[tuple[int, int]]] = {}
        for r in self.tables.rows if self.tables is not None else ():
            out.setdefault(_sheet_words(r.ctx.row_label), []).append((r.line_start, r.line_end))
        return out

    def figures_at(self, place: tuple[str, str]) -> list[Figure]:
        """The figures of this passage's tables with that row label and column header."""
        out: list[Figure] = []
        for lo, hi in self._rows_by_label.get(place[0], ()):
            row = self.figures[
                bisect_left(self.figures, lo, key=lambda f: f.start) : bisect_left(
                    self.figures, hi, key=lambda f: f.start
                )
            ]
            out += [f for f in row if _cell_place(self, f) == place]
        return out

    @cached_property
    def names(self) -> frozenset[str]:
        return frozenset(names_in(self.source.text, sure=True) | names_in(self.source.title or ""))

    def ensure_indexed(self) -> None:
        if self._indexed:
            return
        self._indexed = True
        self.primary = is_primary(self.source)
        if self.tables is None:
            self.tables = parse_tables(self.source.text, extra_header=self.extra_header)
        di, nd = 0, len(self.dates)
        other_figs: list[tuple[int, int]] = []
        for f in self.figures:
            while di < nd and self.dates[di].end < f.start:
                di += 1
            if di < nd and self.dates[di].start <= f.start and f.end <= self.dates[di].end:
                continue
            other_figs.append((f.start, f.end))
        other_figs.sort()
        self.other_figs = other_figs
        self.other_fig_starts = [s for s, _ in other_figs]
        self.other_fig_max_len = max((e - s for s, e in other_figs), default=0)

        self.other_dates = [(d.start, d.end) for d in self.dates]
        self.other_date_starts = [s for s, _ in self.other_dates]
        self.other_date_max_len = max((e - s for s, e in self.other_dates), default=0)

        by_year: dict[int | None, list[DateMention]] = {}
        for d in self.dates:
            by_year.setdefault(d.year, []).append(d)
        self._dates_by_year = by_year

        indexed: list[tuple[float, int, Figure]] = []
        overflow: list[tuple[int, Figure]] = []
        scales: set[int] = set()
        has_bps = False
        has_frac = False
        for idx, f in enumerate(self.figures):
            if not f.has_unit:
                if f.header_scales:
                    scales.update(f.header_scales)
                if not has_bps and "bps" in f.header_kinds:
                    has_bps = True
                if not has_frac and abs(f.value) < 1 and f.step < 1:
                    has_frac = True
            av = abs(f.value)
            if av > _INDEX_MAX:
                overflow.append((idx, f))
            else:
                indexed.append((float(av), idx, f))
        indexed.sort(key=lambda t: (t[0], t[1]))
        self._fig_abs = [t[0] for t in indexed]
        self._fig_entries = [(t[1], t[2]) for t in indexed]
        self._overflow_figs = overflow
        self._all_header_scales = frozenset(scales)
        self._has_header_bps = has_bps
        self._has_small_frac = has_frac

    def candidate_figures(self, part: Figure) -> list[Figure]:
        """Figures in this passage whose magnitude can match ``part`` under ``matching_figures``."""
        self.ensure_indexed()
        base_v, base_t = abs(part.value), part.step / 2
        if base_v > _INDEX_MAX or base_t > _INDEX_MAX:
            return self.figures
        targets: list[tuple[Decimal, Decimal]] = [(base_v, base_t)]
        if part.has_unit or (part.has_currency and -2 in self._all_header_scales):
            if part.kind == "amount":
                for n in self._all_header_scales:
                    targets.append((base_v.scaleb(-n), base_t.scaleb(-n)))
            elif part.kind == "percent":
                if self._has_header_bps:
                    targets.append((base_v * 100, base_t * 100))
                if self._has_small_frac:
                    targets.append((base_v / 100, base_t / 100))
        else:
            for n in part.header_scales:
                targets.append((base_v.scaleb(n), base_t.scaleb(n)))
            if "bps" in part.header_kinds:
                targets.append((base_v / 100, base_t / 100))

        if len(targets) == 1 and not self._overflow_figs:
            cf, tf = float(base_v), float(base_t)
            eps = max(1e-9, abs(cf) * 1e-12)
            lo = bisect_left(self._fig_abs, cf - tf - eps)
            hi = bisect_right(self._fig_abs, cf + tf + eps)
            if lo >= hi:
                return []
            if hi - lo == 1:
                return [self._fig_entries[lo][1]]
            return [f for _, f in sorted(self._fig_entries[lo:hi], key=lambda t: t[0])]

        picked: dict[int, Figure] = {}
        for cv, tv in targets:
            if cv > _INDEX_MAX or tv > _INDEX_MAX:
                return self.figures
            cf, tf = float(cv), float(tv)
            eps = max(1e-9, abs(cf) * 1e-12)
            lo = bisect_left(self._fig_abs, cf - tf - eps)
            hi = bisect_right(self._fig_abs, cf + tf + eps)
            for orig_idx, fig in self._fig_entries[lo:hi]:
                picked[orig_idx] = fig
        for orig_idx, fig in self._overflow_figs:
            picked[orig_idx] = fig
        if not picked:
            return []
        return [picked[i] for i in sorted(picked)]

    def candidate_dates(self, part: DateMention) -> list[DateMention]:
        self.ensure_indexed()
        if part.year is None:
            return self.dates
        return self._dates_by_year.get(part.year, [])

    def col_dates_for(self, col_name: str) -> tuple[DateMention, ...]:
        got = self._col_dates.get(col_name)
        if got is None:
            got = tuple(dates_in(col_name))
            self._col_dates[col_name] = got
        return got

    def hit_subject(self, hit: Figure | DateMention, *, is_figure: bool) -> _HitSubject:
        self.ensure_indexed()
        key = (hit.start, hit.end, is_figure)
        cached = self._hit_cache.get(key)
        if cached is not None:
            return cached
        cell_ctx = (
            self.tables.cell_context(hit.start, hit.end) if (is_figure and self.tables is not None) else None
        )
        col_dates: tuple[DateMention, ...] = ()
        if cell_ctx is not None:
            col_name = (
                cell_ctx.columns[cell_ctx.col_index]
                if cell_ctx.col_index is not None and cell_ctx.col_index < len(cell_ctx.columns)
                else ""
            )
            cell_text = (
                cell_ctx.cells[cell_ctx.col_index]
                if cell_ctx.col_index is not None and cell_ctx.col_index < len(cell_ctx.cells)
                else hit.raw
            )
            near_hit = " ".join(p for p in (cell_ctx.row_label, col_name, cell_text) if p)
            clear = True
            if col_name:
                col_dates = self.col_dates_for(col_name)
        else:
            spans = self.other_figs if is_figure else self.other_dates
            starts = self.other_fig_starts if is_figure else self.other_date_starts
            max_len = self.other_fig_max_len if is_figure else self.other_date_max_len
            near_hit, clear, hit_lead = _clause(
                self.source.text, hit.start, hit.end, spans, other_starts=starts, max_span_len=max_len
            )
            if clear and hit_lead:
                hit_stems = _topic_stems(near_hit, allow_proper_nouns=False)
                if not hit_stems or hit_stems <= {"yoy", "qoq", "mom"}:
                    near_hit = f"{hit_lead} {near_hit}"
        if not clear:
            info = _HitSubject(False, False, False, frozenset(), (), frozenset(), col_dates)
        else:
            info = _HitSubject(
                True,
                _has_negation(near_hit),
                _has_exclusion(near_hit),
                frozenset(_stem(w) for w in _words(near_hit)),
                tuple(dates_in(near_hit)) if is_figure else (),
                frozenset(_WORD_ALPHA_RE.findall(near_hit.casefold())) if is_figure else frozenset(),
                col_dates,
                near_hit,
            )
        self._hit_cache[key] = info
        return info


def ready(sources: Iterable[Source], *, deadline: float | None = None) -> list[ReadySource]:
    src_list = [s for s in sources if s.text]
    doc_groups: dict[str, list[tuple[tuple[int, int, int, int], int, Source]]] = {}
    sheet_groups: dict[tuple[str, str], list[tuple[tuple[int, int, int, int], int, Source]]] = {}
    for idx, s in enumerate(src_list):
        okey = _chunk_order_key(s, idx)
        doc_groups.setdefault(s.doc, []).append((okey, idx, s))
        base = _base_sheet_name(s.sheet)
        if base:
            sheet_groups.setdefault((s.doc, base), []).append((okey, idx, s))

    doc_entries_by_doc: dict[str, tuple[tuple[str, str, str], ...]] = {}
    doc_sub_boxes: dict[str, list[bool | None]] = {}
    for doc_id, grp in doc_groups.items():
        grp.sort(key=lambda item: item[0])
        doc_entries_by_doc[doc_id] = tuple(
            (s.title or "", _base_sheet_name(s.sheet), s.text) for _, _, s in grp
        )
        doc_sub_boxes[doc_id] = [None]

    extra_by_idx: dict[int, str] = {}
    prec_subs_by_idx: dict[int, tuple[tuple[str, ...], ...]] = {}
    for grp in sheet_groups.values():
        grp.sort(key=lambda item: item[0])
        top_text = grp[0][2].text
        top_has_tbl = any(("|" in ln or "\t" in ln) for ln in top_text.splitlines())
        first_tbl_text = ""
        running_subs: list[tuple[str, ...]] = []
        for pos_in_sheet, (_, orig_idx, s) in enumerate(grp):
            if pos_in_sheet > 0:
                extra = top_text if top_text != s.text else ""
                if extra and not top_has_tbl and first_tbl_text and first_tbl_text != s.text:
                    extra = f"{extra}\n{first_tbl_text}"
                extra_by_idx[orig_idx] = extra
                if running_subs:
                    prec_subs_by_idx[orig_idx] = tuple(running_subs)
            if (
                not first_tbl_text
                and pos_in_sheet > 0
                and any(("|" in ln or "\t" in ln) for ln in s.text.splitlines())
            ):
                first_tbl_text = s.text
            for sub_r in _extract_col_subheaders_from_chunk(s.text):
                if sub_r not in running_subs:
                    running_subs.append(sub_r)

    out: list[ReadySource] = []
    passages_by_doc: dict[str, list[ReadySource]] = {}
    for idx, s in enumerate(src_list):
        if deadline is not None and time.monotonic() >= deadline:
            break
        extra = extra_by_idx.get(idx, "")
        extra_hdr = header_context(extra) if extra else None
        folded = fold_width(s.text)
        tables = parse_tables(folded, extra_header=extra)
        rs = ReadySource(
            s,
            figures_in(folded, context=extra_hdr, tables=tables),
            dates_in(folded),
            extra,
            preceding_col_subs=prec_subs_by_idx.get(idx, ()),
            doc_all_entries=doc_entries_by_doc[s.doc],
            _doc_subannual_box=doc_sub_boxes[s.doc],
            doc_passages=passages_by_doc.setdefault(s.doc, []),
            tables=tables,
        )
        rs.doc_passages.append(rs)
        rs.ensure_indexed()
        out.append(rs)
    return out


def is_primary(s: Source) -> bool:
    """A saved note, the room's own history and a file an agent wrote repeat claims; they don't prove them. Sandbox
    output counts only when the code worked on real inputs."""
    if s.server in ("memory", "history", "skills") or s.written_by_agent:
        return False
    return s.server != "sandbox" or bool(s.inputs and s.code)


def _sheet_words(text: str) -> str:
    """Lower-case words with single spaces, also from "ProForma", "FY24_Budget" and "pro-forma"."""
    return re.sub(r"(?<=[a-z])(?=[A-Z])|(?<=\d)(?=[A-Z][a-z])|[\W_]+", " ", text).strip().casefold()


def _cell_place(p: ReadySource, f: Figure) -> tuple[str, str] | None:
    ctx = p.tables.cell_context(f.start, f.end) if p.tables is not None else None
    if ctx is None or not ctx.col_index or ctx.col_index >= len(ctx.columns):
        return None
    col = ctx.columns[ctx.col_index]
    when = [(d.year, d.half, d.quarter, d.month, d.day) for d in dates_in(col)]
    for d in reversed(dates_in(col)):
        col = col[: d.start] + " " + col[d.end :]
    return _sheet_words(ctx.row_label), f"{when} {_sheet_words(col)}"
