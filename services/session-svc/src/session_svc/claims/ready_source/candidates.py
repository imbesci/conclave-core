from __future__ import annotations

from bisect import bisect_left, bisect_right
from decimal import Decimal
from functools import cached_property
from typing import TYPE_CHECKING

from session_svc.claims.claim_subject import _topic_stems
from session_svc.claims.clauses import _clause, _has_exclusion, _has_negation
from session_svc.claims.evidence.dates import DateMention, dates_in
from session_svc.claims.evidence.figures import Figure
from session_svc.claims.evidence.sources import Source
from session_svc.claims.evidence.tables import parse_tables
from session_svc.claims.excerpts import _stem, _words
from session_svc.claims.hits.positions import _INDEX_MAX, _WORD_ALPHA_RE, _HitSubject
from session_svc.claims.ready_source.tables import _sheet_words
from session_svc.claims.subjects.names import names_in

if TYPE_CHECKING:
    from session_svc.claims.ready_source.source import ReadySource


class Candidates:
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


def is_primary(s: Source) -> bool:
    """A saved note, the room's own history and a file an agent wrote repeat claims; they don't prove them. Sandbox
    output counts only when the code worked on real inputs."""
    if s.server in ("memory", "history", "skills") or s.written_by_agent:
        return False
    return s.server != "sandbox" or bool(s.inputs and s.code)


def _cell_place(p: ReadySource, f: Figure) -> tuple[str, str] | None:
    ctx = p.tables.cell_context(f.start, f.end) if p.tables is not None else None
    if ctx is None or not ctx.col_index or ctx.col_index >= len(ctx.columns):
        return None
    col = ctx.columns[ctx.col_index]
    when = [(d.year, d.half, d.quarter, d.month, d.day) for d in dates_in(col)]
    for d in reversed(dates_in(col)):
        col = col[: d.start] + " " + col[d.end :]
    return _sheet_words(ctx.row_label), f"{when} {_sheet_words(col)}"
