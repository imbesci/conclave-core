from __future__ import annotations

import re
import unicodedata
from bisect import bisect_right
from dataclasses import dataclass, replace
from typing import NamedTuple

from session_svc.claims.evidence.headers import (
    HeaderContext,
    TableRowContext,
    _currencies_named,
    header_context,
)
from session_svc.claims.evidence.number_patterns import _LABEL_END_CUR_RE, _is_table_rule_line, is_unscaled
from session_svc.claims.evidence.scales import _MINOR_SCALE
from session_svc.claims.evidence.table_cells import _cell_spans, _looks_like_header_row, split_table_cells


@dataclass(frozen=True)
class _ParsedRow:
    line_start: int
    line_end: int
    spans: tuple[tuple[int, int, str], ...]
    ctx: TableRowContext
    table_idx: int = 0
    table_start: int = 0


class _TableBlock(NamedTuple):
    start: int
    end: int
    data_lines: list[int]
    has_md_rule: bool


def _parse_one_table(
    inherited: tuple[tuple[str, ...], tuple[HeaderContext, ...]],
    lines: list[tuple[int, int, str]],
    rows: list[_ParsedRow],
    banner: HeaderContext,
    table_idx: int,
    block: _TableBlock,
) -> bool:
    cols, col_hdrs = inherited
    i, data_lines, has_md_rule = block.start, block.data_lines, block.has_md_rule
    start_idx = 0
    if has_md_rule and i + 1 < block.end and _is_table_rule_line(lines[i + 1][2]):
        h_cells = split_table_cells(lines[i][2], markdown=True) or []
        cols = tuple(h_cells)
        col_hdrs = tuple(header_context(c) for c in h_cells)
        start_idx = 1
    elif data_lines:
        first_cells = split_table_cells(lines[data_lines[0]][2], markdown=has_md_rule) or []
        if _looks_like_header_row(first_cells):
            cols = tuple(first_cells)
            col_hdrs = tuple(header_context(c) for c in first_cells)
            start_idx = 1

    t_start = lines[i][0]
    added_rows = False
    for k in data_lines[start_idx:]:
        r_start, r_end, r_ln = lines[k]
        spans = _cell_spans(r_ln, r_start, markdown=has_md_rule)
        if not spans:
            continue
        c_texts = tuple(s[2] for s in spans)
        row_label = next(
            (c for c in c_texts if c and re.search(r"[A-Za-z]", c)), c_texts[0] if c_texts else ""
        )
        row_label_hdr = header_context(row_label)
        eff_banner, own_unit = banner, bool(row_label_hdr.scales or row_label_hdr.kinds)
        if own_unit:
            eff_banner = replace(row_label_hdr, currencies=row_label_hdr.currencies or banner.currencies)
        elif own_unit := bool(row_label) and is_unscaled(row_label):
            eff_banner = replace(banner, scales=banner.scales & {_MINOR_SCALE})
        row_cur = row_label_hdr.currencies
        if not row_cur and (ends := _LABEL_END_CUR_RE.search(row_label)):
            row_cur = frozenset(_currencies_named(ends["cur"]))
        rows.append(
            _ParsedRow(
                r_start,
                r_end,
                tuple(spans),
                TableRowContext(
                    eff_banner,
                    cols,
                    col_hdrs,
                    row_label,
                    c_texts,
                    row_currencies=row_cur,
                    own_unit=own_unit,
                ),
                table_idx=table_idx,
                table_start=t_start,
            )
        )
        added_rows = True
    return added_rows


def _parse_tables(text: str, extra_header: str = "") -> tuple[HeaderContext, list[_ParsedRow]]:
    """Parse every multi-row table in ``text`` (inheriting any sheet/table header from ``extra_header``)."""
    base_header = HeaderContext()
    inherited_cols: tuple[str, ...] = ()
    inherited_col_hdrs: tuple[HeaderContext, ...] = ()
    if extra_header:
        base_header = header_context(extra_header)
        for ln in extra_header.split("\n"):
            if _is_table_rule_line(ln):
                continue
            cs = split_table_cells(ln)
            if cs and _looks_like_header_row(cs):
                inherited_cols = tuple(cs)
                inherited_col_hdrs = tuple(header_context(c) for c in cs)
                break

    lines: list[tuple[int, int, str]] = []
    pos = 0
    for ln in text.split("\n"):
        lines.append((pos, pos + len(ln), ln))
        pos += len(ln) + 1

    rows: list[_ParsedRow] = []
    banner = base_header
    table_count = 0
    i = 0
    while i < len(lines):
        _, _, ln = lines[i]
        if _is_table_rule_line(ln):
            i += 1
            continue
        is_md = i + 1 < len(lines) and _is_table_rule_line(lines[i + 1][2])
        cells = split_table_cells(ln, markdown=is_md)
        if not cells:
            ln_hdr = header_context(ln)
            if ln_hdr:
                banner = ln_hdr
            i += 1
            continue

        block_end = i
        has_md_rule = False
        while block_end < len(lines):
            _, _, bln = lines[block_end]
            if _is_table_rule_line(bln):
                has_md_rule = True
                block_end += 1
                continue
            if split_table_cells(bln, markdown=has_md_rule or is_md) is None:
                break
            block_end += 1

        data_lines = [k for k in range(i, block_end) if not _is_table_rule_line(lines[k][2])]
        if len(data_lines) == 1 and not has_md_rule and not inherited_cols:
            ln_hdr = header_context(ln)
            if ln_hdr:
                banner = banner.merge(ln_hdr)
            i = block_end
            continue

        block = _TableBlock(i, block_end, data_lines, has_md_rule)
        if _parse_one_table((inherited_cols, inherited_col_hdrs), lines, rows, banner, table_count, block):
            table_count += 1
        i = block_end
    return banner, rows


def table_context_for(source: str, quote: str = "", *, extra_header: str = "") -> TableRowContext:
    """Return the table scale, currency, column headers, and row label that travel with ``quote`` taken from ``source``.

    Used by Verification, Review Grids, and Monitors so every row taken from a table keeps its table context.
    """
    banner, rows = _parse_tables(source, extra_header=extra_header)
    if not rows:
        hdr = header_context(extra_header).merge(header_context(source))
        return TableRowContext(header=hdr)
    nq = normalize(quote)
    if nq:
        for r in rows:
            line = source[r.line_start : r.line_end]
            if nq in normalize(line) or normalize(line) in nq:
                return r.ctx
        first_line = normalize(quote.split("\n")[0])
        if first_line:
            for r in rows:
                line = source[r.line_start : r.line_end]
                if first_line in normalize(line) or normalize(line) in first_line:
                    return r.ctx
    hdr = banner or header_context(extra_header).merge(header_context(source))
    return TableRowContext(header=hdr, columns=rows[0].ctx.columns, col_headers=rows[0].ctx.col_headers)


@dataclass(frozen=True)
class TableIndex:
    """Parsed multi-row tables for one source text, indexed by line offset for O(log R) cell lookup."""

    banner: HeaderContext
    rows: tuple[_ParsedRow, ...]
    line_starts: tuple[int, ...]

    def cell_context(self, start: int, end: int) -> TableRowContext | None:
        if not self.rows:
            return None
        idx = bisect_right(self.line_starts, start) - 1
        if idx < 0:
            return None
        r = self.rows[idx]
        if r.line_start <= start and end <= r.line_end:
            for col_idx, (cs, ce, _) in enumerate(r.spans):
                if cs <= start and end <= ce:
                    return replace(r.ctx, header=r.ctx.cell_header(col_idx), col_index=col_idx)
            return r.ctx
        return None

    def cell_header(
        self, start: int, end: int, fallback: HeaderContext, context: HeaderContext | None
    ) -> HeaderContext:
        if self.rows:
            idx = bisect_right(self.line_starts, start) - 1
            if idx >= 0:
                r = self.rows[idx]
                if r.line_start <= start and end <= r.line_end:
                    for col_idx, (cs, ce, _) in enumerate(r.spans):
                        if cs <= start and end <= ce:
                            h = r.ctx.cell_header(col_idx)
                            return h.merge(context) if context and r.ctx.takes_outer_scale(col_idx) else h
                    return r.ctx.header.merge(context) if context else r.ctx.header
        return fallback


def parse_tables(text: str, extra_header: str = "") -> TableIndex:
    """Parse every multi-row table in ``text`` once for repeated cell lookups."""
    banner, rows = _parse_tables(text, extra_header=extra_header)
    return TableIndex(banner, tuple(rows), tuple(r.line_start for r in rows))


def table_cell_context(
    source: str, start: int, end: int, *, extra_header: str = ""
) -> TableRowContext | None:
    """If ``[start:end]`` sits inside a table cell of ``source``, return its ``TableRowContext`` with ``col_index`` set."""
    return parse_tables(source, extra_header=extra_header).cell_context(start, end)


def normalize(text: str) -> str:
    """Fold case, quotes, dashes, ligatures, soft hyphens and spacing, which differ between a PDF and a quote of it."""
    t = unicodedata.normalize("NFKC", text or "").replace("\u00ad", "")
    t = t.translate(
        str.maketrans({"‘": "'", "’": "'", "“": '"', "”": '"', "–": "-", "—": "-", "−": "-", "‐": "-"})
    )
    t = re.sub(r"(\w)-\s*\n\s*(\w)", r"\1\2", t)
    return re.sub(r"\s+", " ", t).strip().casefold()
