from __future__ import annotations

import re
import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from session_svc.claims.evidence.dates import dates_in
from session_svc.claims.evidence.figures import figures_in
from session_svc.claims.evidence.table_cells import split_table_cells
from session_svc.claims.evidence.tables import TableIndex, parse_tables
from session_svc.claims.hits.headings import _TABLE_RULE_ROW_RE
from session_svc.claims.scope.passages import _PURE_UNIT_CAPTION_RE, _norm_scope_tokens, _strip_dates_only

_DURATION_PHRASE_RE = re.compile(
    r"\b\d+(?:\.\d+)?\s*(?:months?|mos?\.?|mths?\.?|weeks?|wks?\.?|days?|quarters?|qtrs?|years?|yrs?)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class _TableBlock:
    table_start: int
    captions: tuple[str, ...]
    non_data_prefix: tuple[int, ...]
    top_col_subheaders: tuple[tuple[str, ...], ...]
    row_sec_rows: tuple[tuple[tuple[str, ...], ...], ...]
    col_is_hdr_val: tuple[bool, ...]
    label_counts: dict[str, int]
    footnotes: tuple[str, ...] = ()


@dataclass(frozen=True)
class _TableBlockIndex:
    blocks: tuple[_TableBlock, ...]
    row_lookup: dict[int, tuple[int, int]]


_PURE_NUMERIC_CELL_RE = re.compile(
    r"^(?:[-—–]+|n/?a|n\.a\.|nil|nm|n\.m\.|"
    r"\(?\s*(?:(?:US|CA|AU|HK|NZ|SG|USD|EUR|GBP|CHF|JPY|CAD|AUD)?[$€£¥]|[+\-−])?\s*"
    r"\d[\d,]*(?:\.\d+)?\s*(?:%|bps|bp|x|times|turns?|[kmbt]n?|mm)?\s*\)?)$",
    re.IGNORECASE,
)


_EXPLICIT_VALUE_CELL_RE = re.compile(
    r"^(?:[-—–]+|n/?a|n\.a\.|nil|nm|n\.m\.|"
    r"\(?\s*(?:(?:US|CA|AU|HK|NZ|SG|USD|EUR|GBP|CHF|JPY|CAD|AUD)?[$€£¥])\s*[+\-−]?\s*\d[\d,]*(?:\.\d+)?\s*(?:[kmbt]n?|mm)?\s*\)?|"
    r"\(?\s*[+\-−]?\s*\d[\d,]*(?:\.\d+)?\s*(?:%|bps|bp|x|times|turns?|[kmbt]n?|mm)\s*\)?)$",
    re.IGNORECASE,
)


_BARE_YEAR_CELL_RE = re.compile(r"^(?:19|20)\d\d$")


def _is_pure_metric_value_cell(cell: str) -> bool:
    s = cell.strip()
    if not s:
        return True
    return bool(_PURE_NUMERIC_CELL_RE.fullmatch(s))


def _is_explicit_metric_value_cell(cell: str) -> bool:
    s = cell.strip()
    if not s:
        return True
    return bool(_EXPLICIT_VALUE_CELL_RE.fullmatch(s))


def _is_table_cells_data_row(cells: tuple[str, ...]) -> bool:
    """Fast O(cols) check: True only for ordinary metric data rows (at least one non-date numeric value in
    `cells[1:]`, and not a merged-cell banner where every cell repeats column 0)."""
    if len(cells) < 2:
        return False
    c0 = cells[0].strip()
    rest = [c.strip() for c in cells[1:]]
    if c0 and all(c.casefold() == c0.casefold() for c in rest):
        return False
    for c in rest:
        if not c or not any(ch.isdigit() for ch in c):
            continue
        if _PURE_NUMERIC_CELL_RE.fullmatch(c) and not _BARE_YEAR_CELL_RE.fullmatch(c) and not c.strip("-—–"):
            continue
        if _PURE_NUMERIC_CELL_RE.fullmatch(c) and not _BARE_YEAR_CELL_RE.fullmatch(c):
            return True
        if figures_in(_DURATION_PHRASE_RE.sub(" ", _strip_dates_only(c))):
            return True
    return False


def _table_captions_above(text: str, table_start: int) -> tuple[str, ...]:
    """O(1) per table: collect up to 3 non-empty non-heading caption lines directly above `table_start`."""
    if table_start <= 0:
        return ()
    lo = max(0, table_start - 1024)
    prev_chunk = text[lo:table_start]
    prev_lines = prev_chunk.splitlines()
    caps: list[str] = []
    blanks = 0
    for raw_ln in reversed(prev_lines):
        cln = raw_ln.strip()
        if not cln:
            blanks += 1
            if blanks >= 2:
                break
        elif cln.startswith("#") or "|" in cln or "\t" in raw_ln:
            break
        elif cln.endswith("."):
            blanks = 0
        else:
            caps.append(cln)
            blanks = 0
            if len(caps) >= 3:
                break
    caps.reverse()
    return tuple(caps)


def _extract_col_subheaders_from_chunk(chunk_text: str) -> list[tuple[str, ...]]:
    """H-1: Extract non-data column sub-header rows (including standalone 1-line `| US | EU |` chunks created when
    real spreadsheet uploads split around blank rows) while ignoring pure date-header rows (`Metric | 2023 | 2024`)."""
    out: list[tuple[str, ...]] = []
    eh_tables = parse_tables(chunk_text)
    if eh_tables.rows:
        last_col_sub: tuple[str, ...] | None = None
        seen_data = False
        for eh_pr in eh_tables.rows:
            cells = eh_pr.ctx.cells
            if _is_table_cells_data_row(cells):
                seen_data = True
                continue
            if any(c.strip() for c in cells[1:]) and any(_norm_scope_tokens(c) for c in cells[1:]):
                if not seen_data and len(out) < 4:
                    out.append(cells)
                last_col_sub = cells
        if last_col_sub is not None and last_col_sub not in out:
            out.append(last_col_sub)
    else:
        for raw_ln in chunk_text.splitlines():
            ln = raw_ln.strip()
            if not ln or _TABLE_RULE_ROW_RE.match(ln):
                continue
            cs = split_table_cells(raw_ln)
            if not cs or len(cs) < 2:
                continue
            cells = tuple(cs)
            if _is_table_cells_data_row(cells):
                continue
            if (
                any(c.strip() for c in cells[1:])
                and any(_norm_scope_tokens(c) for c in cells[1:])
                and cells not in out
                and len(out) < 4
            ):
                out.append(cells)
    return out


def _table_footnotes_below(text: str, table_end: int) -> tuple[str, ...]:
    """M-3: Collect non-heading, non-table footnote/note lines sitting directly underneath a table (up to the next
    table or heading)."""
    if table_end < 0 or table_end >= len(text):
        return ()
    tail = text[table_end : min(len(text), table_end + 4_096)]
    out: list[str] = []
    for raw_ln in tail.splitlines():
        ln = raw_ln.strip()
        if not ln:
            continue
        if ln.startswith("#") or "|" in ln or "\t" in ln:
            break
        out.append(ln)
        if len(out) >= 8:
            break
    return tuple(out)


def _is_pure_unit_subrow(cells: tuple[str, ...]) -> bool:
    """L-1: True when `cells[1:]` holds only unit markers (`$M`, `%`, `$000s`) so it never overwrites `| | US | EU |`."""
    non_empty = [c.strip() for c in cells[1:] if c.strip()]
    return bool(non_empty) and all(_PURE_UNIT_CAPTION_RE.match(c) for c in non_empty)


def _index_table_blocks(
    text: str,
    deadline: float | None,
    eh_top_subs: list[tuple[str, ...]],
    grouped: dict[int, list[Any]],
    order: list[int],
) -> _TableBlockIndex:
    blocks: list[_TableBlock] = []
    row_lookup: dict[int, tuple[int, int]] = {}
    for orig_tidx in order:
        if deadline is not None and time.monotonic() >= deadline:
            break
        t_rows = grouped[orig_tidx]
        t_idx = len(blocks)
        t_start = t_rows[0].table_start
        t_end = t_rows[-1].line_end
        caps = _table_captions_above(text, t_start)
        fnotes = _table_footnotes_below(text, t_end)
        cols = t_rows[0].ctx.columns
        col_hdrs = t_rows[0].ctx.col_headers
        col_is_hdr_val = tuple(
            ci > 0 and (bool(dates_in(c)) or (ci < len(col_hdrs) and bool(col_hdrs[ci])))
            for ci, c in enumerate(cols)
        )

        prefix: list[int] = [0]
        top_col_subs: list[tuple[str, ...]] = list(eh_top_subs) if (t_idx == 0 and eh_top_subs) else []
        top_col_subs_seen: set[tuple[str, ...]] = set(top_col_subs)
        seen_data = False
        cur_nd_run: list[tuple[str, ...]] = []
        active_col_sub_rows: list[tuple[str, ...]] = []
        active_col_sub_seen: set[tuple[str, ...]] = set()
        frozen_sec: tuple[tuple[str, ...], ...] = ()
        row_sec_rows: list[tuple[tuple[str, ...], ...]] = []
        label_counts: dict[str, int] = {}
        blk_lookup: dict[int, tuple[int, int]] = {}
        timed_out = False

        for r_idx, pr in enumerate(t_rows):
            if (r_idx & 255) == 0 and deadline is not None and time.monotonic() >= deadline:
                timed_out = True
                break
            blk_lookup[pr.line_start] = (t_idx, r_idx)
            cells = pr.ctx.cells
            is_data = _is_table_cells_data_row(cells)
            prefix.append(prefix[-1] + (0 if is_data else 1))
            if not is_data:
                if any(c.strip() for c in cells[1:]):
                    if not seen_data and cells not in top_col_subs_seen and len(top_col_subs) < 64:
                        top_col_subs_seen.add(cells)
                        top_col_subs.append(cells)
                    if (
                        not _is_pure_unit_subrow(cells)
                        and cells not in active_col_sub_seen
                        and len(active_col_sub_rows) < 64
                    ):
                        active_col_sub_seen.add(cells)
                        active_col_sub_rows.append(cells)
                cur_nd_run.append(cells)
                if len(cur_nd_run) > 3:
                    cur_nd_run = cur_nd_run[-3:]
                row_sec_rows.append(())
            else:
                if cur_nd_run:
                    merged_sec = [r for r in active_col_sub_rows if r not in cur_nd_run] + list(cur_nd_run)
                    frozen_sec = tuple(merged_sec)
                    cur_nd_run = []
                seen_data = True
                row_sec_rows.append(frozen_sec)
                lbl_key = " ".join(pr.ctx.row_label.split()).casefold() if pr.ctx.row_label else ""
                if lbl_key:
                    label_counts[lbl_key] = label_counts.get(lbl_key, 0) + 1

        if timed_out:
            return _TableBlockIndex(tuple(blocks), row_lookup)

        blocks.append(
            _TableBlock(
                table_start=t_start,
                captions=caps,
                non_data_prefix=tuple(prefix),
                top_col_subheaders=tuple(top_col_subs),
                row_sec_rows=tuple(row_sec_rows),
                col_is_hdr_val=col_is_hdr_val,
                label_counts=label_counts,
                footnotes=fnotes,
            )
        )
        row_lookup.update(blk_lookup)
    return _TableBlockIndex(tuple(blocks), row_lookup)


def _build_table_block_index(
    text: str,
    tables: TableIndex | None,
    *,
    extra_header: str = "",
    preceding_col_subs: Sequence[tuple[str, ...]] = (),
    preceding_sheet_texts: Sequence[str] = (),
    deadline: float | None = None,
) -> _TableBlockIndex:
    """H-1 + H-2 + M-1 + M-3 + L-1 + L-3: Build table-block index directly from `TableIndex.rows` in O(R) time &
    O(R) memory, inheriting order-independent uncapped `preceding_col_subs`, updating `row_lookup` atomically after
    `blocks.append` (M-1), keeping scope sub-headers across unit rows & >3 section rows (L-1), and collecting table
    footnotes underneath (M-3)."""
    if tables is None or not tables.rows:
        return _TableBlockIndex((), {})

    eh_top_subs: list[tuple[str, ...]] = list(preceding_col_subs)
    if not eh_top_subs:
        prev_chunks: list[str] = (
            list(preceding_sheet_texts) if preceding_sheet_texts else ([extra_header] if extra_header else [])
        )
        for ch_txt in prev_chunks:
            if not ch_txt:
                continue
            for sub_r in _extract_col_subheaders_from_chunk(ch_txt):
                if sub_r not in eh_top_subs:
                    eh_top_subs.append(sub_r)

    grouped: dict[int, list[Any]] = {}
    order: list[int] = []
    for pr in tables.rows:
        if pr.table_idx not in grouped:
            grouped[pr.table_idx] = []
            order.append(pr.table_idx)
        grouped[pr.table_idx].append(pr)

    return _index_table_blocks(text, deadline, eh_top_subs, grouped, order)
