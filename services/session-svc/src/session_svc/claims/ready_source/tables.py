from __future__ import annotations

import re
import time
from collections.abc import Sequence
from functools import cached_property

from session_svc.claims.hits.positions import _base_sheet_name
from session_svc.claims.hits.tables import _build_table_block_index
from session_svc.claims.periods.comparing import _text_has_non_annual_period
from session_svc.claims.periods.patterns import _STANDALONE_QTR_FACT_RE


class TableFacts:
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


def _sheet_words(text: str) -> str:
    """Lower-case words with single spaces, also from "ProForma", "FY24_Budget" and "pro-forma"."""
    return re.sub(r"(?<=[a-z])(?=[A-Z])|(?<=\d)(?=[A-Z][a-z])|[\W_]+", " ", text).strip().casefold()
