from __future__ import annotations

import re
from functools import lru_cache

from session_svc.claims.excerpts import _stem
from session_svc.claims.hits.headings import _HEADING_SETEXT_RE, _TABLE_RULE_ROW_RE, _parse_atx_heading
from session_svc.claims.hits.positions import _base_sheet_name, _HitMeta
from session_svc.claims.notes.benign import _is_benign_non_qualifier_sentence
from session_svc.claims.notes.framing import _split_any_pipe_or_tab_row
from session_svc.claims.notes.patterns import _NOTES_HEADING_RE, _QUALIFIER_CAVEAT_RE, _SHORT_LABEL_VERB_RE
from session_svc.claims.notes.table_rows import (
    _is_clean_column_header_row,
    _is_clean_numeric_table_row,
    _table_row_has_unexplained_qualifier,
)
from session_svc.claims.scope.passages import _PROSE_SCOPE_IGNORE, _has_metric_figure


@lru_cache(maxsize=128)
def _scan_doc_block_lines(
    blk: str, is_notes_sheet: bool
) -> tuple[tuple[tuple[int, int, str, bool, bool], ...], tuple[frozenset[str], ...], bool]:
    """M-1 (v20) + Low 1 + Low 3: Pre-scan a document block ONCE so repeated claims on 20k-row tables pay O(1):
    - Clean numeric data rows are skipped; caveat-labeled numeric rows deduplicate into `caveat_data_stems`,
      failing CLOSED (`caveat_overflow=True`) if >256 distinct caveat stems appear!
    - A top-of-block table row (or row directly above `|---|`) is ONLY exempted as a column header if a clean
      numeric data row actually follows it in the SAME contiguous table block (no blank line in between!), so
      standalone qualifier rows separated by a blank line, in another chunk, or on a `Cover` sheet (`| Status |
      Actual | Draft |`, `| Currency | USD | EUR |`, `| Scenario | Stress |`, `| Audit status | Not audited |`)
      are NEVER misclassified as column headers!"""
    raw_lines = blk.splitlines(keepends=True)
    n_lns = len(raw_lines)
    is_tbl_flags = [bool((s := raw_ln.strip()) and ("|" in raw_ln or "\t" in s)) for raw_ln in raw_lines]
    is_rule_flags = [
        bool(is_tbl_flags[i] and _TABLE_RULE_ROW_RE.match(raw_lines[i].strip())) for i in range(n_lns)
    ]
    first_data_in_run: list[int] = [-1] * n_lns
    parsed_tbl_cells: dict[int, list[str]] = {}
    i_r = 0
    while i_r < n_lns:
        if not is_tbl_flags[i_r]:
            i_r += 1
            continue
        run_lo = i_r
        while i_r < n_lns and is_tbl_flags[i_r]:
            i_r += 1
        run_hi = i_r
        first_d = -1
        for k in range(run_lo, run_hi):
            if is_rule_flags[k]:
                continue
            rc = _split_any_pipe_or_tab_row(raw_lines[k].rstrip("\r\n"))
            parsed_tbl_cells[k] = rc
            if first_d < 0 and _is_clean_numeric_table_row(rc):
                first_d = k
        if first_d >= 0:
            for k in range(run_lo, run_hi):
                first_data_in_run[k] = first_d

    out: list[tuple[int, int, str, bool, bool]] = []
    caveat_stems_seen: set[frozenset[str]] = set()
    caveat_overflow = False
    pos = 0
    in_notes_heading = is_notes_sheet
    prev_was_tbl = False
    for idx_l, raw_ln in enumerate(raw_lines):
        ln_lo = pos
        ln_hi = pos + len(raw_ln)
        pos = ln_hi
        ln_body = raw_ln.rstrip("\r\n")
        ln_strip = ln_body.strip()
        if not ln_strip:
            prev_was_tbl = False
            continue
        if is_tbl_flags[idx_l]:
            if is_rule_flags[idx_l]:
                prev_was_tbl = True
                continue
            next_is_rule = idx_l + 1 < n_lns and is_rule_flags[idx_l + 1]
            first_d = first_data_in_run[idx_l]
            is_top_or_rule = (first_d > idx_l) and ((not prev_was_tbl) or next_is_rule)
            prev_was_tbl = True
            if in_notes_heading:
                out.append((ln_lo, ln_hi, ln_body, True, is_top_or_rule))
                continue
            raw_cells = parsed_tbl_cells[idx_l]
            if _is_clean_numeric_table_row(raw_cells):
                if _QUALIFIER_CAVEAT_RE.search(raw_cells[0]):
                    lbl_stems = frozenset(
                        (_stem(w.casefold()) if w.isalpha() and len(w) >= 4 else w.casefold())
                        for w in re.findall(r"[^\W_]+", raw_cells[0])
                        if w.casefold() not in _PROSE_SCOPE_IGNORE and not w.isdigit()
                    )
                    if lbl_stems and lbl_stems not in caveat_stems_seen:
                        if len(caveat_stems_seen) >= 256:
                            caveat_overflow = True
                        else:
                            caveat_stems_seen.add(lbl_stems)
                continue
            if _is_clean_column_header_row(raw_cells, is_block_top_or_before_rule=is_top_or_rule):
                continue
            out.append((ln_lo, ln_hi, ln_body, True, is_top_or_rule))
        else:
            prev_was_tbl = False
            atx = _parse_atx_heading(ln_body)
            if atx is not None:
                in_notes_heading = bool(_NOTES_HEADING_RE.search(atx[1].strip()))
            elif _NOTES_HEADING_RE.search(ln_strip) and len(ln_strip) <= 80:
                in_notes_heading = True
            out.append((ln_lo, ln_hi, ln_body, False, False))
    return tuple(out), tuple(caveat_stems_seen), caveat_overflow


def _check_sheet_entries(
    hit_metric_sets,
    meta: _HitMeta,
    hit_spans: list[tuple[int, int]],
    hit_line_ranges: list[tuple[int, int]],
    sec_lo,
    sec_hi,
    hit_lo,
    meta_base_sheet,
    title_echo,
):
    entries = (
        meta.doc_all_entries
        if meta.doc_all_entries
        else ((meta.title, _base_sheet_name(meta.sheet), meta.source_text),)
    )
    checked_hit_blk = False
    for _et, e_sheet, blk in entries:
        if not blk:
            continue
        is_hit_blk = (not checked_hit_blk) and (blk == meta.source_text)
        if is_hit_blk:
            checked_hit_blk = True
        same_sheet = bool(meta_base_sheet) and e_sheet.casefold() == meta_base_sheet
        is_notes_sheet = bool(e_sheet and _NOTES_HEADING_RE.search(e_sheet))
        cur_heading_is_notes = is_notes_sheet
        lines_to_check, caveat_data_stems, caveat_overflow = _scan_doc_block_lines(blk, is_notes_sheet)
        if caveat_overflow:
            return True
        for lbl_stems in caveat_data_stems:
            if any(bool(ms) and (lbl_stems & ms) for ms in hit_metric_sets):
                return True
        for ln_lo, ln_hi, ln_body, is_tbl_ln, is_top_or_rule in lines_to_check:
            ln_strip = ln_body.strip()
            if is_tbl_ln:
                if is_hit_blk and any(
                    ln_lo <= r_lo < ln_hi or r_lo <= ln_lo < r_hi for r_lo, r_hi in hit_line_ranges
                ):
                    continue
                if _table_row_has_unexplained_qualifier(
                    ln_body,
                    hit_metric_sets=hit_metric_sets,
                    is_notes_sheet=(is_notes_sheet or cur_heading_is_notes),
                    is_block_top_or_before_rule=is_top_or_rule,
                ):
                    return True
                continue
            if title_echo and ln_strip.casefold() == title_echo:
                continue
            atx = _parse_atx_heading(ln_body)
            if atx is not None:
                h_txt = atx[1].strip()
                cur_heading_is_notes = bool(_NOTES_HEADING_RE.search(h_txt))
                if (
                    h_txt
                    and (
                        _QUALIFIER_CAVEAT_RE.search(h_txt)
                        or _has_metric_figure(h_txt)
                        or _SHORT_LABEL_VERB_RE.search(h_txt)
                        or len(re.findall(r"[^\W_]+", h_txt)) > 8
                    )
                    and not _is_benign_non_qualifier_sentence(
                        h_txt, hit_metric_sets=hit_metric_sets, is_before_hits=False
                    )
                ):
                    return True
                continue
            if _HEADING_SETEXT_RE.match(ln_strip):
                continue
            if (
                is_hit_blk
                and not (sec_lo <= ln_lo < sec_hi)
                and not ln_strip.endswith((".", "!", "?"))
                and len(ln_strip) <= 80
                and not _SHORT_LABEL_VERB_RE.search(ln_strip)
                and not _QUALIFIER_CAVEAT_RE.search(ln_strip)
                and not _has_metric_figure(ln_strip)
            ):
                if _NOTES_HEADING_RE.search(ln_strip):
                    cur_heading_is_notes = True
                continue
            in_hit_sec = is_hit_blk and (sec_lo <= ln_lo < sec_hi)
            strict_here = in_hit_sec or same_sheet or cur_heading_is_notes
            for m_s in re.finditer(r"[^.!?\n]+(?:[.!?]+|$)", ln_body):
                s_lo = ln_lo + m_s.start()
                s_hi = ln_lo + m_s.end()
                if is_hit_blk and any(s_lo < b1 and s_hi > b0 for b0, b1 in hit_spans):
                    continue
                sp = m_s.group(0).strip()
                if not sp:
                    continue
                before_here = is_hit_blk and in_hit_sec and (s_hi <= hit_lo)
                if not _is_benign_non_qualifier_sentence(
                    sp,
                    hit_metric_sets=hit_metric_sets,
                    is_before_hits=before_here,
                    allow_other_section_metric=(not strict_here),
                ):
                    return True


def _check_one_meta(
    hit_metric_sets,
    meta: _HitMeta,
    other_same_src: _HitMeta | None,
) -> bool:
    if not meta.source_text:
        return False
    hit_spans: list[tuple[int, int]] = []
    if not meta.in_table and meta.hit_sent_bounds[0] >= 0:
        hit_spans.append(meta.hit_sent_bounds)
    if other_same_src is not None and not other_same_src.in_table and other_same_src.hit_sent_bounds[0] >= 0:
        hit_spans.append(other_same_src.hit_sent_bounds)
    hit_line_ranges: list[tuple[int, int]] = []
    for hm in (meta, other_same_src):
        if hm is not None and hm.in_table and hm.hit_start >= 0:
            h_lo = hm.source_text.rfind("\n", 0, hm.hit_start) + 1
            h_hi = hm.source_text.find("\n", hm.hit_end)
            hit_line_ranges.append((h_lo, len(hm.source_text) if h_hi < 0 else h_hi))
    sec_lo, sec_hi = meta.sec_bounds if meta.sec_bounds[1] > 0 else (0, len(meta.source_text))
    hit_lo = min(
        (b[0] for b in hit_spans),
        default=(meta.table_start if meta.in_table and meta.table_start >= 0 else meta.hit_start),
    )
    meta_base_sheet = _base_sheet_name(meta.sheet).casefold()
    title_echo = f"title: {meta.title.strip()}".casefold() if meta.title and meta.title.strip() else ""
    decided = _check_sheet_entries(
        hit_metric_sets, meta, hit_spans, hit_line_ranges, sec_lo, sec_hi, hit_lo, meta_base_sheet, title_echo
    )
    if decided is not None:
        return decided
    return False


def _doc_has_unexplained_context(
    meta1: _HitMeta,
    meta2: _HitMeta,
    *,
    claim_allow1: frozenset[str],
    claim_allow2: frozenset[str],
) -> bool:
    """M-1 + M-3 + Low 2 + Low 3 (reversed default, document-wide): Defer whenever ANY unexplained prose sentence,
    heading caveat, or non-numeric pipe/tab table row sits ANYWHERE in the document — above/below tables, earlier/later
    paragraphs, blank-row uploader chunks (`P&L · rows 5-5`), under `## Notes`, or on a `Notes` sheet! Cached block
    pre-scan + deduplicated numeric-row caveat stems keep 40 claims on 20k-row tables well under 0.5 s."""
    hit_metric_sets = tuple(
        frozenset(
            _stem(w) if w.isalpha() and len(w) >= 4 else w for w in aset if w not in _PROSE_SCOPE_IGNORE
        )
        for aset in (claim_allow1, claim_allow2)
        if aset
    )

    if meta1.source_idx == meta2.source_idx:
        return _check_one_meta(hit_metric_sets, meta1, meta2)
    return _check_one_meta(hit_metric_sets, meta1, None) or _check_one_meta(hit_metric_sets, meta2, None)
