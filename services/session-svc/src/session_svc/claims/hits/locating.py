from __future__ import annotations

import re

from session_svc.claims.clauses import _SENT_BREAK_RE, _SENT_STOP_RE
from session_svc.claims.evidence.figures import figures_in, fold_width
from session_svc.claims.evidence.table_cells import split_table_cells
from session_svc.claims.hits.positions import _base_sheet_name, _HitMeta
from session_svc.claims.hits.tables import _is_explicit_metric_value_cell, _is_pure_metric_value_cell
from session_svc.claims.notes.patterns import (
    _CLEAN_METRIC_CLAUSE_RE,
    _FOOTNOTE_MARKER_RE,
    _PRE_VALUE_APPROX_RE,
    _PROSE_VALUE_MARKER_RE,
)
from session_svc.claims.ready_source.hit_ref import _HitRef


def _hit_sentence_bounds(
    text: str, start: int, end: int, *, sec_lo: int, sec_hi: int
) -> tuple[str, str, tuple[int, int]]:
    """M-1 + M-3: Return `(lead_in_prefix, full_sentence, (sent_lo, sent_hi))`, expanding across single-newline
    prose line wraps (`Cash was $100M\\nAt the wholesale arm, up 5%.`, `$250M in FY2024\\nPro forma for the $30M Acme
    deal.`, numbered continuations `1. at the wholesale arm`, tab-indented `- at the...`, and bold `**Wholesale arm only**`)."""
    line_lo = text.rfind("\n", sec_lo, start) + 1
    line_lo = max(line_lo, sec_lo)
    line_hi = text.find("\n", end, sec_hi)
    line_hi = sec_hi if line_hi < 0 else line_hi
    if "|" in text[line_lo:line_hi] or "\t" in text[line_lo:line_hi].strip():
        return "", "", (line_lo, line_hi)

    para_lo = line_lo
    while para_lo > sec_lo:
        prev_end = para_lo - 1
        prev_lo = text.rfind("\n", sec_lo, prev_end) + 1
        prev_lo = max(prev_lo, sec_lo)
        prev_ln = text[prev_lo:prev_end].strip()
        if not prev_ln or "|" in prev_ln or "\t" in prev_ln or prev_ln.startswith("#"):
            break
        if prev_ln.endswith((".", "!", "?")):
            break
        para_lo = prev_lo

    starts_as_bullet = text[line_lo:line_hi].lstrip().startswith(("- ", "* ", "• "))
    para_hi = line_hi
    while para_hi < sec_hi:
        cur_ln = text[para_lo:para_hi].rstrip()
        if cur_ln.endswith((".", "!", "?")):
            break
        nxt_start = para_hi + 1
        if nxt_start >= sec_hi:
            break
        nxt_end = text.find("\n", nxt_start, sec_hi)
        nxt_end = sec_hi if nxt_end < 0 else nxt_end
        nxt_ln = text[nxt_start:nxt_end].strip()
        if not nxt_ln or "|" in nxt_ln or "\t" in nxt_ln or nxt_ln.startswith("#"):
            break
        is_bullet_nxt = nxt_ln.startswith(("- ", "* ", "• "))
        if is_bullet_nxt:
            bullet_body = nxt_ln[2:].strip()
            if starts_as_bullet or (
                bullet_body and _CLEAN_METRIC_CLAUSE_RE.fullmatch(bullet_body.rstrip(".!?").strip())
            ):
                break
        elif _CLEAN_METRIC_CLAUSE_RE.fullmatch(nxt_ln.rstrip(".!?").strip()) or re.match(
            r"^[A-Za-z][A-Za-z0-9 &/'’()-]{0,35}\s*:\s*[$€£¥+\-−]?\d", nxt_ln
        ):
            break
        para_hi = nxt_end

    sent_lo = max((m.end() for m in _SENT_BREAK_RE.finditer(text, para_lo, start)), default=para_lo)
    stop = _SENT_STOP_RE.search(text, end, para_hi)
    sent_hi = stop.end() if stop else para_hi
    full_sent = text[sent_lo:sent_hi].strip()
    first_fig = next(
        (
            f
            for f in figures_in(full_sent)
            if f.has_unit or f.has_currency or f.kind != "amount" or f.step < 1 or abs(f.value) >= 1000
        ),
        None,
    )
    hit_sent = (full_sent[: first_fig.start] if first_fig is not None else full_sent).strip()
    return hit_sent, full_sent, (sent_lo, sent_hi)


def _cell_context(cell_ctx, top_col_subs, sec_rows, col_is_hdr_val):
    non_metric_cells: list[tuple[int, str]] = []
    if cell_ctx is not None and cell_ctx.cells:
        for ci, cval in enumerate(cell_ctx.cells):
            if ci == 0 or ci == cell_ctx.col_index:
                continue
            cv = cval.strip()
            if not cv:
                continue
            hdr_val = ci < len(col_is_hdr_val) and col_is_hdr_val[ci]
            if hdr_val and _is_pure_metric_value_cell(cv):
                continue
            if _is_explicit_metric_value_cell(cv):
                continue
            non_metric_cells.append((ci, cv))

    col_subs: list[str] = []
    sec_banners: list[str] = []
    if cell_ctx is not None:
        seen_sub_rows: set[tuple[str, ...]] = set()
        for sub_r in (*top_col_subs, *sec_rows):
            if sub_r in seen_sub_rows:
                continue
            seen_sub_rows.add(sub_r)
            if cell_ctx.col_index is not None and cell_ctx.col_index < len(sub_r):
                sc = sub_r[cell_ctx.col_index].strip()
                if sc:
                    col_subs.append(sc)
        for sub_r in sec_rows:
            if sub_r and sub_r[0].strip():
                sec_banners.append(sub_r[0].strip())
    return non_metric_cells, col_subs, sec_banners


def _raw_labels(p, s, hit, cell_ctx, col_name, row_label, tbl_start):
    raw_col_name = col_name
    raw_row_label = row_label
    value_marker = ""
    if cell_ctx is not None:
        raw_line_lo = s.text.rfind("\n", 0, hit.start) + 1
        raw_line_hi = s.text.find("\n", hit.end)
        raw_line = s.text[raw_line_lo : (len(s.text) if raw_line_hi < 0 else raw_line_hi)]
        raw_row_cells = split_table_cells(raw_line)
        if raw_row_cells:
            if raw_row_cells[0].strip() and " ".join(fold_width(raw_row_cells[0]).split()) == " ".join(
                fold_width(row_label).split()
            ):
                raw_row_label = raw_row_cells[0].strip()
            if (
                cell_ctx.col_index is not None
                and cell_ctx.col_index < len(raw_row_cells)
                and cell_ctx.col_index < len(cell_ctx.cells)
                and " ".join(fold_width(raw_row_cells[cell_ctx.col_index]).split())
                == " ".join(fold_width(cell_ctx.cells[cell_ctx.col_index]).split())
            ):
                c_strip = raw_row_cells[cell_ctx.col_index].strip()
                vm = _FOOTNOTE_MARKER_RE.search(c_strip)
                if vm is not None and vm.start() > 0:
                    value_marker = vm.group(0).strip()
        if not value_marker and cell_ctx.col_index is not None and cell_ctx.col_index < len(cell_ctx.cells):
            c_strip = cell_ctx.cells[cell_ctx.col_index].strip()
            vm = _FOOTNOTE_MARKER_RE.search(c_strip)
            if vm is not None and vm.start() > 0:
                value_marker = vm.group(0).strip()
        if cell_ctx.col_index is not None:
            want_cols = tuple(" ".join(fold_width(c).split()) for c in cell_ctx.columns)
            cand_lines: list[str] = []
            if tbl_start >= 0:
                win_lo = s.text.rfind("\n", 0, max(0, tbl_start - 1)) + 1
                win_hi = s.text.find("\n", min(len(s.text), tbl_start + 512))
                cand_lines.extend(s.text[win_lo : (len(s.text) if win_hi < 0 else win_hi)].splitlines())
            if p.extra_header:
                cand_lines.extend(p.extra_header.splitlines())
            for cand_ln in cand_lines:
                if "|" not in cand_ln and "\t" not in cand_ln.strip():
                    continue
                rcells = split_table_cells(cand_ln)
                if (
                    rcells
                    and len(rcells) == len(want_cols)
                    and cell_ctx.col_index < len(rcells)
                    and tuple(" ".join(fold_width(c).split()) for c in rcells) == want_cols
                ):
                    raw_col_name = rcells[cell_ctx.col_index].strip()
                    break
    else:
        vm = _PROSE_VALUE_MARKER_RE.match(s.text[hit.end : hit.end + 12])
        if vm is not None:
            value_marker = vm.group(0).strip()
    if not value_marker and hit.start > 0:
        pre_win = s.text[max(0, hit.start - 18) : hit.start]
        pm = _PRE_VALUE_APPROX_RE.search(pre_win)
        if pm is not None:
            value_marker = pm.group(0).strip()
    return raw_col_name, raw_row_label, value_marker


def _materialize_hit_meta(href: _HitRef, *, deadline: float | None = None) -> _HitMeta:
    """H-1 + H-2 + M-1 + M-2 + M-3 + M-5: Lazily materialize `_HitMeta` using cached O(1)/O(log H) indices."""
    if href.passage is None or href.hit is None or href.hit_info is None:
        return _HitMeta()
    p = href.passage
    s = p.source
    hit = href.hit
    hit_info = href.hit_info
    cell_ctx = href.cell_ctx
    col_name = (
        cell_ctx.columns[cell_ctx.col_index]
        if (
            cell_ctx is not None
            and cell_ctx.col_index is not None
            and cell_ctx.col_index < len(cell_ctx.columns)
        )
        else ""
    )
    row_label = cell_ctx.row_label if cell_ctx is not None else ""
    if cell_ctx is not None:
        (
            tbl_start,
            tbl_idx,
            row_idx,
            tbl_caps,
            non_data_pref,
            top_col_subs,
            sec_rows,
            col_is_hdr_val,
            lbl_dup,
            tbl_footnotes,
        ) = p.table_block_info(hit.start, row_label, deadline=deadline)
    else:
        tbl_start, tbl_idx, row_idx, tbl_caps, non_data_pref = -1, -1, -1, (), ()
        top_col_subs, sec_rows, col_is_hdr_val, lbl_dup, tbl_footnotes = (), (), (), False, ()

    non_metric_cells, col_subs, sec_banners = _cell_context(cell_ctx, top_col_subs, sec_rows, col_is_hdr_val)

    hpath, sec_lo, sec_hi = p.heading_context_at(hit.start)
    loc_frag = s.object_ref.split("#", 1)[1] if "#" in s.object_ref else ""
    sheet_or_loc = "|".join(
        x
        for x in (
            f"sheet={s.sheet}" if s.sheet else "",
            f"page={s.page}" if s.page is not None else "",
            loc_frag,
        )
        if x
    )
    hit_sent, full_sent, sent_bounds = _hit_sentence_bounds(
        s.text, hit.start, hit.end, sec_lo=sec_lo, sec_hi=sec_hi
    )
    raw_col_name, raw_row_label, value_marker = _raw_labels(
        p, s, hit, cell_ctx, col_name, row_label, tbl_start
    )
    return _HitMeta(
        src_dates=href.src_dates,
        near=hit_info.near,
        near_raw_fig=hit.raw,
        hit_start=hit.start,
        hit_end=hit.end,
        source_text=s.text,
        hit_sentence=hit_sent,
        hit_full_sentence=full_sent,
        hit_sent_bounds=sent_bounds,
        sec_bounds=(sec_lo, sec_hi),
        passage_has_subannual=p.has_subannual_cue(deadline=deadline),
        passage_scope_fp=p.passage_scope_fp(),
        passage_dates=p.passage_dates_fp(),
        passage_note_dates=p.passage_note_dates_fp(),
        doc_all_texts=tuple(t for _, _, t in p.doc_all_entries) if p.doc_all_entries else (s.text,),
        doc_all_entries=p.doc_all_entries
        if p.doc_all_entries
        else ((s.title, _base_sheet_name(s.sheet), s.text),),
        table_footnotes=tbl_footnotes,
        value_marker=value_marker,
        heading=hpath[-1] if hpath else "",
        heading_path=hpath,
        in_table=cell_ctx is not None,
        col_name=raw_col_name,
        row_label=raw_row_label,
        non_metric_cells=tuple(non_metric_cells),
        table_col_subheaders=tuple(col_subs),
        table_sec_banners=tuple(sec_banners),
        table_row_label_dup=lbl_dup,
        doc=s.doc or f"{s.server}:{s.object_ref.split('#', 1)[0]}",
        title=s.title,
        sheet=s.sheet or "",
        source_idx=href.src_idx,
        sheet_or_loc=sheet_or_loc,
        table_start=tbl_start,
        table_idx=tbl_idx,
        row_idx=row_idx,
        table_non_data_prefix=non_data_pref,
        table_captions=tbl_caps,
        table_corner=cell_ctx.columns[0] if (cell_ctx is not None and cell_ctx.columns) else "",
        table_cols=tuple(cell_ctx.columns) if cell_ctx is not None else (),
        passage_entities=p.passage_entities(),
    )
