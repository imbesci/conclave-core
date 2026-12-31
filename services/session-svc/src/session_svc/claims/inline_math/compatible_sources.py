from __future__ import annotations

import re

from session_svc.claims.evidence.dates import dates_in
from session_svc.claims.excerpts import _stem
from session_svc.claims.hits.positions import _base_sheet_name, _HitMeta
from session_svc.claims.inline_math.vocabulary import _INLINE_GRAMMAR_WORDS
from session_svc.claims.notes.benign import _is_benign_non_qualifier_sentence
from session_svc.claims.notes.document_context import _doc_has_unexplained_context
from session_svc.claims.notes.framing import _extract_doc_framing_kv, _extract_doc_framing_tokens
from session_svc.claims.notes.patterns import _COL_EST_PF_SUFFIX_RE, _FOOTNOTE_MARKER_RE
from session_svc.claims.scope.passages import (
    _GENERIC_DOC_TITLE_WORDS,
    _PROSE_SCOPE_IGNORE,
    _norm_scope_tokens,
    _strip_dates_only,
    _substantive_caption_tokens,
)
from session_svc.claims.scope.prose import _prose_clauses_compatible, _prose_hits_adjacent_same_scope


def _refuse_different_sources(
    meta1: _HitMeta,
    meta2: _HitMeta,
    same_metric: bool,
    claim_allow1: frozenset[str],
    claim_allow2: frozenset[str],
):
    if meta1.doc and meta2.doc and meta1.doc != meta2.doc:
        if same_metric:
            t1 = _norm_scope_tokens(meta1.title) if meta1.title else frozenset()
            t2 = _norm_scope_tokens(meta2.title) if meta2.title else frozenset()
            if (t1 or t2) and t1 != t2:
                return False
        else:
            rt1 = " ".join(meta1.title.split()).casefold() if meta1.title else ""
            rt2 = " ".join(meta2.title.split()).casefold() if meta2.title else ""
            if rt1 != rt2:
                return False
            if meta1.passage_note_dates != meta2.passage_note_dates:
                return False
            if (not meta1.src_dates or not meta2.src_dates) and meta1.passage_dates != meta2.passage_dates:
                return False
        if _base_sheet_name(meta1.sheet).casefold() != _base_sheet_name(meta2.sheet).casefold():
            return False
        if _substantive_caption_tokens(meta1.table_captions) != _substantive_caption_tokens(
            meta2.table_captions
        ):
            return False
        known_toks = claim_allow1 | claim_allow2 | _GENERIC_DOC_TITLE_WORDS
        e1 = meta1.passage_entities - known_toks
        e2 = meta2.passage_entities - known_toks
        if not e1 or e1 != e2:
            return False
        if meta1.passage_scope_fp != meta2.passage_scope_fp:
            return False
        allow_stems = frozenset(
            _stem(w) if w.isalpha() and len(w) >= 4 else w for w in (claim_allow1 | claim_allow2)
        )
        kv1 = _extract_doc_framing_kv(meta1.doc_all_texts or (meta1.source_text,), ignore_stems=allow_stems)
        kv2 = _extract_doc_framing_kv(meta2.doc_all_texts or (meta2.source_text,), ignore_stems=allow_stems)
        for shared_k in kv1.keys() & kv2.keys():
            if kv1[shared_k] != kv2[shared_k]:
                return False
        fr1 = _extract_doc_framing_tokens(
            meta1.doc_all_texts,
            meta1.source_text,
            meta1.hit_sent_bounds,
            strip_dates=same_metric,
            ignore_stems=allow_stems,
        )
        fr2 = _extract_doc_framing_tokens(
            meta2.doc_all_texts,
            meta2.source_text,
            meta2.hit_sent_bounds,
            strip_dates=same_metric,
            ignore_stems=allow_stems,
        )
        if fr1 != fr2:
            return False
    else:
        t1 = _norm_scope_tokens(meta1.title) if meta1.title else frozenset()
        t2 = _norm_scope_tokens(meta2.title) if meta2.title else frozenset()
        if (t1 or t2) and t1 != t2:
            return False

    if same_metric:
        hp1 = tuple(_norm_scope_tokens(h) for h in meta1.heading_path)
        hp2 = tuple(_norm_scope_tokens(h) for h in meta2.heading_path)
    else:
        hp1 = tuple(" ".join(h.split()).casefold() for h in meta1.heading_path)
        hp2 = tuple(" ".join(h.split()).casefold() for h in meta2.heading_path)
    if hp1 != hp2:
        return False

    if meta1.in_table != meta2.in_table:
        return False
    if meta1.value_marker != meta2.value_marker:
        return False
    if _doc_has_unexplained_context(meta1, meta2, claim_allow1=claim_allow1, claim_allow2=claim_allow2):
        return False


def _tables_or_clauses_compatible(
    meta1: _HitMeta,
    meta2: _HitMeta,
    same_metric: bool,
    claim_allow1: frozenset[str],
    claim_allow2: frozenset[str],
) -> bool:
    if meta1.in_table and meta2.in_table:
        if meta1.table_idx < 0 or meta2.table_idx < 0 or meta1.row_idx < 0 or meta2.row_idx < 0:
            return False
        if meta1.source_idx == meta2.source_idx and meta1.table_idx != meta2.table_idx:
            return False
        if meta1.source_idx == meta2.source_idx and meta1.row_idx != meta2.row_idx:
            lo_r, hi_r = (
                (meta1.row_idx, meta2.row_idx)
                if meta1.row_idx < meta2.row_idx
                else (meta2.row_idx, meta1.row_idx)
            )
            pref = meta1.table_non_data_prefix
            if hi_r > lo_r + 1 and len(pref) > hi_r and pref[hi_r] != pref[lo_r + 1]:
                return False
        sb1 = tuple(" ".join(b.split()).casefold() for b in meta1.table_sec_banners)
        sb2 = tuple(" ".join(b.split()).casefold() for b in meta2.table_sec_banners)
        if sb1 != sb2:
            return False
        if same_metric:
            cs1 = tuple(_norm_scope_tokens(s) for s in meta1.table_col_subheaders)
            cs2 = tuple(_norm_scope_tokens(s) for s in meta2.table_col_subheaders)
        else:
            cs1 = tuple(" ".join(s.split()).casefold() for s in meta1.table_col_subheaders)
            cs2 = tuple(" ".join(s.split()).casefold() for s in meta2.table_col_subheaders)
        if cs1 != cs2:
            return False
        cm1 = _FOOTNOTE_MARKER_RE.search(meta1.col_name.strip())
        cm2 = _FOOTNOTE_MARKER_RE.search(meta2.col_name.strip())
        if (
            cm1
            or cm2
            or _COL_EST_PF_SUFFIX_RE.search(meta1.col_name)
            or _COL_EST_PF_SUFFIX_RE.search(meta2.col_name)
        ):
            return False
        rm1 = _FOOTNOTE_MARKER_RE.search(meta1.row_label.strip())
        rm2 = _FOOTNOTE_MARKER_RE.search(meta2.row_label.strip())
        if rm1 or rm2:
            return False
        hit_metric_sets_tbl = tuple(
            frozenset(
                _stem(w) if w.isalpha() and len(w) >= 4 else w for w in aset if w not in _PROSE_SCOPE_IGNORE
            )
            for aset in (claim_allow1, claim_allow2)
            if aset
        )
        for fn_ln in (*meta1.table_footnotes, *meta2.table_footnotes):
            for m_s in re.finditer(r"[^.!?\n]+(?:[.!?]+|$)", fn_ln):
                sp = m_s.group(0).strip()
                if sp and not _is_benign_non_qualifier_sentence(
                    sp, hit_metric_sets=hit_metric_sets_tbl, is_before_hits=False
                ):
                    return False
        nm1 = tuple((ci, " ".join(cv.split()).casefold()) for ci, cv in meta1.non_metric_cells)
        nm2 = tuple((ci, " ".join(cv.split()).casefold()) for ci, cv in meta2.non_metric_cells)
        if nm1 != nm2:
            return False
        if same_metric:
            if meta1.source_idx == meta2.source_idx and meta1.row_idx != meta2.row_idx:
                transposed_ok = (
                    bool(meta1.col_name.strip())
                    and meta1.col_name.strip().casefold() == meta2.col_name.strip().casefold()
                    and not dates_in(meta1.col_name)
                    and bool(dates_in(meta1.row_label))
                    and bool(dates_in(meta2.row_label))
                    and not _norm_scope_tokens(meta1.row_label)
                    and not _norm_scope_tokens(meta2.row_label)
                    and not meta1.table_row_label_dup
                    and not meta2.table_row_label_dup
                )
                if not transposed_ok:
                    return False
            if _norm_scope_tokens(meta1.row_label) != _norm_scope_tokens(meta2.row_label):
                return False
            return _norm_scope_tokens(meta1.col_name) == _norm_scope_tokens(meta2.col_name)
        if meta1.table_row_label_dup or meta2.table_row_label_dup:
            return False
        if meta1.col_name.strip().casefold() != meta2.col_name.strip().casefold():
            return False
        for rlbl, allowed in ((meta1.row_label, claim_allow1), (meta2.row_label, claim_allow2)):
            if rlbl and allowed:
                rtoks = frozenset(
                    m.group(0).casefold()
                    for m in re.finditer(r"[^\W_]+", _strip_dates_only(rlbl))
                    if m.group(0).casefold() not in _INLINE_GRAMMAR_WORDS
                )
                if rtoks and not (rtoks <= allowed):
                    return False
        return True

    if meta1.source_idx == meta2.source_idx and not _prose_hits_adjacent_same_scope(
        meta1.source_text, meta1.hit_start, meta1.hit_end, meta2.hit_start, meta2.hit_end
    ):
        return False

    if not _prose_clauses_compatible(
        meta1, meta2, same_metric=same_metric, claim_allow1=claim_allow1, claim_allow2=claim_allow2
    ):
        return False

    if same_metric:
        return _norm_scope_tokens(meta1.near, erase_fig_raw=meta1.near_raw_fig) == _norm_scope_tokens(
            meta2.near, erase_fig_raw=meta2.near_raw_fig
        )
    return True


def _source_hits_compatible(
    meta1: _HitMeta,
    meta2: _HitMeta,
    *,
    same_metric: bool,
    claim_allow1: frozenset[str] = frozenset(),
    claim_allow2: frozenset[str] = frozenset(),
) -> bool:
    """H-1 + H-2 + M-1 + M-2 + M-3 + M4 + M5 (fail-closed, zero domain allowlists, O(1)):
    - Same document across different sheets/pages/passages -> REJECT.
    - Distinct explicitly-cited documents -> titles, sheets, captions, non-empty passage entities, dates,
      ancestor headings, AND generic non-hit narrative framing tokens MUST match unconditionally (M-2).
    - Mixed prose + table, unindexed table rows (`table_idx < 0` / `row_idx < 0`), or distinct tables -> REJECT (H-1).
    - Same table -> same row for same-metric (except transposed unique-date rows), no repeated row labels for
      cross-metric, zero non-data rows between hits, matching sub-headers/section banners above hits, and ALL
      non-value cells matching verbatim including digits and dates (H-2).
    - Prose -> adjacent sentences/lines, matching full-clause scope tokens, AND no follow-on qualifier sentence
      in the same paragraph singling out only one hit (M-1, M-3)."""
    if (
        meta1.doc
        and meta2.doc
        and meta1.doc == meta2.doc
        and (meta1.source_idx != meta2.source_idx or meta1.sheet_or_loc != meta2.sheet_or_loc)
    ):
        return False

    decided = _refuse_different_sources(meta1, meta2, same_metric, claim_allow1, claim_allow2)
    if decided is not None:
        return decided

    return _tables_or_clauses_compatible(meta1, meta2, same_metric, claim_allow1, claim_allow2)
