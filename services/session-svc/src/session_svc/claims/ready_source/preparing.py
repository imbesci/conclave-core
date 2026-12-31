from __future__ import annotations

import time
from collections.abc import Iterable

from session_svc.claims.evidence.dates import dates_in
from session_svc.claims.evidence.figures import figures_in, fold_width
from session_svc.claims.evidence.headers import header_context
from session_svc.claims.evidence.sources import Source
from session_svc.claims.evidence.tables import parse_tables
from session_svc.claims.hits.positions import _base_sheet_name, _chunk_order_key
from session_svc.claims.hits.tables import _extract_col_subheaders_from_chunk
from session_svc.claims.ready_source.source import ReadySource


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
