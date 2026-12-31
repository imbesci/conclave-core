from __future__ import annotations

from bisect import bisect_right

from session_svc.claims.evidence.dates import dates_in
from session_svc.claims.hits.headings import _build_heading_index
from session_svc.claims.hits.positions import _base_sheet_name
from session_svc.claims.periods.comparing import _date_granularity, _date_interval
from session_svc.claims.scope.passages import (
    _GENERIC_DOC_TITLE_WORDS,
    _extract_passage_scope_fp,
    _source_entities_or_segments,
)


class PassageFacts:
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
