from __future__ import annotations

import re
from collections.abc import Sequence

from session_svc.claims.evidence.figures import figures_in
from session_svc.claims.evidence.table_cells import split_table_cells
from session_svc.claims.excerpts import _stem
from session_svc.claims.hits.headings import _TABLE_RULE_ROW_RE
from session_svc.claims.scope.passages import _PROSE_SCOPE_IGNORE, _PURE_UNIT_CAPTION_RE, _strip_dates_only

_GENERIC_KV_HEADER_KEYS = frozenset(
    {
        "metric",
        "metrics",
        "item",
        "items",
        "line",
        "line item",
        "description",
        "category",
        "account",
        "measure",
    }
)


def _cell_is_pure_currency_or_metric_value(cell: str) -> bool:
    """M-3: True ONLY when a cell is a standalone currency/scaled metric amount (`$500M`, `€100M`, `($50M)`)
    with NO distinguishing non-unit words — NEVER drops `| Facility | $250M TLB |`, `| Case | Base 5.0x |`,
    `| Entity | 12,001 |`, `| Section | 4.1 |`, `| Unit | 5B |`, or `| Ownership | 100% |`!"""
    s = cell.strip()
    if not s:
        return False
    figs = figures_in(s)
    if len(figs) != 1:
        return False
    fg = figs[0]
    rem = (s[: fg.start] + s[fg.end :]).strip(" ()[]*†‡§,;")
    if rem:
        return False
    return fg.has_currency


def _extract_doc_framing_kv(
    doc_texts: Sequence[str],
    *,
    ignore_stems: frozenset[str] = frozenset(),
) -> dict[str, set[str]]:
    """M-3: Extract normalized 2-column framing key -> value sets across all document chunks (preserving full
    cell values verbatim so `| Entity | 12,001 |` vs `12,002`, `| Section | 4.1 |` vs `4.2`, `| Unit | 5B |`
    vs `5K`, `| Ownership | 100% |` vs `60%`, `| Facility | $250M TLB |` vs `$250M RCF`, and `| Case | Base 5.0x |`
    vs `Downside 5.0x` always conflict when paired across two documents!)."""
    kv: dict[str, set[str]] = {}
    for blk in doc_texts:
        if not blk:
            continue
        for raw_ln in blk.splitlines():
            ln_strip = raw_ln.strip()
            if (
                not ln_strip
                or ("|" not in ln_strip and "\t" not in ln_strip)
                or _TABLE_RULE_ROW_RE.match(ln_strip)
            ):
                continue
            cells = split_table_cells(raw_ln)
            if not cells or len(cells) != 2:
                continue
            k_raw, v_raw = cells[0].strip(), cells[1].strip()
            if not k_raw or not v_raw:
                continue
            k_norm = " ".join(k_raw.split()).casefold()
            if k_norm in _GENERIC_KV_HEADER_KEYS:
                continue
            k_stems = {
                (
                    _stem(m.group(0).casefold())
                    if m.group(0).isalpha() and len(m.group(0)) >= 4
                    else m.group(0).casefold()
                )
                for m in re.finditer(r"[^\W_]+", k_raw)
            }
            if k_stems & ignore_stems:
                continue
            kv.setdefault(k_norm, set()).add(" ".join(v_raw.split()).casefold())
    return kv


def _collect_framing_tokens(
    hit_source_text: str, strip_dates: bool, ignore_stems: frozenset[str], ex_lo, ex_hi, out: set[str], chunks
) -> None:
    for blk in chunks:
        if not blk:
            continue
        is_hit_blk = blk == hit_source_text
        pos = 0
        for raw_ln in blk.splitlines(keepends=True):
            ln_lo = pos
            ln_hi = pos + len(raw_ln)
            pos = ln_hi
            ln_body = raw_ln.rstrip("\r\n")
            ln_strip = ln_body.strip()
            if not ln_strip or _PURE_UNIT_CAPTION_RE.match(ln_strip) or _TABLE_RULE_ROW_RE.match(ln_strip):
                continue
            if "|" in ln_strip or "\t" in ln_strip:
                cells = split_table_cells(ln_body)
                if not cells:
                    continue
                c0_stems = {
                    (
                        _stem(m.group(0).casefold())
                        if m.group(0).isalpha() and len(m.group(0)) >= 4
                        else m.group(0).casefold()
                    )
                    for m in re.finditer(r"[^\W_]+", cells[0])
                }
                if c0_stems & ignore_stems:
                    continue
                val_cells = [c for c in cells[1:] if c.strip()]
                if val_cells and all(_cell_is_pure_currency_or_metric_value(c) for c in val_cells):
                    continue
                cleaned_parts: list[str] = []
                for c in cells:
                    cs = c.strip()
                    if not cs or _PURE_UNIT_CAPTION_RE.match(cs):
                        continue
                    c_figs = [(fg.start, fg.end) for fg in figures_in(cs) if fg.has_currency]
                    if c_figs:
                        c_buf: list[str] = []
                        cur_c = 0
                        for fs, fe in sorted(c_figs):
                            if fs >= cur_c:
                                c_buf.append(cs[cur_c:fs])
                                c_buf.append(" ")
                                cur_c = fe
                        c_buf.append(cs[cur_c:])
                        cs = "".join(c_buf)
                    cleaned_parts.append(cs)
                cleaned_row = " ".join(cleaned_parts)
                if strip_dates:
                    cleaned_row = _strip_dates_only(cleaned_row)
                for m in re.finditer(r"[^\W_]+", cleaned_row):
                    low = m.group(0).casefold()
                    if low in _PROSE_SCOPE_IGNORE:
                        continue
                    st = _stem(low) if low.isalpha() and len(low) >= 4 else low
                    if low in ignore_stems or st in ignore_stems:
                        continue
                    out.add(st)
                continue
            for m_s in re.finditer(r"[^.!?\n]+(?:[.!?]+|$)", ln_body):
                s_lo = ln_lo + m_s.start()
                s_hi = ln_lo + m_s.end()
                if is_hit_blk and ex_lo >= 0 and ex_hi > ex_lo and s_lo < ex_hi and s_hi > ex_lo:
                    continue
                sp = m_s.group(0).strip()
                if not sp or _PURE_UNIT_CAPTION_RE.match(sp):
                    continue
                cleaned = _strip_dates_only(sp) if strip_dates else sp
                fig_spans = [(fg.start, fg.end) for fg in figures_in(cleaned) if fg.has_currency]
                if fig_spans:
                    parts: list[str] = []
                    cur = 0
                    for fs, fe in sorted(fig_spans):
                        if fs >= cur:
                            parts.append(cleaned[cur:fs])
                            parts.append(" ")
                            cur = fe
                    parts.append(cleaned[cur:])
                    cleaned = "".join(parts)
                for m in re.finditer(r"[^\W_]+", cleaned):
                    low = m.group(0).casefold()
                    if low in _PROSE_SCOPE_IGNORE:
                        continue
                    st = _stem(low) if low.isalpha() and len(low) >= 4 else low
                    if low in ignore_stems or st in ignore_stems:
                        continue
                    out.add(st)


def _extract_doc_framing_tokens(
    doc_texts: Sequence[str],
    hit_source_text: str,
    exclude_bounds: tuple[int, int],
    *,
    strip_dates: bool,
    ignore_stems: frozenset[str] = frozenset(),
) -> frozenset[str]:
    """M-2 + M-3: Generic non-hit narrative AND non-metric table framing tokens across ALL chunks of a document.
    Never drops an entire framing row just because a cell contains a formatted figure: preserves words (`TLB`,
    `RCF`, `Base`, `Downside`) and identifier-like values (`12,001`, `4.1`, `5B`, `100%`) while skipping only
    pure standalone currency-amount rows (`| EBITDA | $100M |`)."""
    ex_lo, ex_hi = exclude_bounds
    out: set[str] = set()
    chunks = doc_texts if doc_texts else (hit_source_text,)
    _collect_framing_tokens(hit_source_text, strip_dates, ignore_stems, ex_lo, ex_hi, out, chunks)
    return frozenset(out)


def _split_any_pipe_or_tab_row(ln_body: str) -> list[str]:
    """H-1 (v18): Always return a list of cells (never `None`), safely handling 1-cell table rows like
    `| Unaudited |`, `| Overview |`, `| Prepared by management |`, or `See note 3 for basis |`!"""
    cells = split_table_cells(ln_body)
    if cells is not None:
        return list(cells)
    s = ln_body.strip()
    if "|" in s:
        parts = s.split("|")
        if parts and not parts[0].strip():
            parts = parts[1:]
        if parts and not parts[-1].strip():
            parts = parts[:-1]
        return [p.strip() for p in parts]
    if "\t" in s:
        return [p.strip() for p in s.split("\t")]
    return [s] if s else []
