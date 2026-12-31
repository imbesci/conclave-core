from __future__ import annotations

import re
from dataclasses import dataclass, field, replace

from session_svc.claims.evidence.currencies import _CURRENCY_MAP, _CURRENCY_WORD_RE
from session_svc.claims.evidence.number_patterns import (
    _CURRENCY_RE,
    _HEADER_BREAK_RE,
    _HEADER_CUR_SCALE_RE,
    _HEADER_IN_SCALE_RE,
    _HEADER_MINOR_RE,
    _HEADER_PAREN_CUR_RE,
    _HEADER_PAREN_SCALE_RE,
    _HEADER_PAREN_UNIT_RE,
    is_unscaled,
)
from session_svc.claims.evidence.scales import _HEADER_SCALES, _MINOR_SCALE, _MINOR_UNITS


@dataclass(frozen=True)
class HeaderContext:
    """Scale, unit and currency declared in a table title, sheet top, or column header."""

    scales: frozenset[int] = frozenset()
    kinds: frozenset[str] = frozenset()
    currencies: frozenset[str] = frozenset()

    def merge(self, other: HeaderContext | None) -> HeaderContext:
        if not other:
            return self
        return HeaderContext(
            self.scales | other.scales,
            self.kinds | other.kinds,
            self.currencies | other.currencies,
        )

    def __bool__(self) -> bool:
        return bool(self.scales or self.kinds or self.currencies)


@dataclass(frozen=True)
class TableRowContext:
    """What travels with one row or cell taken from a table: its scale/currency, column headers, and row label."""

    header: HeaderContext = field(default_factory=HeaderContext)
    columns: tuple[str, ...] = ()
    col_headers: tuple[HeaderContext, ...] = ()
    row_label: str = ""
    cells: tuple[str, ...] = ()
    col_index: int | None = None
    row_currencies: frozenset[str] = frozenset()
    own_unit: bool = False

    def cell_header(self, col_index: int) -> HeaderContext:
        """Effective HeaderContext for column ``col_index``: an explicit column unit/scale overrides the table banner,
        and a currency in the row's label overrides both."""
        hdr = self._column_header(col_index)
        if self.own_unit and (hdr.scales or not hdr.kinds):
            hdr = HeaderContext(self.header.scales, self.header.kinds, hdr.currencies)
        elif hdr.scales and self._column_unscaled(col_index):
            hdr = replace(hdr, scales=hdr.scales & {_MINOR_SCALE})
        return replace(hdr, currencies=self.row_currencies) if self.row_currencies else hdr

    def _column_unscaled(self, col_index: int) -> bool:
        if not 0 <= col_index < len(self.columns):
            return False
        return not self.col_headers[col_index].scales and is_unscaled(self.columns[col_index])

    def takes_outer_scale(self, col_index: int) -> bool:
        """Whether a scale declared elsewhere for the whole sheet applies to this cell too."""
        return not self.own_unit and not self._column_unscaled(col_index)

    def _column_header(self, col_index: int) -> HeaderContext:
        col_h = self.col_headers[col_index] if 0 <= col_index < len(self.col_headers) else HeaderContext()
        if col_h.kinds and not col_h.scales:
            return col_h
        if col_h.scales:
            return HeaderContext(col_h.scales, col_h.kinds, col_h.currencies or self.header.currencies)
        if col_h.currencies:
            return HeaderContext(self.header.scales, self.header.kinds, col_h.currencies)
        return self.header


def _currency_code(raw: str | None) -> str:
    if not raw:
        return ""
    code = raw.strip().upper().rstrip(".")
    return _CURRENCY_MAP.get(code, code)


def _currencies_named(text: str) -> set[str]:
    """Every currency ``text`` names by sign, code or word."""
    found = {_currency_code(m[0]) for m in _CURRENCY_RE.finditer(text)}
    return found | {m.lastgroup for m in _CURRENCY_WORD_RE.finditer(text) if m.lastgroup}


def _currencies_beside(text: str, m: re.Match[str]) -> set[str]:
    """The currencies named with a header's scale: "in millions of euros", "(rupees in thousands)", "(in millions, EUR)"."""
    before = _HEADER_BREAK_RE.split(text[max(0, m.start() - 30) : m.start()])[-1]
    after = _HEADER_BREAK_RE.split(text[m.end() : m.end() + 40], maxsplit=1)[0]
    found = _currencies_named(m[0])
    return found or _currencies_named(f"{before} {after}")


def header_context(text: str) -> HeaderContext:
    """Parse explicit scale, unit, and currency declarations from a table banner, sheet title, or column header.

    Unit words count only as whole words in header framing, never as suffixes of plain words ("Autumn", "Column", "ABN").
    """
    if not text:
        return HeaderContext()
    folded = text.replace("’", "'")
    scales: set[int] = set()
    kinds: set[str] = set()
    currencies: set[str] = set()
    has_paren = "(" in folded
    if has_paren:
        for m in _HEADER_PAREN_SCALE_RE.finditer(folded):
            raw_scale = m["scale"]
            cur = _currency_code(m["cur"] or m["cur2"])
            if len(raw_scale) == 1 and not cur and not (m["in1"] or m["in2"]) and raw_scale.islower():
                continue
            scales.add(_HEADER_SCALES[raw_scale.casefold()])
            currencies |= {cur} if cur else _currencies_beside(folded, m)
    if "in" in folded.casefold():
        for m in _HEADER_IN_SCALE_RE.finditer(folded):
            raw_scale = m["scale"]
            cur = _currency_code(m["cur"] or m["cur2"])
            if raw_scale.casefold() in ("k", "m", "b", "t", "mm", "mn", "bn", "tn") and not cur:
                continue
            scales.add(_HEADER_SCALES[raw_scale.casefold()])
            currencies |= {cur} if cur else _currencies_beside(folded, m)
    for m in _HEADER_CUR_SCALE_RE.finditer(folded):
        if m.start() > 0 and folded[m.start() - 1].isdigit():
            continue
        raw_scale = m["scale"]
        cur = _currency_code(m["cur"])
        scales.add(_HEADER_SCALES[raw_scale.casefold()])
        if cur:
            currencies.add(cur)
    if has_paren:
        for m in _HEADER_PAREN_CUR_RE.finditer(folded):
            currencies |= _currencies_named(m["cur"])
        for m in _HEADER_PAREN_UNIT_RE.finditer(folded):
            u = m["unit"].casefold()
            if u.startswith(("bps", "basis")):
                kinds.add("bps")
            elif u.startswith(("%", "percent", "pct")):
                kinds.add("percent")
            else:
                kinds.add("multiple")
    for m in _HEADER_MINOR_RE.finditer(folded):
        scales.add(_MINOR_SCALE)
        currencies.add(_MINOR_UNITS.get((m["unit"] or m["short"]).casefold(), "GBP"))
    return HeaderContext(frozenset(scales), frozenset(kinds), frozenset(currencies))


def _header_context(text: str) -> tuple[frozenset[int], frozenset[str], frozenset[str]]:
    hc = header_context(text)
    return hc.scales, hc.kinds, hc.currencies
