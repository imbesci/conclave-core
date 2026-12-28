"""Deterministic checks that a quote, figure or date really is in the source it cites.

Every feature that shows a citation (review grids, verified answers, monitors) uses this, so "supported" means the same
thing everywhere. No model is involved: a model may propose a quote, but this decides whether the source contains it.
"""

from __future__ import annotations

import re
import unicodedata
from bisect import bisect_right
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from decimal import Decimal, InvalidOperation
from typing import Any, Literal

from conclave_contracts import EvidenceRef

QuoteMatch = Literal["exact", "close", "missing", "no_source"]

_SCALES = {
    "k": 3, "thousand": 3, "m": 6, "mm": 6, "mn": 6, "million": 6, "b": 9, "bn": 9, "billion": 9, "t": 12, "tn": 12,
    "trillion": 12,
}  # fmt: skip
_HEADER_SCALES = {
    **_SCALES,
    "000": 3, "000s": 3, "'000": 3, "'000s": 3, "thousands": 3, "millions": 6, "billions": 9, "trillions": 12,
}
_UNIT = r"""%|percent(?:age\spoints?)?\b|per\s?cent\b|ppts?\b|pp\b|bps\b|basis\spoints?\b|x\b|times\b|turns?\b
            |(?:thousand|million|billion|trillion|mm|mn|bn|tn|[kmbt])\b
            |pence\b|cents?\b|¢|(?<=\d)(?-i:[pc])\b"""
# A hundredth of the main unit. "42c" may be anybody's cents, so it only matches other cents.
_MINOR_UNITS = {"p": "GBP", "pence": "GBP", "¢": "USD", "cents": "USD", "cent": "CENT", "c": "CENT"}
_MINOR_SCALE = -2
_CURRENCY_CODES = (
    r"USD|EUR|GBP|CHF|JPY|CAD|AUD|SGD|HKD|NZD|SEK|NOK|DKK"
    r"|(?-i:INR|CNY|RMB|CNH|BRL|KRW|MXN|ZAR|PLN|TWD|AED|SAR|ILS|RUB|TRY|THB|IDR|MYR|PHP|VND|CZK|HUF|CLP|COP|ARS|NGN|KWD|QAR)"
)
# Every other currency sign (₹, ₩, ₺ ...), so that an amount in one is never taken for a plain number.
_CURRENCY_SIGNS = r"£¥฿৳\u20a0-\u20cf"
# Any capitals right before "$" name somebody's dollar or peso (R$, MX$, NT$), known here or not: never plain "$".
_CURRENCY = (
    rf"(?:(?<![A-Za-z])(?=[A-Za-z]{{1,4}}\$)(?:USD|CAD|AUD|HKD|NZD|SGD|US|CA|AU|HK|NZ|SG|[CAS]|Mex|(?-i:[A-Z]{{1,3}})))?\$"
    rf"|[{_CURRENCY_SIGNS}]|(?<![A-Za-z])(?=[A-Za-zł]{{2,3}}(?![A-Za-z]))(?:{_CURRENCY_CODES}|(?-i:[Kk]r|z[łl]|Rs|GBX)\.?)"
)
_CURRENCY_MAP = {
    "$": "USD", "US$": "USD", "USD$": "USD", "USD": "USD",
    "€": "EUR", "EUR": "EUR",
    "£": "GBP", "GBP": "GBP",
    "¥": "JPY", "JPY": "JPY",
    "CHF": "CHF",
    "C$": "CAD", "CA$": "CAD", "CAD$": "CAD", "CAD": "CAD",
    "A$": "AUD", "AU$": "AUD", "AUD$": "AUD", "AUD": "AUD",
    "HK$": "HKD", "HKD$": "HKD", "HKD": "HKD",
    "NZ$": "NZD", "NZD$": "NZD", "NZD": "NZD",
    "S$": "SGD", "SG$": "SGD", "SGD$": "SGD", "SGD": "SGD",
    "SEK": "SEK", "NOK": "NOK", "DKK": "DKK",
    "R$": "BRL", "MX$": "MXN", "MEX$": "MXN", "NT$": "TWD", "RMB": "CNY", "CNH": "CNY",
    "₹": "INR", "₨": "INR", "RS": "INR", "₩": "KRW", "₽": "RUB", "₺": "TRY", "₪": "ILS", "₫": "VND", "₱": "PHP", "฿": "THB",
    "ZŁ": "PLN", "ZL": "PLN",
}
# Currencies written out in a header: "in millions of euros", "Canadian dollars in thousands". Bare "dollars" says
# only that it is some dollar, so it is left out.
_CURRENCY_WORDS = {
    "EUR": r"euros?", "GBP": r"(?:british\s+)?pounds?(?:\s+sterling)?|sterling", "JPY": r"yen", "INR": r"rupees?",
    "BRL": r"reais", "CNY": r"yuan|renminbi", "KRW": r"(?:korean|of|in)\s+won", "CHF": r"swiss\s+francs?",
    "USD": r"(?:u\.?\s?s\.?|united\s+states|american)\s+dollars?", "CAD": r"canadian\s+dollars?", "AUD": r"australian\s+dollars?",
    "HKD": r"hong\s+kong\s+dollars?", "SGD": r"singapore\s+dollars?", "NZD": r"new\s+zealand\s+dollars?",
    "TWD": r"(?:new\s+)?taiwan\s+dollars?", "KR": r"kron(?:a|or|er?)", "MXN": r"(?:mexican\s+)?pesos?", "ZAR": r"rand",
    "RUB": r"rou?bles?", "TRY": r"(?:turkish\s+)?lira", "PLN": r"zlot(?:y|ys|ych)", "ILS": r"shekels?", "AED": r"dirhams?",
    "SAR": r"riyals?", "THB": r"baht",
}
_CURRENCY_WORD_RE = re.compile(
    r"(?<![A-Za-z])(?:" + "|".join(f"(?P<{code}>{words})" for code, words in _CURRENCY_WORDS.items()) + r")(?![A-Za-z])",
    re.IGNORECASE,
)
_GAP1 = r"[ \t]*(?:\n[ \t]*)?"
_NUMBER_RE = re.compile(
    rf"""(?<![\w.])
    (?:(?P<neg>\(|[-−–](?=(?:{_CURRENCY})?[ \t]?\.?\d)){_GAP1})?
    (?:(?P<cur>{_CURRENCY}){_GAP1})?
    (?P<neg2>[-−](?=\.?\d))?
    (?P<num>\d{{1,3}}(?:,\d{{3}})+(?:\.\d+)?|\d+(?:\.\d+)?|\.\d+)
    (?:{_GAP1}(?P<unit>{_UNIT}))?
    (?:(?P<close>\))(?:{_GAP1}(?P<unit2>{_UNIT}))?)?
    (?:(?:[ \t]+|[ \t]*\n[ \t]*)(?=[A-Za-z]{{3}}\b)(?P<cur2>{_CURRENCY_CODES})
        |[ ]?(?P<cur3>[${_CURRENCY_SIGNS}]|(?-i:kr|zł)\b)(?![A-Za-z]|[ \t]*[(-]?\.?\d))?
    """,
    re.IGNORECASE | re.VERBOSE,
)
# Covenant wording for a multiple: "6.50 to 1.00", "4.5:1". One side needs a decimal point, so "10 to 1", "1:1 meeting"
# and clock times stay what they are, and nothing with a unit of its own after it ("4.5 to 1.0x" is a range).
_RATIO_RE = re.compile(
    rf"""(?<![\w.:$€£¥])(?P<num>\d{{1,3}}\.\d+|\d{{1,3}}(?=\s?(?:to|:)\s?1\.0))
    \s?(?:to|:)\s?1(?:\.0{{1,3}})?(?![\w:]|\.\d|\s*(?:{_UNIT}|a\.?m\b|p\.?m\b))""",
    re.IGNORECASE | re.VERBOSE,
)
_FROM_RE = re.compile(r"\b(?:from|between)\s*$", re.IGNORECASE)
_RANGE_GAP_RE = re.compile(r"\s*(?:-|–|—|−|to|and)\s*", re.IGNORECASE)

# Scale/currency/unit headers written in table titles, sheet tops, or column headers. Every scale token is bounded as
# a whole word so suffixes of ordinary words ("Autumn", "Column", "ABN") never match.
_SCALE_TOKEN = r"thousands?|'?000s?|millions?|billions?|trillions?|mm|mn|bn|tn|[kmbt]"
_HEADER_PAREN_SCALE_RE = re.compile(
    rf"\(\s*(?:(?:amounts?|figures?|values?|dollars?)\s+)?(?P<in1>in\s+)?"
    rf"(?:(?P<cur>{_CURRENCY})\s*)?(?P<in2>in\s+)?(?:(?P<cur2>{_CURRENCY})\s*)?"
    rf"(?<![A-Za-z0-9])(?P<scale>{_SCALE_TOKEN})(?![A-Za-z0-9])\s*\)",
    re.IGNORECASE,
)
_HEADER_IN_SCALE_RE = re.compile(
    rf"(?:(?P<cur>{_CURRENCY})\s+)?\bin\s+(?:(?P<cur2>{_CURRENCY})\s*)?"
    rf"(?<![A-Za-z0-9])(?P<scale>thousands?|'?000s?|millions?|billions?|trillions?|mm|mn|bn|tn|[kmbt])(?![A-Za-z0-9])",
    re.IGNORECASE,
)
_HEADER_CUR_SCALE_RE = re.compile(
    rf"(?<![A-Za-z0-9])(?P<cur>{_CURRENCY})\s*(?P<scale>'?000s?|millions?|billions?|trillions?|mm|mn|bn|tn|[KMBT])(?![A-Za-z0-9])",
)
_HEADER_PAREN_UNIT_RE = re.compile(
    r"\(\s*(?P<unit>%|percent|pct|bps|basis\s+points?|x|times|turns?)\s*\)",
    re.IGNORECASE,
)

# A currency on its own: "(€)", "(in euros)", "(amounts in EUR)", or closing a row's label: "Revenue, EUR".
_CURRENCY_NAMED = rf"(?:{_CURRENCY}|{'|'.join(_CURRENCY_WORDS.values())})"
_HEADER_PAREN_CUR_RE = re.compile(
    rf"\(\s*(?:(?:all|amounts?|figures?|values?|stated|expressed|reported|in)\s+){{0,4}}(?P<cur>{_CURRENCY_NAMED})\s*\)",
    re.IGNORECASE,
)
_HEADER_MINOR_RE = re.compile(
    r"(?:\(\s*(?:in\s+)?|,\s*|\bin\s+)(?P<unit>pence|cents|¢|GBX|(?-i:GBp))(?![A-Za-z])|(?<=\w )\((?P<short>p|c)\)\s*$", re.IGNORECASE
)
_LABEL_END_CUR_RE = re.compile(rf"(?:,\s*|\bin\s+)(?P<cur>{_CURRENCY_NAMED})\s*$", re.IGNORECASE)
_CURRENCY_RE = re.compile(_CURRENCY)
_HEADER_BREAK_RE = re.compile(r"[();:|\t\n]|\.\s+(?=[A-Z])")

# Parenthetical figures: distinguish accounting losses ("Net Income: ($50M)", "Free cash flow was ($12.5M)",
# "| Net Income | (50.0) |") from positive prose appositives ("Revolving Credit Facility ($150M)", "fee (50 bps)").
_LOSS_DELIM_RE = re.compile(r"(?:^|[|\t:=,;—–/\n])\s*$")
_LOSS_VERB_RE = re.compile(
    r"\b(?:is|are|was|were|be|of|at|to|by|for|equals?|equal\s+to|total(?:s|ed|ing)?|report(?:s|ed)?|record(?:s|ed)?"
    r"|post(?:s|ed)?|incur(?:s|red)?|generat(?:es?|ed)|suffer(?:s|ed)|fell|dropped|declined|decreased|narrowed|widened)\s*$",
    re.IGNORECASE,
)
_LOSS_NOUN_RE = re.compile(
    r"\b(?:loss(?:es)?|deficit|shortfall|burn|outflow(?:s)?|decline|decrease|reduction|variance|write-?(?:down|off)"
    r"|impairment|charge|negative|minus)\s*$",
    re.IGNORECASE,
)
_LOSS_CLAUSE_RE = re.compile(
    r"\b(?:net\s+loss|operating\s+loss|gross\s+loss|pre-?tax\s+loss|cash\s+used|negative)\b",
    re.IGNORECASE,
)

_TABLE_RULE_LINE_RE = re.compile(r"^[ \t]*(?:\|[ \t]*)?:?-{2,}:?[ \t]*(?:\|[ \t]*:?-{2,}:?[ \t]*)*(?:\|[ \t]*)?$")


# Rows and columns that a table's "$ in millions" is not about, whether or not its title says "except per share data".
# "Gross margin", "employee costs" and "interest rate swaps" are amounts like any other.
_UNSCALED_RE = re.compile(
    r"(?<!\w)(?:[ed]ps|arpu|headcount|d[sip]o|dscr|ltv|moic|irr|cagr|ro[aei]|roic|roce|per[\s-](?:\w+[\s-])?(?:share|unit|employee|customer|user|store"
    r"|day|barrel|tonne?|sq\w*|adr|ads)|number\s+of|no\.\s+of|\#\s+of|%|percent(?:age)?)(?!\w)"
    r"|(?<!gross )(?<!contribution )\bmargins?\s*$|\b(?:ratio|leverage|coverage|multiple|rate|yield|churn|occupancy|utili[sz]ation"
    r"|ftes?)s?\s*$|^(?:total\s+|average\s+|full-time\s+)?employees\s*$|^(?:basic|diluted)\s*$",
    re.IGNORECASE,
)


def is_unscaled(label: str) -> bool:
    """Whether a row or column holds something no table-wide scale applies to: EPS, headcount, a margin, a ratio."""
    return bool(_UNSCALED_RE.search(re.sub(r"\s*\([^()]*\)\s*$", "", label.strip()) or label))


def _is_table_rule_line(ln: str) -> bool:
    return "--" in ln and bool(_TABLE_RULE_LINE_RE.match(ln))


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
    row_currencies: frozenset[str] = frozenset()  # named by the row's own label: "Revenue (€)"
    own_unit: bool = False  # the row's label says its unit ("Revenue ($000)") or takes none ("EPS")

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
            # Avoid mistaking legal clause markers like "(b)" or "(m)" for scale headers unless paired with currency/"in"/uppercase.
            if len(raw_scale) == 1 and not cur and not (m["in1"] or m["in2"]) and raw_scale.islower():
                continue
            scales.add(_HEADER_SCALES[raw_scale.casefold()])
            currencies |= {cur} if cur else _currencies_beside(folded, m)
    if "in" in folded.casefold():
        for m in _HEADER_IN_SCALE_RE.finditer(folded):
            raw_scale = m["scale"]
            cur = _currency_code(m["cur"] or m["cur2"])
            # Abbreviations after bare "in" (like "in MN" for Minnesota) require a currency ("in $mn", "in €bn").
            if raw_scale.casefold() in ("k", "m", "b", "t", "mm", "mn", "bn", "tn") and not cur:
                continue
            scales.add(_HEADER_SCALES[raw_scale.casefold()])
            currencies |= {cur} if cur else _currencies_beside(folded, m)
    for m in _HEADER_CUR_SCALE_RE.finditer(folded):
        # Match standalone "$M", "$000s", "€bn" only when not immediately preceded by a digit (which is a figure, not a header).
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
    for m in _HEADER_MINOR_RE.finditer(folded):  # "EPS (pence)", "Dividend per share (p)"
        scales.add(_MINOR_SCALE)
        currencies.add(_MINOR_UNITS.get((m["unit"] or m["short"]).casefold(), "GBP"))
    return HeaderContext(frozenset(scales), frozenset(kinds), frozenset(currencies))


def _header_context(text: str) -> tuple[frozenset[int], frozenset[str], frozenset[str]]:
    hc = header_context(text)
    return hc.scales, hc.kinds, hc.currencies


# ---------------------------------------------------------------- unified table reader


def split_table_cells(line: str, *, markdown: bool = False) -> list[str] | None:
    """Split one table row into cells, handling both tab-delimited sheets and pipe-delimited Markdown / sheet rows.

    Returns ``None`` when ``line`` is not a multi-column table row. Preserves empty leading cells in spreadsheet rows
    such as ``" | 1,204 | "`` or ``"\\t1,204\\t"`` while stripping outer ``|`` wrappers on Markdown tables.
    """
    if "\t" in line:
        return [c.strip() for c in line.split("\t")]
    if "|" not in line:
        return None
    if not markdown and " | " in line and not line.startswith("|") and not line.endswith("|"):
        return [c.strip() for c in line.split(" | ")]
    raw_parts = line.split("|") if "\\|" not in line else re.split(r"(?<!\\)\|", line)
    parts = [c.strip() for c in raw_parts]
    stripped = line.strip()
    if stripped.startswith("|") and parts:
        parts = parts[1:]
    if stripped.endswith("|") and parts:
        parts = parts[:-1]
    return parts if len(parts) >= 2 else None


def _cell_spans(line: str, at: int, *, markdown: bool = False) -> list[tuple[int, int, str]]:
    """Character ``(start, end, text)`` for every cell in one table row, pointing directly into the source string."""
    if "\t" in line:
        out, pos = [], 0
        for part in line.split("\t"):
            lead = len(part) - len(part.lstrip())
            tail = len(part.rstrip())
            out.append((at + pos + min(lead, tail), at + pos + tail, part.strip()))
            pos += len(part) + 1
        return out
    if "|" not in line:
        return []
    if not markdown and " | " in line and not line.startswith("|") and not line.endswith("|"):
        out, pos = [], 0
        for part in line.split(" | "):
            lead = len(part) - len(part.lstrip())
            tail = len(part.rstrip())
            out.append((at + pos + min(lead, tail), at + pos + tail, part.strip()))
            pos += len(part) + 3
        return out
    out, start = [], 0
    if "\\|" not in line:
        for part in line.split("|"):
            lead, tail = len(part) - len(part.lstrip()), len(part.rstrip())
            out.append((at + start + min(lead, tail), at + start + tail, part.strip()))
            start += len(part) + 1
    else:
        bounds = [m.start() for m in re.finditer(r"(?<!\\)\|", line)] + [len(line)]
        for b in bounds:
            raw = line[start:b]
            lead, tail = len(raw) - len(raw.lstrip()), len(raw.rstrip())
            out.append((at + start + min(lead, tail), at + start + tail, raw.strip()))
            start = b + 1
    stripped = line.strip()
    if stripped.startswith("|") and out:
        out = out[1:]
    if stripped.endswith("|") and out:
        out = out[:-1]
    return out


def _looks_like_header_row(cells: list[str]) -> bool:
    """True when a sheet's first multi-column row looks like column headers (text/years, not data values)."""
    non_empty = [c for c in cells if c]
    if len(non_empty) < 2:
        return False
    numeric_data = 0
    for c in non_empty:
        # Pure year/quarter labels ("FY2025", "2024", "Q4 2026") are column headers, not numeric data cells.
        if re.fullmatch(r"(?:(?:FY|Q[1-4]|H[12])[\s'’-]*)?(?:19|20)\d\d(?:\s*\([^)]*\))?", c, re.IGNORECASE):
            continue
        if re.fullmatch(r"[\s($€£¥+\-−]*\d[\d,.]*(?:\s*(?:%|bps|x|[kmb]n?))?\)?", c, re.IGNORECASE):
            numeric_data += 1
    return numeric_data == 0


@dataclass(frozen=True)
class _ParsedRow:
    line_start: int
    line_end: int
    spans: tuple[tuple[int, int, str], ...]
    ctx: TableRowContext
    table_idx: int = 0
    table_start: int = 0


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

        # Gather contiguous table block lines.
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
            # Single-line inline pipe text like "Q4 results ($M) | Revenue | 344 | Margin (%) | 16.7".
            # Do not treat as a multi-row grid; figures_in's chunk-level header_context covers it.
            ln_hdr = header_context(ln)
            if ln_hdr:
                banner = banner.merge(ln_hdr)
            i = block_end
            continue

        cols: tuple[str, ...] = inherited_cols
        col_hdrs: tuple[HeaderContext, ...] = inherited_col_hdrs
        start_idx = 0
        if has_md_rule and i + 1 < block_end and _is_table_rule_line(lines[i + 1][2]):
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

        # Also check if a preceding non-empty title line right above the table declared a header scale.
        table_banner = banner
        t_idx = table_count
        t_start = lines[i][0]
        added_rows = False
        for k in data_lines[start_idx:]:
            r_start, r_end, r_ln = lines[k]
            spans = _cell_spans(r_ln, r_start, markdown=has_md_rule)
            if not spans:
                continue
            c_texts = tuple(s[2] for s in spans)
            row_label = next((c for c in c_texts if c and re.search(r"[A-Za-z]", c)), c_texts[0] if c_texts else "")
            row_label_hdr = header_context(row_label)
            eff_banner, own_unit = table_banner, bool(row_label_hdr.scales or row_label_hdr.kinds)
            if own_unit:
                eff_banner = replace(row_label_hdr, currencies=row_label_hdr.currencies or table_banner.currencies)
            elif own_unit := bool(row_label) and is_unscaled(row_label):
                eff_banner = replace(table_banner, scales=table_banner.scales & {_MINOR_SCALE})  # "EPS in pence" does apply
            row_cur = row_label_hdr.currencies
            if not row_cur and (ends := _LABEL_END_CUR_RE.search(row_label)):
                row_cur = frozenset(_currencies_named(ends["cur"]))
            rows.append(
                _ParsedRow(
                    r_start,
                    r_end,
                    tuple(spans),
                    TableRowContext(eff_banner, cols, col_hdrs, row_label, c_texts, row_currencies=row_cur, own_unit=own_unit),
                    table_idx=t_idx,
                    table_start=t_start,
                )
            )
            added_rows = True
        if added_rows:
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
        # Multi-line quote or partial cell quote: find first overlapping row.
        first_line = normalize(quote.split("\n")[0])
        if first_line:
            for r in rows:
                line = source[r.line_start : r.line_end]
                if first_line in normalize(line) or normalize(line) in first_line:
                    return r.ctx
    # Fallback: table banner merged with any header in source/extra_header.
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

    def cell_header(self, start: int, end: int, fallback: HeaderContext, context: HeaderContext | None) -> HeaderContext:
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


def table_cell_context(source: str, start: int, end: int, *, extra_header: str = "") -> TableRowContext | None:
    """If ``[start:end]`` sits inside a table cell of ``source``, return its ``TableRowContext`` with ``col_index`` set."""
    return parse_tables(source, extra_header=extra_header).cell_context(start, end)


def _is_accounting_negative(text: str, m: re.Match[str], kind: str, has_unit: bool, has_cur: bool) -> bool:
    """Distinguish accounting-loss parentheses ``($50M)`` / ``(12.5)`` from positive prose appositives ``Facility ($150M)``."""
    if kind == "multiple":
        return False
    if m["unit2"]:
        return True  # "($12.5) million" or "(3.5)%" puts the unit outside parens -> accounting negative
    if not has_unit and not has_cur:
        return True  # bare "(12.5)" / "(50.0)" without unit or currency -> accounting negative
    lo = max(0, m.start() - 250)
    before = text[lo : m.start()]
    if lo > 0 and not before.strip():
        before = text[: m.start()]
    if not before.strip() or _LOSS_DELIM_RE.search(before):
        return True  # standalone, after ":", "=", "|", "\t", ",", ";", or start of line
    # Two or more spaces before "(" indicates a space-aligned table column ("Net Income    ($50M)").
    ws_match = re.search(r"[ \t]+$", before)
    if ws_match and (len(ws_match[0]) >= 2 or "\t" in ws_match[0]):
        return True
    before_stripped = before.rstrip()
    if _LOSS_VERB_RE.search(before_stripped) or _LOSS_NOUN_RE.search(before_stripped):
        return True
    clause = re.split(r"[,;.|:\n]", before_stripped)[-1]
    return bool(_LOSS_CLAUSE_RE.search(clause))


@dataclass(frozen=True)
class Figure:
    """A number as written: ``$1.18B`` is value 1180000000 to the nearest 10000000, kind ``amount``."""

    value: Decimal
    step: Decimal  # size of the last digit shown, i.e. how precisely it was written
    kind: Literal["amount", "percent", "multiple", "bps"]
    has_unit: bool  # a scale (M, bn), %, bps or x was written next to it
    has_currency: bool
    raw: str
    either_sign: bool = field(default=False, compare=False)
    start: int = field(default=-1, compare=False)  # where it sits in the text it was read from
    end: int = field(default=-1, compare=False)
    currency: str = ""  # normalized ISO code when a currency symbol/code was written (e.g. USD, EUR, JPY)
    header_scales: frozenset[int] = field(default_factory=frozenset, compare=False)
    header_kinds: frozenset[str] = field(default_factory=frozenset, compare=False)
    header_currencies: frozenset[str] = field(default_factory=frozenset, compare=False)


def normalize(text: str) -> str:
    """Fold case, quotes, dashes, ligatures, soft hyphens and spacing, which differ between a PDF and a quote of it."""
    t = unicodedata.normalize("NFKC", text or "").replace("\u00ad", "")
    t = t.translate(str.maketrans({"‘": "'", "’": "'", "“": '"', "”": '"', "–": "-", "—": "-", "−": "-", "‐": "-"}))
    t = re.sub(r"(\w)-\s*\n\s*(\w)", r"\1\2", t)
    return re.sub(r"\s+", " ", t).strip().casefold()


def fold_width(text: str) -> str:
    """Plain digits and spaces, one character for one character, so positions still point into ``text``. A footnote
    mark becomes a space: "344¹" is 344, not 3441."""
    if (text or "").isascii():
        return text or ""

    def one(c: str) -> str:
        if c.isascii():
            return c
        if unicodedata.category(c) == "No":
            return " "
        n = unicodedata.normalize("NFKC", c)
        return n if len(n) == 1 else c

    return "".join(map(one, text))


_STEPS = (Decimal(1), Decimal("0.1"), Decimal("0.01"), Decimal("0.001"), Decimal("0.0001"))


def figures_in(text: str, *, context: HeaderContext | None = None, tables: TableIndex | None = None) -> list[Figure]:
    """Every number in ``text`` with its scale and unit applied. Basis points become percent (50 bps is 0.5%).

    When ``context`` is given (e.g. a table's ``HeaderContext`` travelling with a quoted row), its scale, unit and
    currency apply to bare numbers in ``text`` alongside any headers written inside ``text`` itself.
    """
    out: list[Figure] = []
    text = fold_width(text)
    doc_hdr = header_context(text).merge(context)
    table_idx = tables if tables is not None else parse_tables(text)

    ratios = {
        r.start(): r.end()
        for r in (_RATIO_RE.finditer(text) if "1" in text else ())
        if not _FROM_RE.search(text[max(0, r.start() - 12) : r.start()])
    }
    ratio_end = -1
    for m in _NUMBER_RE.finditer(text):
        if m.start("num") < ratio_end:
            continue  # the "1.00" of "6.50 to 1.00"
        raw_num = m["num"]
        digits = raw_num.replace(",", "") if "," in raw_num else raw_num
        try:
            value = Decimal(digits)
        except InvalidOperation:
            continue
        bracketed = m["neg"] == "(" and bool(m["close"])
        dot = digits.find(".")
        if dot < 0:
            step = _STEPS[0]
        else:
            frac = len(digits) - dot - 1
            step = _STEPS[frac] if frac < len(_STEPS) else Decimal(1).scaleb(-frac)
        ratio_end = max(ratio_end, ratios.get(m.start("num"), -1))
        is_ratio = m.start("num") in ratios
        unit_text = "x" if is_ratio else m["unit"] or (m["unit2"] if bracketed else None)
        kind, value, step, has_unit = _with_unit(value, step, unit_text)
        cur_code = _currency_code(m["cur"] or m["cur2"] or m["cur3"])
        minor = _MINOR_UNITS.get((unit_text or "").casefold())
        if minor and cur_code:
            value, step, has_unit = value * 100, step * 100, False  # "$0.42c" is already in dollars
        elif minor:
            cur_code = minor
        elif m["cur"] in ("GBp", "GBX", "GBX."):
            cur_code, value, step, has_unit = "GBP", value / 100, step / 100, True
        has_cur = bool(cur_code)
        # A dash immediately following the previous figure ("14%–16%", "$340M–$350M") is a range separator, not a minus sign.
        is_range_dash = (
            bool(m["neg"])
            and m["neg"] != "("
            and bool(out)
            and text[out[-1].end : m.start()].strip() == ""
        )
        negative = bool(m["neg2"]) or (bool(m["neg"] and m["neg"] != "(") and not is_range_dash)
        is_acct_neg = bracketed and _is_accounting_negative(text, m, kind, has_unit, has_cur)
        if negative or is_acct_neg:
            value = -value
        if is_ratio:
            end = ratio_end
        elif m["cur2"]:
            end = m.end("cur2")
        elif m["cur3"]:
            end = m.end("cur3")
        elif bracketed:
            end = m.end("unit2") if m["unit2"] else m.end("close")
        else:
            end = m.end("unit") if m["unit"] else m.end("num")
        start = (
            m.start()
            if bracketed or (m["neg"] not in (None, "(") and not is_range_dash)
            else (m.start("cur") if m["cur"] else m.start("num"))
        )
        hc = table_idx.cell_header(start, end, doc_hdr, context)
        out.append(
            Figure(
                value, step, kind, has_unit, has_cur, text[start:end].strip(), False, start, end,
                cur_code, hc.scales, hc.kinds, hc.currencies,
            )
        )
    # "$340–350M" and "3.0 to 3.5x": the first number takes the unit written after the second,
    # and the second inherits the currency written before the first.
    for i in range(len(out) - 1):
        a, b = out[i], out[i + 1]
        gap = text[a.end : b.start]
        if not _RANGE_GAP_RE.fullmatch(gap):
            continue
        if "and" in gap.casefold():
            lo = max(0, a.start - 40)
            pre = text[lo : a.start]
            if lo > 0 and not pre.strip():
                pre = text[: a.start]
            if not pre.rstrip().casefold().endswith("between"):
                continue
        if not a.has_unit and b.has_unit:
            unit = re.search(rf"(?:{_UNIT})\)?$", b.raw, re.IGNORECASE | re.VERBOSE)
            if unit:
                kind, value, step, _ = _with_unit(a.value, a.step, unit[0].rstrip(")"))
                out[i] = replace(a, value=value, step=step, kind=kind, has_unit=True)
                a = out[i]
        if a.currency and not b.currency and b.kind == "amount":
            out[i + 1] = replace(b, has_currency=True, currency=a.currency)
    return out


def _with_unit(value: Decimal, step: Decimal, unit: str | None):
    if not unit:
        return "amount", value, step, False
    u = unit.casefold()
    if " " in u or "\t" in u or "\n" in u:
        u = re.sub(r"\s", "", u)
    if u in ("%", "percent", "pp", "ppt", "ppts") or u.startswith("percentagepoint"):
        return "percent", value, step, True
    if u in ("bps", "basispoint", "basispoints"):
        return "percent", value / 100, step / 100, True
    if u in ("x", "times", "turn", "turns"):
        return "multiple", value, step, True
    if u in _MINOR_UNITS:
        return "amount", value / 100, step / 100, True
    if u in _SCALES:
        return "amount", value.scaleb(_SCALES[u]), step.scaleb(_SCALES[u]), True
    return "amount", value, step, False


def matching_figures(claim: Figure, figures: Iterable[Figure]) -> list[Figure]:
    """The ``figures`` that say the same as ``claim``, allowing the claim to be a rounding ("4.1x" for "4.08x").

    Units and currencies must agree when written. A bare number without a unit only scales or adopts a unit when an
    explicit header in its text declares that scale/unit (e.g. "($M)" or "Margin (%)") — except a decimal fraction
    such as ``0.182`` for ``18.2%``, which is how spreadsheets and warehouse fields store a percentage.
    """

    def close(theirs: Decimal, their_step: Decimal, ours: Decimal = claim.value, our_step: Decimal = claim.step) -> bool:
        return abs(theirs - ours) <= (our_step / 2 if our_step >= their_step else 0)

    def same(f: Figure) -> bool:
        if claim.currency and f.currency and claim.currency != f.currency:
            return False
        if claim.currency and not f.currency and f.header_currencies and claim.currency not in f.header_currencies:
            return False
        if f.currency and not claim.currency and not claim.has_unit and claim.header_currencies and f.currency not in claim.header_currencies:
            return False
        if _MINOR_SCALE in f.header_scales and not f.has_unit and claim.kind == "amount" and (claim.has_currency or claim.has_unit):
            return any(close(f.value.scaleb(n), f.step.scaleb(n)) for n in f.header_scales)  # 42 under "(pence)" is not £42
        if f.kind == claim.kind and close(f.value, f.step):
            return True
        if not f.has_unit and claim.has_unit:
            if claim.kind == "amount":
                if not f.header_scales:
                    return False
                if claim.currency and f.header_currencies and claim.currency not in f.header_currencies:
                    return False
                return any(close(f.value.scaleb(n), f.step.scaleb(n)) for n in f.header_scales)
            if f.has_currency:
                return False
            if claim.kind == "percent":
                if "bps" in f.header_kinds and close(f.value / 100, f.step / 100):
                    return True
                if "percent" in f.header_kinds and close(f.value, f.step):
                    return True
                return abs(f.value) < 1 and f.step < 1 and close(f.value * 100, f.step * 100)
            if claim.kind == "bps":
                return not f.header_scales and not f.header_currencies and close(f.value, f.step)
            if claim.kind == "multiple":
                return "multiple" in f.header_kinds and close(f.value, f.step)
            return False
        if f.has_unit and not claim.has_unit:
            if f.kind == "amount":
                if not claim.header_scales:
                    return False
                if f.currency and claim.header_currencies and f.currency not in claim.header_currencies:
                    return False
                return any(close(f.value, f.step, claim.value.scaleb(n), claim.step.scaleb(n)) for n in claim.header_scales)
            if claim.has_currency:
                return False
            if f.kind == "percent" and "bps" in claim.header_kinds:
                return close(f.value, f.step, claim.value / 100, claim.step / 100)
            return f.kind in claim.header_kinds and close(f.value, f.step)
        return False

    out = []
    for f in figures:
        if same(f) or ((f.either_sign or claim.either_sign) and same(replace(f, value=-f.value))):
            out.append(f)
    return out


def figure_supported(claim: Figure, source: str, *, context: HeaderContext | None = None) -> bool:
    """Whether ``source`` has this figure. See ``matching_figures`` for what counts as the same."""
    return bool(matching_figures(claim, figures_in(source, context=context)))


# ---------------------------------------------------------------- dates

_MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"]
_MONTH = (
    r"(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sept?(?:ember)?|oct(?:ober)?"
    r"|nov(?:ember)?|dec(?:ember)?)\.?"
)
_YEAR = r"(?:19|20)\d\d"
_ORDINALS = {"first": 1, "second": 2, "third": 3, "fourth": 4}
_DATE_RES = [
    re.compile(p, re.IGNORECASE)
    for p in (
        rf"\b(?P<y>{_YEAR})-(?P<mm>0[1-9]|1[0-2])-(?P<d>0[1-9]|[12]\d|3[01])(?!\d)",
        rf"\b(?P<d>\d{{1,2}})(?:st|nd|rd|th)?\s+(?:of\s+)?(?P<m>{_MONTH})(?:,?\s+(?P<y>{_YEAR}))?(?!\w)",
        rf"\b(?P<m>{_MONTH})\s+(?P<d>\d{{1,2}})(?:st|nd|rd|th)?(?:,?\s+(?P<y>{_YEAR}))?(?![\w%]|\.\d)",
        rf"\b(?P<m>{_MONTH}),?\s+(?P<y>{_YEAR})\b",
        rf"\b(?P<a>\d{{1,2}})[/.](?P<b>\d{{1,2}})[/.](?P<y>{_YEAR})\b",
        rf"\bQ(?P<q>[1-4])(?:[\s-]*(?:of\s+)?(?:FY\s?)?['’]?(?P<y>{_YEAR}|\d\d(?![\d.,%\w])))?(?!\w)",
        rf"\b(?P<q>[1-4])Q\s?['’]?(?P<y>{_YEAR}|\d\d)?(?!\w)",
        rf"\b(?P<qw>first|second|third|fourth)[\s-]+quarter(?:\s+(?:of\s+)?(?:fiscal\s+)?(?P<y>{_YEAR}))?\b",
        rf"\bH(?P<h>[12])(?:[\s-]*(?:of\s+)?['’]?(?P<y>{_YEAR}|\d\d(?![\d.,%\w])))?(?!\w)",
        rf"\b(?P<h>[12])H\s?['’]?(?P<y>{_YEAR}|\d\d)?(?!\w)",
        rf"\b(?:FY\s?['’]?|fiscal\s+(?:year\s+)?)(?P<y>{_YEAR}|\d\d)\b",
        rf"(?<![\w.,$€£¥#-])(?P<y>{_YEAR})(?![\d%]|,\d|\.\d|\s?(?:x|bps|[kmb]n?|million|billion|percent)\b)",
    )
]


@dataclass(frozen=True)
class DateMention:
    """A date as precisely as it was written: a day, a month, a quarter, a half or just a year."""

    year: int | None = None
    half: int | None = None
    quarter: int | None = None
    month: int | None = None
    day: int | None = None
    raw: str = field(default="", compare=False)
    either_order: bool = field(default=False, compare=False)  # 03/04/2026 may be March 4 or April 3
    start: int = field(default=-1, compare=False)
    end: int = field(default=-1, compare=False)


def dates_in(text: str) -> list[DateMention]:
    text = fold_width(text)
    taken = [False] * len(text)
    out: list[DateMention] = []
    for rx in _DATE_RES:
        for m in rx.finditer(text):
            if any(taken[m.start() : m.end()]):
                continue
            g = m.groupdict()
            year = int(g["y"]) if g.get("y") else None
            if year is not None and year < 100:
                year += 2000
            month = _MONTHS.index(g["m"][:3].casefold()) + 1 if g.get("m") else int(g["mm"]) if g.get("mm") else None
            day = int(g["d"]) if g.get("d") else None
            either = False
            if g.get("a"):
                a, b = int(g["a"]), int(g["b"])
                day, month, either = (a, b, a <= 12 and b <= 12 and a != b) if b <= 12 else (b, a, False)
            if (day is not None and not 1 <= day <= 31) or (month is not None and not 1 <= month <= 12):
                continue
            quarter = int(g["q"]) if g.get("q") else _ORDINALS.get((g.get("qw") or "").casefold())
            half = int(g["h"]) if g.get("h") else None
            taken[m.start() : m.end()] = [True] * (m.end() - m.start())
            out.append(DateMention(year, half, quarter, month, day, m[0].strip(), either, m.start(), m.end()))
    return sorted(out, key=lambda d: d.start)


def matching_dates(claim: DateMention, dates: Iterable[DateMention]) -> list[DateMention]:
    """The ``dates`` that are at least as precise as ``claim`` and agree with it: "Q2 2027" supports "2027"."""

    def same(c: DateMention, d: DateMention) -> bool:
        return all(
            getattr(c, part) is None or getattr(c, part) == getattr(d, part)
            for part in ("year", "half", "quarter", "month", "day")
        )

    def swap(d: DateMention) -> DateMention:
        return replace(d, day=d.month, month=d.day)

    return [
        d
        for d in dates
        if same(claim, d)
        or (d.either_order and same(claim, swap(d)))
        or (claim.either_order and same(swap(claim), d))
    ]


def date_supported(claim: DateMention, source: str) -> bool:
    return bool(matching_dates(claim, dates_in(source)))


# ---------------------------------------------------------------- quotes and sources


def match_quote(quote: str, source: str) -> QuoteMatch:
    """``exact`` if the source contains the quote apart from spacing and typography, ``close`` if all its words appear
    together in order, the source having a few more at most (a hyphenated line break, a dropped footnote mark or small
    word), and every number in it is there. One word swapped for another ("Lender" for "Borrower") is ``missing``."""
    q, s = normalize(quote), normalize(source)
    if not s:
        return "no_source"
    if not q:
        return "missing"
    if q in s:
        return "exact"
    words = _quote_words(re.sub(r"\[(\w)\]", r"\1", q))  # "[t]he Borrower"
    if len(words) < 4:
        return "missing"
    span = len(words) + max(2, len(words) // 6)
    words = [w for w in words if w not in _ARTICLES]
    hay = [w for w in _quote_words(s) if w not in _ARTICLES]
    turns = _turning_words(words)
    for i in range(len(hay) if words else 0):
        if _same_word(words, 0, hay, i) is None:
            continue
        window, at, n = hay[i : i + span], 0, 0
        while n < len(words):
            step = next(((j, m) for j in range(at, len(window)) if (m := _same_word(words, n, window, j))), None)
            if step is None:
                break
            at, n = step[0] + step[1][1], n + step[1][0]
        # "shall permit" for "shall not permit" is one word off and the opposite
        if n >= len(words) and _turning_words(window[:at]) == turns:
            return "close" if all(figure_supported(f, source) for f in figures_in(quote)) else "missing"
    return "missing"


# Not "a": that is also the A of "Term Loan A".
_ARTICLES = frozenset({"the", "an", "this", "that", "these", "those"})


def _quote_words(text: str) -> list[str]:
    return [w for x in re.findall(r"[\w.%$]+", text) if (w := x.strip("._"))]


def _same_word(words: list[str], n: int, hay: list[str], j: int) -> tuple[int, int] | None:
    """How many words of the quote and of the source are the same word at ``n`` and ``j``, else ``None``: also one that
    a line break has split ("cov- enant") and one with a footnote mark behind it ("facility2")."""
    w, h = words[n], hay[j]
    if w == h:
        return 1, 1
    if h.startswith(w) and re.fullmatch(r"\d{1,2}", h[len(w) :]) and re.fullmatch(r"[a-z]{3,}|\$?[\d.]*\d[%x]", w):
        return 1, 1
    if w.startswith(h) and j + 1 < len(hay) and w == h + hay[j + 1] and w.isalpha():
        return 1, 2
    if h.startswith(w) and n + 1 < len(words) and h == w + words[n + 1] and h.isalpha():
        return 2, 1
    return None


# Words that turn a sentence round. A quote may lose a footnote mark, never one of these.
_TURNING = frozenset(
    """not no never none nor neither without unless except excluding cannot may might shall must should will would can could
    only if until least most more less than above below don doesn didn isn aren wasn weren won wouldn couldn shouldn hasn
    haven hadn""".split()  # noqa: SIM905
)


def _turning_words(words: Iterable[str]) -> list[str]:
    return sorted(w for w in (x.strip(".") for x in words) if w in _TURNING)


def source_words(quote: str, source: str) -> str:
    """The source's own words for a quote that is only ``close``, so a slip in the quote is never shown as its text."""
    if match_quote(quote, source) != "close":
        return quote

    def words(t: str) -> set[str]:
        return {w.strip(".") for w in re.findall(r"[\w.%$]+", normalize(t))} - {""}

    want = words(quote)
    size = len(quote.split()) + max(2, len(quote.split()) // 6)
    spans = [m.span() for m in re.finditer(r"\S+", source)]
    ours = [not want.isdisjoint(words(source[a:b])) for a, b in spans]
    best, shown = (0, 0), quote
    for i in (i for i, mine in enumerate(ours) if mine):
        inside = [j for j in range(i, min(i + size, len(spans))) if ours[j]]
        score = (len(inside), -(inside[-1] - i))
        if score > best:
            best, shown = score, source[spans[i][0] : spans[inside[-1]][1]]
    return shown


@dataclass
class Source:
    """One thing a run read: a warehouse row, a passage, a note, or the output of a sandbox step."""

    server: str
    object_ref: str
    task_id: str
    title: str
    text: str
    label_id: int
    kind: str = ""
    artifact_id: str | None = None
    doc: str = ""  # the document this is part of, so two passages of one file count as one source
    page: int | None = None
    pages: int = 1
    sheet: str | None = None
    code: str = ""  # sandbox only: what the agent typed, which proves nothing by itself
    inputs: list[Any] = field(default_factory=list)
    written_by_agent: bool = False


def run_sources(
    conn, root_task_id: str, *, server: str | None = None, object_ref: str | None = None,
    artifact_id: str | None = None, limit: int = 600,
) -> list[Source]:  # fmt: skip
    """Everything a run read, with the text it saw. Passages of room files come from the stored file, which doesn't
    change, because the log keeps only the first part of a long one."""
    rows = conn.execute(
        """select r.task_id, r.server, r.object_ref, r.label_id, r.evidence, c.text as chunk_text, c.heading, c.page as chunk_page
           from read_log r
           left join space_file_chunk c on r.server = 'room_files' and c.chunk_id = r.object_ref
           where r.root_task_id = %s and r.evidence <> '{}'::jsonb
             and (%s::text is null or r.server = %s)
             and (%s::text is null or r.object_ref = %s or (%s::text is not null and r.evidence->>'artifact_id' = %s))
           order by r.id limit %s""",
        (root_task_id, server, server, object_ref, object_ref, artifact_id, artifact_id, limit),
    ).fetchall()
    out: list[Source] = []
    for r in rows:
        ev = r["evidence"] if isinstance(r["evidence"], dict) else {}
        art = ev.get("artifact_id") if isinstance(ev.get("artifact_id"), str) else None
        if r["server"] == "artifacts":
            out.extend(_file_sources(conn, r))
            continue
        ref = r["object_ref"] or ""
        text = _flatten({**ev, "text": r["chunk_text"]} if r["chunk_text"] else ev)
        page = ev.get("page") if ev.get("page") is not None else r["chunk_page"]
        heading = str(ev.get("heading") or r["heading"] or "")
        out.append(
            Source(
                server=r["server"], object_ref=ref, task_id=r["task_id"], title=str(ev.get("title") or ref),
                text=text, label_id=r["label_id"], kind=str(ev.get("kind") or ""), artifact_id=art,
                doc=f"{r['server']}:{art or ev.get('doc_id') or ref}", page=int(page) if page is not None else None,
                pages=max(1, int(ev.get("pages") or 1)),
                sheet=heading.split(":", 1)[1].strip()[:200] if heading.lower().startswith("sheet:") else None,
                code=str(ev.get("code") or ""), inputs=ev["inputs"] if isinstance(ev.get("inputs"), list) else [],
            )
        )  # fmt: skip
    return out


def _file_sources(conn, r: dict) -> list[Source]:
    """``artifacts.read`` logs only a title, but a version of a file never changes, so read what the run was given."""
    art = conn.execute(
        """select artifact_id, coalesce(title, name) as title, inline_content, task_id, uploaded_by from artifact
           where artifact_id = %s""",
        (r["object_ref"],),
    ).fetchone()
    if not art:
        return []
    chunks = (
        [{"page": None, "heading": "", "text": art["inline_content"]}]
        if art["inline_content"] is not None
        else conn.execute(
            "select page, heading, text from space_file_chunk where artifact_id = %s order by ord limit 40",
            (art["artifact_id"],),
        ).fetchall()
    )
    return [
        Source(
            server="artifacts", object_ref=art["artifact_id"], task_id=r["task_id"], title=art["title"],
            text=c["text"], label_id=r["label_id"], kind="artifact", artifact_id=art["artifact_id"],
            doc=f"room_files:{art['artifact_id']}", page=c["page"],
            sheet=c["heading"].split(":", 1)[1].strip()[:200] if str(c["heading"] or "").lower().startswith("sheet:") else None,
            written_by_agent=art["task_id"] is not None,
        )
        for c in chunks
        if c["text"]
    ]  # fmt: skip


def source_text(conn, root_task_id: str, ref: EvidenceRef) -> str:
    """What the run actually read from this source. Only sources in the run's own read log count: a citation to
    something it never opened has no text here, and so can never be confirmed."""
    found = run_sources(
        conn, root_task_id, server=ref.server, object_ref=ref.object_ref, artifact_id=ref.artifact_id, limit=400
    )
    exact = [s for s in found if s.object_ref == ref.object_ref]
    return "\n".join(s.text for s in exact or found if s.text and _covers_page(s, ref.page))


def _covers_page(s: Source, page: int | None) -> bool:
    """A document read whole is logged once, with its first page and how many pages it has."""
    return page is None or s.page is None or s.page <= page < s.page + s.pages


_NOT_CONTENT = {
    "kind", "doc_id", "artifact_id", "chunk_id", "uploaded_by", "page", "pages", "passage", "score", "code", "cell", "sql",
    "exit_code", "inputs", "task_sources", "session_id",
}  # fmt: skip

_PROSE = {"text", "stdout", "stderr"}  # shown as they are, so a quote from one matches it word for word


def _flatten(value: Any) -> str:
    if isinstance(value, dict):
        return "\n".join(_flatten(v) if isinstance(v, (dict, list)) else str(v) if k in _PROSE else f"{k}: {v}"
                         for k, v in value.items() if k not in _NOT_CONTENT and v not in (None, ""))  # fmt: skip
    if isinstance(value, list):
        return "\n".join(_flatten(v) for v in value)
    return str(value)


def check_evidence(conn, root_task_id: str, ref: EvidenceRef) -> QuoteMatch:
    """Whether the cited source, as this run read it, contains the quote."""
    return match_quote(ref.quote, source_text(conn, root_task_id, ref))
