from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from decimal import Decimal, InvalidOperation
from typing import Literal

from session_svc.claims.evidence.headers import HeaderContext, _currency_code, header_context
from session_svc.claims.evidence.number_patterns import (
    _FROM_RE,
    _LOSS_CLAUSE_RE,
    _LOSS_DELIM_RE,
    _LOSS_NOUN_RE,
    _LOSS_VERB_RE,
    _NUMBER_RE,
    _RANGE_GAP_RE,
    _RATIO_RE,
)
from session_svc.claims.evidence.scales import _MINOR_SCALE, _MINOR_UNITS, _SCALES, _UNIT
from session_svc.claims.evidence.tables import TableIndex, parse_tables


def _is_accounting_negative(text: str, m: re.Match[str], kind: str, has_unit: bool, has_cur: bool) -> bool:
    """Distinguish accounting-loss parentheses ``($50M)`` / ``(12.5)`` from positive prose appositives ``Facility ($150M)``."""
    if kind == "multiple":
        return False
    if m["unit2"]:
        return True
    if not has_unit and not has_cur:
        return True
    lo = max(0, m.start() - 250)
    before = text[lo : m.start()]
    if lo > 0 and not before.strip():
        before = text[: m.start()]
    if not before.strip() or _LOSS_DELIM_RE.search(before):
        return True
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
    step: Decimal
    kind: Literal["amount", "percent", "multiple", "bps"]
    has_unit: bool
    has_currency: bool
    raw: str
    either_sign: bool = field(default=False, compare=False)
    start: int = field(default=-1, compare=False)
    end: int = field(default=-1, compare=False)
    currency: str = ""
    header_scales: frozenset[int] = field(default_factory=frozenset, compare=False)
    header_kinds: frozenset[str] = field(default_factory=frozenset, compare=False)
    header_currencies: frozenset[str] = field(default_factory=frozenset, compare=False)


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


def _collect_figures(text: str, context: HeaderContext | None, out: list[Figure], doc_hdr, table_idx) -> None:
    ratios = {
        r.start(): r.end()
        for r in (_RATIO_RE.finditer(text) if "1" in text else ())
        if not _FROM_RE.search(text[max(0, r.start() - 12) : r.start()])
    }
    ratio_end = -1
    for m in _NUMBER_RE.finditer(text):
        if m.start("num") < ratio_end:
            continue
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
            value, step, has_unit = value * 100, step * 100, False
        elif minor:
            cur_code = minor
        elif m["cur"] in ("GBp", "GBX", "GBX."):
            cur_code, value, step, has_unit = "GBP", value / 100, step / 100, True
        has_cur = bool(cur_code)
        is_range_dash = (
            bool(m["neg"]) and m["neg"] != "(" and bool(out) and text[out[-1].end : m.start()].strip() == ""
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
                value,
                step,
                kind,
                has_unit,
                has_cur,
                text[start:end].strip(),
                False,
                start,
                end,
                cur_code,
                hc.scales,
                hc.kinds,
                hc.currencies,
            )
        )


def figures_in(
    text: str, *, context: HeaderContext | None = None, tables: TableIndex | None = None
) -> list[Figure]:
    """Every number in ``text`` with its scale and unit applied. Basis points become percent (50 bps is 0.5%).

    When ``context`` is given (e.g. a table's ``HeaderContext`` travelling with a quoted row), its scale, unit and
    currency apply to bare numbers in ``text`` alongside any headers written inside ``text`` itself.
    """
    out: list[Figure] = []
    text = fold_width(text)
    doc_hdr = header_context(text).merge(context)
    table_idx = tables if tables is not None else parse_tables(text)

    _collect_figures(text, context, out, doc_hdr, table_idx)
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

    def close(
        theirs: Decimal, their_step: Decimal, ours: Decimal = claim.value, our_step: Decimal = claim.step
    ) -> bool:
        return abs(theirs - ours) <= (our_step / 2 if our_step >= their_step else 0)

    def same(f: Figure) -> bool:
        if claim.currency and f.currency and claim.currency != f.currency:
            return False
        if (
            claim.currency
            and not f.currency
            and f.header_currencies
            and claim.currency not in f.header_currencies
        ):
            return False
        if (
            f.currency
            and not claim.currency
            and not claim.has_unit
            and claim.header_currencies
            and f.currency not in claim.header_currencies
        ):
            return False
        if (
            _MINOR_SCALE in f.header_scales
            and not f.has_unit
            and claim.kind == "amount"
            and (claim.has_currency or claim.has_unit)
        ):
            return any(close(f.value.scaleb(n), f.step.scaleb(n)) for n in f.header_scales)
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
                return any(
                    close(f.value, f.step, claim.value.scaleb(n), claim.step.scaleb(n))
                    for n in claim.header_scales
                )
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
