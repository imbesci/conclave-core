"""Deterministic checks that a quote, figure or date really is in the source it cites.

Every feature that shows a citation (review grids, verified answers, monitors) uses this, so "supported" means the same
thing everywhere. No model is involved: a model may propose a quote, but this decides whether the source contains it.
"""

from __future__ import annotations

import re
import unicodedata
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
    "000": 3, "000s": 3, "thousands": 3, "millions": 6, "billions": 9, "trillions": 12,
}
_UNIT = r"""%|percent(?:age\spoints?)?\b|per\s?cent\b|ppts?\b|pp\b|bps\b|basis\spoints?\b|x\b|times\b|turns?\b
            |(?:thousand|million|billion|trillion|mm|mn|bn|tn|[kmbt])\b"""
_CURRENCY_CODES = r"USD|EUR|GBP|CHF|JPY|CAD|AUD|SGD|HKD|NZD|SEK|NOK|DKK"
_CURRENCY = rf"(?:US|HK|NZ|[CAS])?\$|[€£¥]|(?<![A-Za-z])(?:{_CURRENCY_CODES})\b"
_CURRENCY_MAP = {
    "$": "USD", "US$": "USD", "USD": "USD",
    "€": "EUR", "EUR": "EUR",
    "£": "GBP", "GBP": "GBP",
    "¥": "JPY", "JPY": "JPY",
    "CHF": "CHF",
    "C$": "CAD", "CAD": "CAD",
    "A$": "AUD", "AUD": "AUD",
    "HK$": "HKD", "HKD": "HKD",
    "NZ$": "NZD", "NZD": "NZD",
    "S$": "SGD", "SGD": "SGD",
    "SEK": "SEK", "NOK": "NOK", "DKK": "DKK",
}
_NUMBER_RE = re.compile(
    rf"""(?<![\w.])
    (?P<neg>\(|[-−–](?=(?:{_CURRENCY})?\s?\.?\d))?\s*
    (?P<cur>{_CURRENCY})?\s*
    (?P<neg2>[-−](?=\.?\d))?
    (?P<num>\d{{1,3}}(?:,\d{{3}})+(?:\.\d+)?|\d+(?:\.\d+)?|\.\d+)
    (?:\s*(?P<unit>{_UNIT}))?
    (?:(?P<close>\))(?:\s*(?P<unit2>{_UNIT}))?)?
    (?:\s+(?P<cur2>{_CURRENCY_CODES})\b)?
    """,
    re.IGNORECASE | re.VERBOSE,
)
_RANGE_GAP_RE = re.compile(r"\s*(?:-|–|—|−|to|and)\s*", re.IGNORECASE)
_HEADER_PAREN_SCALE_RE = re.compile(
    rf"\(\s*(?P<in1>in\s+)?(?:(?P<cur>{_CURRENCY})\s*)?(?P<in2>in\s+)?"
    r"(?P<scale>thousands?|000s?|millions?|billions?|trillions?|mm|mn|bn|tn|[kmbt])\s*\)",
    re.IGNORECASE,
)
_HEADER_IN_SCALE_RE = re.compile(
    rf"(?:(?P<cur>{_CURRENCY})\s+)?\bin\s+(?:(?P<cur2>{_CURRENCY})\s+)?"
    r"(?P<scale>thousands?|millions?|billions?|trillions?)\b",
    re.IGNORECASE,
)
_HEADER_PAREN_UNIT_RE = re.compile(
    r"\(\s*(?P<unit>%|percent|pct|bps|basis\s+points?|x|times|turns?)\s*\)",
    re.IGNORECASE,
)


def _currency_code(raw: str | None) -> str:
    if not raw:
        return ""
    return _CURRENCY_MAP.get(raw.strip().upper(), "")


def _header_context(text: str) -> tuple[frozenset[int], frozenset[str], frozenset[str]]:
    """Explicit scale, unit, and currency headers written in a table or section (e.g. '($M)', 'Margin (%)', 'in millions')."""
    scales: set[int] = set()
    kinds: set[str] = set()
    currencies: set[str] = set()
    for m in _HEADER_PAREN_SCALE_RE.finditer(text):
        raw_scale = m["scale"]
        cur = _currency_code(m["cur"])
        # Avoid mistaking legal clause markers like "(b)" or "(m)" for scale headers unless paired with currency/"in"/uppercase.
        if len(raw_scale) == 1 and not cur and not (m["in1"] or m["in2"]) and raw_scale.islower():
            continue
        scales.add(_HEADER_SCALES[raw_scale.casefold()])
        if cur:
            currencies.add(cur)
    for m in _HEADER_IN_SCALE_RE.finditer(text):
        scales.add(_HEADER_SCALES[m["scale"].casefold()])
        cur = _currency_code(m["cur"] or m["cur2"])
        if cur:
            currencies.add(cur)
    for m in _HEADER_PAREN_UNIT_RE.finditer(text):
        u = m["unit"].casefold()
        if u.startswith(("%", "percent", "pct", "bps", "basis")):
            kinds.add("percent")
        else:
            kinds.add("multiple")
    return frozenset(scales), frozenset(kinds), frozenset(currencies)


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


def figures_in(text: str) -> list[Figure]:
    """Every number in ``text`` with its scale and unit applied. Basis points become percent (50 bps is 0.5%)."""
    out: list[Figure] = []
    text = fold_width(text)
    h_scales, h_kinds, h_currencies = _header_context(text)
    for m in _NUMBER_RE.finditer(text):
        digits = m["num"].replace(",", "")
        try:
            value = Decimal(digits)
        except InvalidOperation:
            continue
        bracketed = m["neg"] == "(" and bool(m["close"])
        step = Decimal(1).scaleb(-len(digits.split(".")[1])) if "." in digits else Decimal(1)
        kind, value, step, has_unit = _with_unit(value, step, m["unit"] or (m["unit2"] if bracketed else None))
        negative = bool(m["neg2"]) or bool(m["neg"] and m["neg"] != "(")
        # Accounting parentheses "(12.5)", "($50M)", "(3.5)%" are strictly negative; "(4.10x)" is a positive multiple aside.
        if negative or (bracketed and kind != "multiple"):
            value = -value
        cur_code = _currency_code(m["cur"] or m["cur2"])
        has_cur = bool(cur_code)
        if m["cur2"]:
            end = m.end("cur2")
        elif bracketed:
            end = m.end("unit2") if m["unit2"] else m.end("close")
        else:
            end = m.end("unit") if m["unit"] else m.end("num")
        start = m.start() if bracketed or m["neg"] not in (None, "(") else (m.start("cur") if m["cur"] else m.start("num"))
        out.append(
            Figure(
                value, step, kind, has_unit, has_cur, text[start:end].strip(), False, start, end,
                cur_code, h_scales, h_kinds, h_currencies,
            )
        )
    # "$340–350M" and "3.0 to 3.5x": the first number takes the unit written after the second,
    # and the second inherits the currency written before the first.
    for i in range(len(out) - 1):
        a, b = out[i], out[i + 1]
        gap = text[a.end : b.start]
        if not _RANGE_GAP_RE.fullmatch(gap):
            continue
        if "and" in gap.casefold() and not text[: a.start].rstrip().casefold().endswith("between"):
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
    u = re.sub(r"\s", "", (unit or "").casefold())
    if u in ("%", "percent", "pp", "ppt", "ppts") or u.startswith("percentagepoint"):
        return "percent", value, step, True
    if u in ("bps", "basispoint", "basispoints"):
        return "percent", value / 100, step / 100, True
    if u in ("x", "times", "turn", "turns"):
        return "multiple", value, step, True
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
            return f.kind in claim.header_kinds and close(f.value, f.step)
        return False

    out = []
    for f in figures:
        if same(f) or ((f.either_sign or claim.either_sign) and same(replace(f, value=-f.value))):
            out.append(f)
    return out


def figure_supported(claim: Figure, source: str) -> bool:
    """Whether ``source`` has this figure. See ``matching_figures`` for what counts as the same."""
    return bool(matching_figures(claim, figures_in(source)))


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
        rf"\b(?P<m>{_MONTH})\s+(?P<d>\d{{1,2}})(?:st|nd|rd|th)?(?:,?\s+(?P<y>{_YEAR}))?(?![\w.%])",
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
    """``exact`` if the source contains the quote apart from spacing and typography, ``close`` if nearly all its words
    appear together in order (a hyphenated line break, a dropped footnote mark) and every number in it is there."""
    q, s = normalize(quote), normalize(source)
    if not s:
        return "no_source"
    if not q:
        return "missing"
    if q in s:
        return "exact"
    words = re.findall(r"[\w.%$]+", q)
    if len(words) < 4:
        return "missing"
    hay = re.findall(r"[\w.%$]+", s)
    span = len(words) + max(2, len(words) // 6)
    best = 0
    for i, w in enumerate(hay):
        if w not in words[:2]:
            continue
        window, cursor, hits = hay[i : i + span], 0, 0
        for word in words:
            if word in window[cursor:]:
                cursor = window.index(word, cursor) + 1
                hits += 1
        best = max(best, hits)
    if best / len(words) < 0.9:
        return "missing"
    return "close" if all(figure_supported(f, source) for f in figures_in(quote)) else "missing"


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
            doc=f"room_files:{art['artifact_id']}", page=c["page"], written_by_agent=art["task_id"] is not None,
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
    "exit_code", "inputs",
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
