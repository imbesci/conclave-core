from __future__ import annotations

import re
from bisect import bisect_left
from collections.abc import Iterable
from decimal import Decimal
from functools import lru_cache
from itertools import pairwise

from session_svc.claims.claim_dates import _in_table, _sentence_dates
from session_svc.claims.clauses import _SENT_STOP_RE
from session_svc.claims.evidence.dates import DateMention, dates_in
from session_svc.claims.evidence.figures import Figure
from session_svc.claims.hits.positions import _base_sheet_name, _ClaimSubject
from session_svc.claims.periods.comparing import _text_has_non_annual_period
from session_svc.claims.periods.patterns import _INLINE_SUBANNUAL_WORD_RE
from session_svc.claims.ready_source.candidates import _cell_place
from session_svc.claims.ready_source.source import ReadySource
from session_svc.claims.ready_source.tables import _sheet_words
from session_svc.claims.subjects.names import words_of
from session_svc.claims.subjects.words import _METRICS
from session_svc.claims.vocabulary import _FINANCIAL_NOUNS

_VERSUS_RE = re.compile(r"\b(?:versus|vs\.?|v\.?)\s+(?:(?:a|an|the|only|just)\s+)?$", re.IGNORECASE)


_NAMED_NEXT_RE = re.compile(
    r"\s+(?!(?:in|at|for|on|as|a|the|and|or|but|by|of|last|prior|previously|FY|Q|H)\b)[A-Za-z]{3}"
)


_TAKEN_BACK_RE = re.compile(
    r"\b(?:(?:before|prior\s+to|pending|subject\s+to)\s+(?:(?:the|any|its|an?)\s+)?(?:restat|adjust|revis|correct|audit|reclassif|tax)\w*"
    r"|but\s+(?:the\s+)?(?:actual|real|true|correct|final|restated|revised|audited)\b|rumou?r\w*|alleged\w*|erroneous\w*|incorrect\w*|mistaken\w*"
    r"|(?:later|since|subsequently|then|was|been)\s+(?:restated|revised|corrected|withdrawn)"
    r"|(?:on|at|in)\s+(?:an?\s+)?(?:constant[\s-]+currency|pro[\s-]forma|annuali[sz]ed|run[\s-]rate))",
    re.IGNORECASE,
)


def _stands_for_itself(subj: _ClaimSubject, p: ReadySource, hit: Figure) -> bool:
    """Not the figure another one is compared with ("$344M versus $310M"), unless it has a date of its own that the
    claim gives too, and not one the rest of its sentence takes back ("before restatement", "but the actual figure")."""
    if _in_table(p, hit):
        return True
    text = p.source.text
    set_against = (
        not subj.compared
        and _VERSUS_RE.search(text[max(0, hit.start - 20) : hit.start])
        and not _NAMED_NEXT_RE.match(text, hit.end)
    )
    if set_against and not (subj.bound_dates and _sentence_dates(p, hit)[0]):
        return False
    stop = _SENT_STOP_RE.search(text, hit.end, hit.end + 300)
    line_end = text.find("\n", hit.end)
    end = min(stop.start() if stop else hit.end + 300, len(text) if line_end < 0 else line_end)
    nxt = bisect_left(p.other_fig_starts, hit.end)
    if nxt < len(p.other_fig_starts):
        end = min(end, p.other_fig_starts[nxt])
    return all(
        m[0].casefold() in subj.near.casefold()
        for m in _TAKEN_BACK_RE.finditer(text, hit.end, max(hit.end, end))
    )


_SHEET_QUALIFIERS = {
    name: re.compile(rf"\b(?:{words})\b")
    for name, words in {
        "budget": r"budget(?:s|ed)?|bud|aop",
        "plan": r"plan(?:s|ned)?",
        "forecast": r"(?:re)?forecast(?:s|ed)?|r?fcst|project(?:ed|ions?)|proj|estimate[sd]?|est|expect(?:s|ed|ations?)?|outlook",
        "guidance": r"guidance|guided",
        "target": r"target(?:s|ed)?",
        "consensus": r"consensus|street",
        "assumed": r"assum(?:ptions?|e[sd]?|ing)",
        "downside": r"downside",
        "upside": r"upside",
        "stress": r"stress(?:ed)?",
        "bear": r"bear",
        "bull": r"bull",
        "base case": r"base case|(?<!.)base",
        "case": r"cases?|scenarios?|sensitivit(?:y|ies)",
        "pro forma": r"pro ?forma|pf",
        "adjusted": r"adjusted|adj|adjustments?|normali[sz]ed|underlying",
        "restated": r"restated",
        "illustrative": r"illustrative",
        "preliminary": r"prelim(?:inary)?|draft|flash",
        "prior": r"prior|previous|superseded|old",
        "peers": r"peers?|comps|comparables?|competitors?|benchmarks?|benchmarking|industry|sector|precedents?",
        "ltm": r"[lt]tm|l12m",
        "ntm": r"ntm",
    }.items()
}


_NOT_YET_REAL = frozenset(
    {"budget", "plan", "forecast", "guidance", "target", "consensus", "assumed", "downside", "upside", "stress", "bear", "bull",
     "base case", "case"}
)  # fmt: skip


_ACTUAL_RE = re.compile(r"\b(?:actuals?|reported)\b|\b(?:FY|CY)?\s?['’]?(?:19|20)?\d\dA\b", re.IGNORECASE)


_SHEET_COMPARED_RE = re.compile(
    r"\b(?:above|below|over|(?<=.)under|versus|vs|against|than|ahead of|behind|short of|beat|beats|beating"
    r"|missed|misses|missing|met|exceed(?:s|ed|ing)?|in line with|compared (?:to|with)|relative to)"
    r"(?: (?:the|its|our|their|a|management|company|s|initial|original|full|year|annual|fy|\d+))* "
    r"(?:budget|plan|forecast|estimates?|expectations?|outlook|guidance|targets?|consensus|street|peers?|comps|sector|industry|prior|previous)\b"
)


_PLAIN_SHEET_WORDS = (
    _METRICS
    | _FINANCIAL_NOUNS
    | frozenset(
        """pnl bs cf cfs statement statements balance sheet sheets summary data model kpi kpis cover index overview output outputs
        input inputs structure covenants returns dashboard financials financial historical historicals actual actuals reported
        results total notes note schedule schedules table tables sources uses metrics working key figures stats statistics and of the
        for main page chart charts bridge detail details calc calcs company annual lbo dcf wacc irr ratio ratios tab export
        extract report value values capitalization capitalisation cap position years yearly fy cy profile""".split()
    )
)


_UNDOTTED_RE = re.compile(r"\b([A-Z])\.([A-Z])\b\.?")


_CURRENCY_SIGNS = {"usd": "$", "eur": "€", "gbp": "£"}


def _sheet_scope_left(sheet: str) -> str:
    """What is left of a sheet's name without dates, numbers and words such as Summary or P&L: "US", "Retail"."""
    text = sheet
    for d in reversed(dates_in(sheet)):
        text = text[: d.start] + " " + text[d.end :]
    text = _sheet_words(text)
    for rx in _SHEET_QUALIFIERS.values():
        text = rx.sub(" ", text)
    words = [re.sub(r"\d+$", "", w) for w in text.split() if not _INLINE_SUBANNUAL_WORD_RE.fullmatch(w)]
    return " ".join(w for w in words if len(w) > 1 and w not in _PLAIN_SHEET_WORDS)


@lru_cache(maxsize=2048)
def _sheet_scope(sheet: str) -> tuple[frozenset[str], bool, tuple[DateMention, ...], str]:
    """Its qualifiers, whether it covers less than a year, its dates and what else it names."""
    words = _sheet_words(sheet)
    said = frozenset(name for name, rx in _SHEET_QUALIFIERS.items() if rx.search(words))
    return (
        said,
        _text_has_non_annual_period(sheet, is_scope_header=True),
        tuple(dates_in(sheet)),
        _sheet_scope_left(sheet),
    )


def _sheets_named(text: str, sheets: Iterable[str]) -> tuple[set[str], bool]:
    """The sheets of a workbook ``text`` names, and whether it takes two of them together ("US and EU revenue")."""
    rows = {
        s.casefold(): s
        for s in sheets
        if len(s) > 1 and (_sheet_scope(s)[3] or s.casefold() in ("reported", "fy"))
    }
    if not rows:
        return set(), False
    text = _UNDOTTED_RE.sub(r"\1\2", text)
    pats = [
        (rf"{re.escape(s)}(?!\s*['’]?\d)" if len(s) <= 3 and s.isupper() else rf"(?i:{re.escape(s)})")
        for s in sorted(rows.values(), key=len, reverse=True)
    ]
    hits = list(re.finditer(rf"(?<!\w)(?:{'|'.join(pats)})(?!\w)", text))
    joined = any(
        a[0].casefold() != b[0].casefold()
        and re.fullmatch(r"\s*(?:,|&|/|\+|,?\s*\band\b|\bplus\b)\s*(?:the\s+)?", text[a.end() : b.start()])
        for a, b in pairwise(hits)
    )
    return {m[0].casefold() for m in hits}, joined


def _named_for(subj: _ClaimSubject, p: ReadySource) -> tuple[set[str], bool]:
    """The sheets of ``p``'s workbook that the claim names for this part of it: in its own clause, else anywhere."""
    sheets = {sheet for _, sheet, _ in p.doc_all_entries if sheet}
    whole, joined = _sheets_named(subj.whole, sheets)
    return (_sheets_named(subj.near, sheets)[0] or whole) if whole else whole, joined


def _other_sheet_differs(p: ReadySource, hit: Figure, sheet: str) -> bool:
    """Whether another sheet of the same standing gives a different value for the same row and column."""
    place = _cell_place(p, hit)
    if place is None:
        return False
    theirs: dict[str, list[Figure]] = {}
    for other in p.doc_passages:
        name = _base_sheet_name(other.source.sheet)
        if name and name.casefold() != sheet.casefold() and _sheet_scope(name)[:2] == _sheet_scope(sheet)[:2]:
            theirs.setdefault(name.casefold(), []).extend(other.figures_at(place))

    def sizes(f: Figure) -> list[tuple[Decimal, Decimal]]:
        scales = f.header_scales if not f.has_unit and f.header_scales else (0,)
        return [(f.value.scaleb(n), f.step.scaleb(n)) for n in scales]

    def agree(a: Figure, b: Figure) -> bool:
        return any(abs(x - y) <= max(i, j) / 2 for x, i in sizes(a) for y, j in sizes(b))

    return any(figs and not any(agree(hit, f) for f in figs) for figs in theirs.values())


def _sheet_scope_unsaid(
    left: str, subj: _ClaimSubject, p: ReadySource, near: str, about: frozenset[str]
) -> bool:
    """Whether the sheet is about something the claim doesn't mention: "US", "Retail", "Contoso"."""
    whole = _UNDOTTED_RE.sub(r"\1\2", subj.whole)
    exact = set(re.findall(r"\w+", whole))
    known = {*_sheet_words(whole).split(), *_sheet_words(near).split(), *words_of(p.source.title), *about}
    return any(
        not (w.upper() in exact or (len(w) > 3 and w in known) or _CURRENCY_SIGNS.get(w, "\0") in whole)
        for w in left.split()
    )
