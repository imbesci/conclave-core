"""Splits an answer into the claims worth checking, and checks each one against what the run read, by rule.

A claim is a sentence, a bullet or a table cell that has a figure, a date, quoted words, or a source named next to it.
Nothing here calls a model or the database, so the same answer and sources always give the same result.
"""

from __future__ import annotations

import ast
import builtins
import re
import time
from bisect import bisect_left, bisect_right
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from decimal import Decimal, InvalidOperation
from functools import cached_property
from typing import Any, Literal

from conclave_contracts import EvidenceRef

from .claim_subjects import beside, names_in, owners_in, same_metric, same_name, told_after, words_of
from .evidence import (
    _RANGE_GAP_RE,
    DateMention,
    Figure,
    HeaderContext,
    Source,
    TableIndex,
    TableRowContext,
    dates_in,
    figures_in,
    fold_width,
    header_context,
    match_quote,
    matching_dates,
    matching_figures,
    parse_tables,
    source_words,
    split_table_cells,
)

Verdict = Literal["supported", "calculated", "partial", "unsupported", "unchecked"]
PASSING: frozenset[str] = frozenset({"supported", "calculated"})
MAX_CLAIMS = 200
MAX_CLAIM_CHARS = 800

# Words that say which way a figure moved or which side of a limit it is on. A source that says the opposite next to
# the same number doesn't support the claim.
_UP = {"rose", "rise", "rises", "rising", "up", "increase", "increased", "increases", "grew", "grow", "growth", "gain", "gained",
       "higher", "improved", "widened", "expanded", "profit"}  # fmt: skip
_DOWN = {"fell", "fall", "falls", "falling", "down", "decrease", "decreased", "decreases", "decline", "declined", "declines",
         "lower", "dropped", "drop", "shrank", "narrowed", "contracted", "loss", "losses", "lost"}  # fmt: skip
_BELOW = {"below", "under", "beneath", "maximum", "cap", "capped"}
_ABOVE = {"above", "over", "exceeds", "exceeded", "exceeding", "minimum", "floor"}
_GROSS = {"gross"}
_NET = {"net"}
# Words marking a covenant/limit/cap/floor vs an actual reported figure, and forward guidance/target roles.
_HARD_LIMIT_ROLES = frozenset({
    "covenant", "covenants", "limit", "limits", "cap", "capped", "floor", "maximum", "max", "minimum", "min",
    "threshold", "thresholds", "requirement", "requirements", "required", "permitted", "ceiling",
})
_TARGET_ROLES = frozenset({"target", "targets", "targeting", "guidance", "budget"})
_NEGATIONS = frozenset({
    "no", "not", "never", "neither", "nor", "none", "nothing", "nowhere", "without", "non",
    "cannot", "cant", "didnt", "doesnt", "dont", "isnt", "arent", "wasnt", "werent", "wont", "wouldnt",
    "couldnt", "shouldnt", "hasnt", "havent", "hadnt", "mustnt",
    "fail", "failed", "fails", "failing", "failure",
    "breach", "breached", "breaches", "breaching",
    "default", "defaulted", "defaults", "defaulting",
    "unable", "lack", "lacks", "lacking", "absent", "unmet",
    "noncompliance", "violate", "violated", "violates", "violation",
})
_EXCLUSIONS = frozenset({"exclude", "excluded", "excludes", "excluding"})
# Standard credit/accounting compound terms where "default", "non-", or "no-" is a domain term rather than a negation.
_DOMAIN_COMPOUNDS_RE = re.compile(
    r"\b(?:"
    r"events?\s+of\s+default"
    r"|default\s+(?:interest|rate|spread|margin|probability|risk)"
    r"|(?:probability|loss\s+given)\s+of\s+default"
    r"|non[\s-](?:gaap|current|cash|operating|recurring|interest|performing|controlling|core|recourse|amortizing"
    r"|call(?:able)?|investment|guarantor|dilutive|financial|bank|us|credit|restricted|material|binding)"
    r"|no[\s-]call"
    r")\b",
    re.IGNORECASE,
)
# Common financial/credit nouns that are often Title-Cased in credit memos and term sheets (not company proper nouns).
_FINANCIAL_NOUNS = frozenset({
    "revolving", "credit", "facility", "term", "loan", "notes", "revolver", "ebitda", "ebit", "revenue", "revenues",
    "sales", "leverage", "covenant", "margin", "liquidity", "interest", "coverage", "headroom", "commitment",
    "commitments", "fee", "fees", "maturity", "default", "event", "income", "cash", "flow", "debt", "equity",
    "capital", "asset", "assets", "spread", "rate", "capex", "headcount", "dividend", "tranche", "exposure", "limit",
    "coupon", "yield", "valuation", "enterprise", "borrowing", "base", "sublimit", "availability", "balance", "ratio",
    "borrower", "lender", "collateral", "lien", "pricing", "floor", "cap", "amortization", "prepayment", "depreciation",
    "rent", "lease", "deposit", "profit", "earnings", "expense", "expenses", "cost", "costs", "opex", "fcf", "loss",
    "yoy", "qoq", "mom",
})
# Modifiers/qualifiers that should not be the sole overlap matching two different metrics ("Net debt" vs "Net revenue").
_QUALIFIERS = frozenset({
    "net", "gross", "adjusted", "consolidated", "senior", "secured", "unsecured", "subordinated", "operating",
    "current", "prior", "fiscal", "annual", "quarterly", "minimum", "maximum", "target", "average", "weighted",
    "projected", "estimated", "reported", "actual", "trailing", "forward", "non", "gaap", "forma", "pro", "first",
    "second", "third", "fourth", "final", "initial", "opening", "closing", "ending", "beginning", "available",
    "aggregate", "combined", "standalone", "core", "underlying", "recurring", "diluted", "basic", "continuing",
    "discontinued", "totaled", "totaling", "stood", "remained", "reached",
})
_CLAUSE_SEP_RE = re.compile(
    r"[,;:|—–]|\b(?:and|but|while|whereas|versus|vs\.?|against|compared\s+to|with|when|if|where)\b",
    re.IGNORECASE,
)
_STOP = {
    "a", "an", "and", "are", "as", "at", "be", "been", "but", "by", "for", "from", "had", "has", "have", "if", "in",
    "into", "is", "it", "its", "more", "less", "most", "not", "of", "on", "or", "our", "that", "the", "their", "them",
    "then", "there", "these", "this", "those", "to", "was", "we", "were", "when", "which", "while", "who", "will",
    "with", "would", "about", "after", "also", "all", "any", "around", "both", "can", "could", "did", "do", "does",
    "during", "each", "ended", "end", "ending", "half", "here", "how", "just", "may", "might", "near", "nearly",
    "new", "now", "only", "other", "out", "per", "quarter", "roughly", "said", "same", "should", "since", "so",
    "some", "such", "than", "they", "through", "total", "until", "us", "very", "what", "year", "years", "million",
    "billion", "thousand", "usd", "eur", "gbp", "percent", "pct", "bps", "approx", "approximately", "text", "fields",
    "title",
}  # fmt: skip
_REFERENCE_WORD_RE = re.compile(
    r"(?:\b(?:section|sec|note|notes|page|pages|pp?|item|exhibit|table|figure|fig|step|phase|tier|level|version|chapter|part"
    r"|option|article|clause|appendix|annex|slide|sheet|row|column|line|question|no|number|nos|basel|isa|iso|ifrs|ias|s&p|ftse"
    r"|russell|nikkei|cac|dax)\.?|[#§])\s*$",
    re.IGNORECASE,
)
_AFTER_REF_RE = re.compile(r"[A-Za-z]|-[A-Za-z]")
_ID_RE = re.compile(r"(?<![\w$€£¥.])[A-Za-z][A-Za-z0-9]*(?:[-_#:/][A-Za-z0-9]+)+(?:\.[a-z]{2,5})?\b")
_URL_RE = re.compile(r"https?://\S+|(?<=\])\([^)\s]*\)")
_ABBREV_RE = re.compile(
    r"(?:\b(?:vs|inc|corp|ltd|co|no|nos|approx|est|avg|dept|fig|mr|mrs|ms|dr|st|jr|sr|e\.g|i\.e|u\.s|u\.k|jan|feb|mar|apr|jun"
    r"|jul|aug|sept?|oct|nov|dec)|\b[A-Z])\.$",
    re.IGNORECASE,
)
_QUOTED_RE = re.compile(r"“([^”\n]{8,600})”|\"([^\"\n]{8,600})\"")
_BULLET_RE = re.compile(r"\s*(?:[-*+•]|\d{1,3}[.)])\s+(?:\[[ xX]\]\s+)?")
_TABLE_RULE_RE = re.compile(r"^\s*\|?\s*:?-{2,}:?\s*(?:\|\s*:?-{2,}:?\s*)*\|?\s*$")


@dataclass
class Claim:
    n: int
    start: int
    end: int
    text: str
    kind: Literal["sentence", "bullet", "cell", "heading", "statement", "file", "rest"]
    context: str = ""  # a table cell's row and column names
    figures: list[Figure] = field(default_factory=list)
    dates: list[DateMention] = field(default_factory=list)
    quotes: list[str] = field(default_factory=list)
    cited: list[str] = field(default_factory=list)
    about: frozenset[str] = frozenset()  # whom the answer was talking about, for a claim that names nobody
    maybe_about: frozenset[str] = frozenset()  # capitals since then that may only start a sentence

    @property
    def parts(self) -> int:
        return len(self.figures) + len(self.dates) + len(self.quotes)


@dataclass
class Finding:
    """What the check concluded about one claim."""

    verdict: Verdict
    method: Literal["rule", "agent"] | None = None
    evidence: list[EvidenceRef] = field(default_factory=list)
    calculations: list[dict[str, Any]] = field(default_factory=list)
    note: str = ""


def split_claims(text: str, known_ids: Iterable[str] = (), *, include_fenced: bool = False) -> list[Claim]:
    """The claims in ``text`` with the character range of each. ``known_ids`` are the sources the run read: a sentence
    naming one is a claim even without a figure.

    When ``include_fenced`` is True (always used for outbound emails and releases), every fenced block is checked so
    fences cannot hide claims. Even when False, unclosed fences never drop trailing text and closed fences with prose
    tags, tables, dates, quotes, or unit/currency figures are still checked.
    """
    ids = sorted({i for i in known_ids if len(i) >= 4}, key=len, reverse=True)
    out: list[Claim] = []
    for start, end, kind, context, cell_hdr in _blocks(text, include_fenced=include_fenced):
        claim = _claim(text, start, end, kind, context, ids, cell_hdr=cell_hdr)
        if claim is None:
            continue
        if len(out) >= MAX_CLAIMS:
            out.append(Claim(len(out) + 1, start, len(text), "The rest of this answer was too long to check.", "rest"))
            break
        claim.n = len(out) + 1
        out.append(claim)
    _carry_names(text, out)
    return out


def _carry_names(text: str, claims: Sequence[Claim]) -> None:
    """"Northwind had a strong year. Revenue was $344M." is a claim about Northwind."""
    about: frozenset[str] = frozenset()
    maybe: frozenset[str] = frozenset()
    at = 0
    for c in claims:
        for part in [*re.split(r"(?<=[.!?])\s+|\n", text[at : c.start]), f"{c.context}\n{c.text}"]:
            shown = _plain(part) if part else ""
            if sure := names_in(shown, sure=True):
                about, maybe = frozenset(sure), frozenset()
            elif unsure := names_in(shown):
                maybe = frozenset(unsure)
        c.about, c.maybe_about = about, maybe
        at = max(at, c.end)


_PROSE_FENCE_TAGS = frozenset({"chart", "csv", "tsv", "table", "markdown", "md", "text", "txt", "plain"})


def _fence_has_claims(tag: str, body: str) -> bool:
    if tag.casefold() in _PROSE_FENCE_TAGS:
        return True
    if any(f.has_unit or f.has_currency for f in figures_in(body)):
        return True
    if dates_in(body) or _QUOTED_RE.search(body):
        return True
    return any(_TABLE_RULE_RE.match(ln) for ln in body.split("\n"))


def _blocks(text: str, *, include_fenced: bool = False) -> Iterable[tuple[int, int, str, str, HeaderContext | None]]:
    """Sentences, bullets, headings and table cells, in order."""
    lines: list[tuple[int, str]] = []
    pos = 0
    for line in text.split("\n"):
        lines.append((pos, line))
        pos += len(line) + 1
    i, para = 0, None  # para: [start, end, kind] of the prose being gathered
    closing_delims: set[int] = set()
    banner_hdr = HeaderContext()

    def flush():
        nonlocal para
        if para:
            yield from ((a, b, para[2], "", None) for a, b in _sentences(text, para[0], para[1]))
        para = None

    while i < len(lines):
        at, line = lines[i]
        stripped = line.strip()
        if i in closing_delims:
            yield from flush()
            i += 1
            continue
        fence = re.match(r"\s*(```+|~~~+)\s*([A-Za-z0-9_-]*).*$", line)
        if fence:
            yield from flush()
            marker = fence[1]
            ch, n_mark = marker[0], len(marker)
            close_re = re.compile(rf"^\s*{re.escape(ch)}{{{n_mark},}}\s*$")
            j = i + 1
            while j < len(lines) and not close_re.match(lines[j][1]):
                j += 1
            if j >= len(lines):
                # Unclosed fence: never skip the rest of the message.
                i += 1
                continue
            inner = "\n".join(ln for _, ln in lines[i + 1 : j])
            if include_fenced or _fence_has_claims(fence[2] or "", inner):
                closing_delims.add(j)
                i += 1
                continue
            i = j + 1
            continue
        if "|" in line and i + 1 < len(lines) and "-" in lines[i + 1][1] and _TABLE_RULE_RE.match(lines[i + 1][1]):
            yield from flush()
            heads = [text[a:b] for a, b in _cells(line, at)]
            head_hdrs = [header_context(_plain(h)) for h in heads]
            i += 2
            while i < len(lines) and "|" in lines[i][1] and lines[i][1].strip():
                cells = _cells(lines[i][1], lines[i][0])
                row = text[cells[0][0] : cells[0][1]] if cells else ""
                row_hdr = header_context(_plain(row))
                for c, (a, b) in enumerate(cells):
                    head = heads[c] if c < len(heads) else ""
                    if b <= a:
                        continue
                    if c == 0 and len(cells) > 1:
                        label = next((text[oa:ob] for oa, ob in cells[1:] if ob > oa), "")
                        ctx = " · ".join(x for x in (_plain(label), _plain(head)) if x)
                        lbl_hdr = header_context(_plain(label))
                    else:
                        ctx = " · ".join(x for x in (_plain(row), _plain(head)) if x)
                        lbl_hdr = row_hdr
                    col_hdr = head_hdrs[c] if c < len(head_hdrs) else HeaderContext()
                    # Column header unit/scale takes priority, then explicit header unit in row label, then table banner.
                    eff_hdr = col_hdr if col_hdr else (lbl_hdr if lbl_hdr else banner_hdr)
                    yield a, b, "cell", ctx, eff_hdr
                i += 1
            banner_hdr = HeaderContext()
            continue
        if not stripped or re.fullmatch(r"[-*_=\s]{3,}", stripped):
            yield from flush()
            i += 1
            continue
        ln_hdr = header_context(stripped)
        if ln_hdr:
            banner_hdr = ln_hdr
        elif not stripped.startswith("#"):
            banner_hdr = HeaderContext()
        lead = len(line) - len(line.lstrip())
        heading = re.match(r"\s*#{1,6}\s+", line)
        bullet = _BULLET_RE.match(line)
        if heading:
            yield from flush()
            yield at + heading.end(), at + len(line.rstrip()), "heading", "", None
        elif bullet:
            yield from flush()
            para = [at + bullet.end(), at + len(line.rstrip()), "bullet"]
        elif para:
            para[1] = at + len(line.rstrip())
        else:
            quote = re.match(r"\s*(?:>\s*)+", line)
            para = [at + (quote.end() if quote else lead), at + len(line.rstrip()), "sentence"]
        i += 1
    yield from flush()


def _cells(line: str, at: int) -> list[tuple[int, int]]:
    out, start = [], 0
    bounds = [m.start() for m in re.finditer(r"(?<!\\)\|", line)] + [len(line)]
    for b in bounds:
        raw = line[start:b]
        lead, tail = len(raw) - len(raw.lstrip()), len(raw.rstrip())
        out.append((at + start + min(lead, tail), at + start + tail))
        start = b + 1
    if line.lstrip().startswith("|"):
        out = out[1:]
    if line.rstrip().endswith("|"):
        out = out[:-1]
    return out


def _sentences(text: str, start: int, end: int) -> Iterable[tuple[int, int]]:
    at = start
    for m in re.finditer(r"[.!?][\"”’')\]*_]*\s+(?=[^a-z\s])", text[start:end]):
        stop = start + m.start() + 1
        if text[stop - 1] == "." and _ABBREV_RE.search(text[max(at, stop - 12) : stop]):
            continue
        cut = start + m.end()
        yield at, at + len(text[at:cut].rstrip())
        at = cut
    if at < end:
        yield at, end


def _plain(text: str) -> str:
    """Markdown marks removed, for showing and for comparing."""
    t = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", text)
    t = re.sub(r"[*`~]|(?<!\w)_+|_+(?!\w)", "", t)
    return re.sub(r"\s+", " ", t).strip()


def _claim(
    text: str,
    start: int,
    end: int,
    kind: str,
    context: str,
    ids: Sequence[str],
    *,
    cell_hdr: HeaderContext | None = None,
) -> Claim | None:
    raw = text[start:end]
    # Same length as ``raw``, so positions still match, with everything that only looks like a figure blanked out.
    blank = lambda m: " " * len(m[0])
    seen = _URL_RE.sub(blank, raw)
    cited = [i for i in ids if i in seen]
    dates = dates_in(seen)
    for i in cited:
        seen = seen.replace(i, " " * len(i))
    if dates:
        parts: list[str] = []
        cur = 0
        for d in dates:
            if d.start >= cur:
                parts.append(seen[cur : d.start])
                parts.append(" " * (d.end - d.start))
                cur = d.end
        parts.append(seen[cur:])
        seen = "".join(parts)
    seen = _ID_RE.sub(lambda m: " " * len(m[0]) if re.search(r"\d", m[0]) else m[0], seen)
    figures = [f for f in figures_in(seen) if _is_claim_figure(seen, f)]
    quotes = [q for q in ((m[1] or m[2]).strip() for m in _QUOTED_RE.finditer(raw)) if len(q.split()) >= 3]
    if kind == "cell":
        hdr = cell_hdr if cell_hdr is not None else header_context(context)
        figures = [_with_header_unit(f, hdr) for f in figures]
    if kind == "heading" and not any(f.has_unit or f.has_currency for f in figures):
        return None
    if not (figures or dates or quotes):
        if not cited or len(_words(_plain(raw))) < 3:
            return None
        kind = "statement"
    shown = _plain(raw)[:MAX_CLAIM_CHARS]
    return Claim(0, start, end, shown, kind, context[:300], figures, dates, quotes, cited)  # type: ignore[arg-type]


def _is_claim_figure(text: str, f: Figure) -> bool:
    if f.has_unit or f.has_currency:
        return True
    if _AFTER_REF_RE.match(text, f.end, min(len(text), f.end + 2)):
        return False
    if _REFERENCE_WORD_RE.search(text[max(0, f.start - 60) : f.start]):
        return False  # 5y, 10-K, 3rd, Section 4
    return not (f.step == 1 and abs(f.value) < 10)  # "three risks" and list numbers aren't figures from a source


def _with_header_unit(f: Figure, hdr: HeaderContext) -> Figure:
    """A bare number in a table cell takes the unit declared by its column/table header (never word suffixes)."""
    if f.has_unit or not hdr:
        return f
    if len(hdr.scales) == 1:
        scale = next(iter(hdr.scales))
        cur = f.currency or (next(iter(hdr.currencies)) if len(hdr.currencies) == 1 else "")
        return replace(
            f,
            value=f.value.scaleb(scale),
            step=f.step.scaleb(scale),
            kind="amount",
            has_unit=True,
            has_currency=f.has_currency or bool(cur),
            currency=cur,
        )
    if f.has_currency:
        return f
    if "bps" in hdr.kinds:
        return replace(f, value=f.value / 100, step=f.step / 100, kind="percent", has_unit=True)
    if "percent" in hdr.kinds:
        return replace(f, kind="percent", has_unit=True)
    if "multiple" in hdr.kinds:
        return replace(f, kind="multiple", has_unit=True)
    return f


# ---------------------------------------------------------------- checking by rule

_INDEX_MAX = Decimal("1e290")
_SENT_BREAK_RE = re.compile(r"[.!?]\s+")
_SENT_STOP_RE = re.compile(r"[.!?](?=\s|$)")
_WORD_ALPHA_RE = re.compile(r"[a-z]+")


@dataclass(frozen=True)
class _ClaimSubject:
    """Claim-side subject metadata computed once per (claim, part) across all candidate sources."""

    is_figure: bool
    topics: frozenset[str]
    has_exclusion: bool
    mine_dates: tuple[DateMention, ...]
    close_mine: frozenset[str]
    hard_limit: bool
    has_target_or_limit: bool
    near: str = ""


@dataclass(frozen=True)
class _HitSubject:
    """Source-side subject metadata cached per unique hit span on a ReadySource."""

    clear: bool
    has_negation: bool
    has_exclusion: bool
    theirs: frozenset[str]
    hit_dates: tuple[DateMention, ...]
    close_hit: frozenset[str]
    col_dates: tuple[DateMention, ...]
    near: str = ""


@dataclass
class ReadySource:
    """A source with its figures, dates, and tables read once, since every claim is compared with every source."""

    source: Source
    figures: list[Figure]
    dates: list[DateMention]
    extra_header: str = ""
    tables: TableIndex | None = field(default=None, repr=False, compare=False)
    primary: bool = field(default=False, repr=False, compare=False)
    other_figs: list[tuple[int, int]] = field(default_factory=list, repr=False, compare=False)
    other_fig_starts: list[int] = field(default_factory=list, repr=False, compare=False)
    other_fig_max_len: int = field(default=0, repr=False, compare=False)
    other_dates: list[tuple[int, int]] = field(default_factory=list, repr=False, compare=False)
    other_date_starts: list[int] = field(default_factory=list, repr=False, compare=False)
    other_date_max_len: int = field(default=0, repr=False, compare=False)
    _fig_abs: list[float] = field(default_factory=list, repr=False, compare=False)
    _fig_entries: list[tuple[int, Figure]] = field(default_factory=list, repr=False, compare=False)
    _overflow_figs: list[tuple[int, Figure]] = field(default_factory=list, repr=False, compare=False)
    _all_header_scales: frozenset[int] = field(default_factory=frozenset, repr=False, compare=False)
    _has_header_bps: bool = field(default=False, repr=False, compare=False)
    _has_small_frac: bool = field(default=False, repr=False, compare=False)
    _dates_by_year: dict[int | None, list[DateMention]] = field(default_factory=dict, repr=False, compare=False)
    _col_dates: dict[str, tuple[DateMention, ...]] = field(default_factory=dict, repr=False, compare=False)
    _hit_cache: dict[tuple[int, int, bool], _HitSubject] = field(default_factory=dict, repr=False, compare=False)
    _indexed: bool = field(default=False, repr=False, compare=False)

    @cached_property
    def names(self) -> frozenset[str]:
        return frozenset(names_in(self.source.text, sure=True) | names_in(self.source.title or ""))

    def ensure_indexed(self) -> None:
        if self._indexed:
            return
        self._indexed = True
        self.primary = is_primary(self.source)
        if self.tables is None:
            self.tables = parse_tables(self.source.text, extra_header=self.extra_header)
        # Two-pointer sweep: dates from dates_in are non-overlapping and sorted by start/end.
        di, nd = 0, len(self.dates)
        other_figs: list[tuple[int, int]] = []
        for f in self.figures:
            while di < nd and self.dates[di].end < f.start:
                di += 1
            if di < nd and self.dates[di].start <= f.start and f.end <= self.dates[di].end:
                continue
            other_figs.append((f.start, f.end))
        other_figs.sort()
        self.other_figs = other_figs
        self.other_fig_starts = [s for s, _ in other_figs]
        self.other_fig_max_len = max((e - s for s, e in other_figs), default=0)

        self.other_dates = [(d.start, d.end) for d in self.dates]
        self.other_date_starts = [s for s, _ in self.other_dates]
        self.other_date_max_len = max((e - s for s, e in self.other_dates), default=0)

        by_year: dict[int | None, list[DateMention]] = {}
        for d in self.dates:
            by_year.setdefault(d.year, []).append(d)
        self._dates_by_year = by_year

        indexed: list[tuple[float, int, Figure]] = []
        overflow: list[tuple[int, Figure]] = []
        scales: set[int] = set()
        has_bps = False
        has_frac = False
        for idx, f in enumerate(self.figures):
            if not f.has_unit:
                if f.header_scales:
                    scales.update(f.header_scales)
                if not has_bps and "bps" in f.header_kinds:
                    has_bps = True
                if not has_frac and abs(f.value) < 1 and f.step < 1:
                    has_frac = True
            av = abs(f.value)
            if av > _INDEX_MAX:
                overflow.append((idx, f))
            else:
                indexed.append((float(av), idx, f))
        indexed.sort(key=lambda t: (t[0], t[1]))
        self._fig_abs = [t[0] for t in indexed]
        self._fig_entries = [(t[1], t[2]) for t in indexed]
        self._overflow_figs = overflow
        self._all_header_scales = frozenset(scales)
        self._has_header_bps = has_bps
        self._has_small_frac = has_frac

    def candidate_figures(self, part: Figure) -> list[Figure]:
        """Figures in this passage whose magnitude can match ``part`` under ``matching_figures``."""
        self.ensure_indexed()
        base_v, base_t = abs(part.value), part.step / 2
        if base_v > _INDEX_MAX or base_t > _INDEX_MAX:
            return self.figures
        targets: list[tuple[Decimal, Decimal]] = [(base_v, base_t)]
        if part.has_unit:
            if part.kind == "amount":
                for n in self._all_header_scales:
                    targets.append((base_v.scaleb(-n), base_t.scaleb(-n)))
            elif part.kind == "percent":
                if self._has_header_bps:
                    targets.append((base_v * 100, base_t * 100))
                if self._has_small_frac:
                    targets.append((base_v / 100, base_t / 100))
        else:
            for n in part.header_scales:
                targets.append((base_v.scaleb(n), base_t.scaleb(n)))
            if "bps" in part.header_kinds:
                targets.append((base_v / 100, base_t / 100))

        if len(targets) == 1 and not self._overflow_figs:
            cf, tf = float(base_v), float(base_t)
            eps = max(1e-9, abs(cf) * 1e-12)
            lo = bisect_left(self._fig_abs, cf - tf - eps)
            hi = bisect_right(self._fig_abs, cf + tf + eps)
            if lo >= hi:
                return []
            if hi - lo == 1:
                return [self._fig_entries[lo][1]]
            return [f for _, f in sorted(self._fig_entries[lo:hi], key=lambda t: t[0])]

        picked: dict[int, Figure] = {}
        for cv, tv in targets:
            if cv > _INDEX_MAX or tv > _INDEX_MAX:
                return self.figures
            cf, tf = float(cv), float(tv)
            eps = max(1e-9, abs(cf) * 1e-12)
            lo = bisect_left(self._fig_abs, cf - tf - eps)
            hi = bisect_right(self._fig_abs, cf + tf + eps)
            for orig_idx, fig in self._fig_entries[lo:hi]:
                picked[orig_idx] = fig
        for orig_idx, fig in self._overflow_figs:
            picked[orig_idx] = fig
        if not picked:
            return []
        return [picked[i] for i in sorted(picked)]

    def candidate_dates(self, part: DateMention) -> list[DateMention]:
        self.ensure_indexed()
        if part.year is None:
            return self.dates
        return self._dates_by_year.get(part.year, [])

    def col_dates_for(self, col_name: str) -> tuple[DateMention, ...]:
        got = self._col_dates.get(col_name)
        if got is None:
            got = tuple(dates_in(col_name))
            self._col_dates[col_name] = got
        return got

    def hit_subject(self, hit: Figure | DateMention, *, is_figure: bool) -> _HitSubject:
        self.ensure_indexed()
        key = (hit.start, hit.end, is_figure)
        cached = self._hit_cache.get(key)
        if cached is not None:
            return cached
        cell_ctx = self.tables.cell_context(hit.start, hit.end) if (is_figure and self.tables is not None) else None
        col_dates: tuple[DateMention, ...] = ()
        if cell_ctx is not None:
            col_name = (
                cell_ctx.columns[cell_ctx.col_index]
                if cell_ctx.col_index is not None and cell_ctx.col_index < len(cell_ctx.columns)
                else ""
            )
            cell_text = (
                cell_ctx.cells[cell_ctx.col_index]
                if cell_ctx.col_index is not None and cell_ctx.col_index < len(cell_ctx.cells)
                else hit.raw
            )
            near_hit = " ".join(p for p in (cell_ctx.row_label, col_name, cell_text) if p)
            clear = True
            if col_name:
                col_dates = self.col_dates_for(col_name)
        else:
            spans = self.other_figs if is_figure else self.other_dates
            starts = self.other_fig_starts if is_figure else self.other_date_starts
            max_len = self.other_fig_max_len if is_figure else self.other_date_max_len
            near_hit, clear, hit_lead = _clause(
                self.source.text, hit.start, hit.end, spans, other_starts=starts, max_span_len=max_len
            )
            if clear and hit_lead:
                hit_stems = _topic_stems(near_hit, allow_proper_nouns=False)
                if not hit_stems or hit_stems <= {"yoy", "qoq", "mom"}:
                    near_hit = f"{hit_lead} {near_hit}"
        if not clear:
            info = _HitSubject(False, False, False, frozenset(), (), frozenset(), col_dates)
        else:
            info = _HitSubject(
                True,
                _has_negation(near_hit),
                _has_exclusion(near_hit),
                frozenset(_stem(w) for w in _words(near_hit)),
                tuple(dates_in(near_hit)) if is_figure else (),
                frozenset(_WORD_ALPHA_RE.findall(near_hit.casefold())) if is_figure else frozenset(),
                col_dates,
                near_hit,
            )
        self._hit_cache[key] = info
        return info


def ready(sources: Iterable[Source], *, deadline: float | None = None) -> list[ReadySource]:
    src_list = [s for s in sources if s.text]
    top_by_sheet: dict[tuple[str, str], str] = {}
    for s in src_list:
        if s.sheet and (s.doc, s.sheet) not in top_by_sheet:
            top_by_sheet[(s.doc, s.sheet)] = s.text
    out: list[ReadySource] = []
    for s in src_list:
        if deadline is not None and time.monotonic() >= deadline:
            break
        top = top_by_sheet.get((s.doc, s.sheet), "") if s.sheet else ""
        extra = top if top and top != s.text else ""
        extra_hdr = header_context(extra) if extra else None
        folded = fold_width(s.text)
        tables = parse_tables(folded, extra_header=extra)
        rs = ReadySource(
            s,
            figures_in(folded, context=extra_hdr, tables=tables),
            dates_in(folded),
            extra,
            tables=tables,
        )
        rs.ensure_indexed()
        out.append(rs)
    return out


def is_primary(s: Source) -> bool:
    """A saved note, the room's own history and a file an agent wrote repeat claims; they don't prove them. Sandbox
    output counts only when the code worked on real inputs."""
    if s.server in ("memory", "history", "skills") or s.written_by_agent:
        return False
    return s.server != "sandbox" or bool(s.inputs and s.code)


def check_by_rule(
    claim: Claim, sources: Sequence[ReadySource], *, deadline: float | None = None
) -> Finding | None:
    """``supported`` or ``calculated`` when one document the run read has every figure, date and quote of the claim,
    each in a passage about the same thing. ``None`` when that isn't certain, and an agent should look."""
    if claim.kind in ("statement", "rest", "file") or not claim.parts:
        return None
    if deadline is not None and time.monotonic() >= deadline:
        return None
    usable: list[ReadySource] = []
    for s in sources:
        s.ensure_indexed()
        if s.primary:
            usable.append(s)
    if claim.cited:
        named = [s for s in usable if any(_names(s.source, c) for c in claim.cited)]
        usable = named or usable
    about = claim.about
    if claim.maybe_about:  # a sentence's first word is a name when a source uses it as one
        known = claim.maybe_about & frozenset().union(*(s.names for s in usable))
        about = known or about
    docs: dict[str, list[ReadySource]] = {}
    for s in usable:
        docs.setdefault(s.source.doc, []).append(s)
    periods = dates_in(claim.context)  # a column headed "Q4 2026" needs a source about that quarter
    fig_subjects = [(fig, _claim_subject(claim, fig)) for fig in claim.figures]
    if any(subj is None for _, subj in fig_subjects):
        return None
    date_subjects = [(d, _claim_subject(claim, d)) for d in claim.dates]
    for passages in docs.values():
        if deadline is not None and time.monotonic() >= deadline:
            return None
        if periods and not all(any(matching_dates(d, p.candidate_dates(d)) for p in passages) for d in periods):
            continue
        found: list[EvidenceRef | None] = []
        col_dates: list[tuple[DateMention, EvidenceRef]] = []
        ok = True
        for fig, subj in fig_subjects:
            assert subj is not None
            ref, hit_col_dates = _find_figure(fig, subj, passages, about=about, deadline=deadline)
            if ref is None:
                ok = False
                break
            found.append(ref)
            if hit_col_dates:
                col_dates.extend((d, ref) for d in hit_col_dates)
        if not ok:
            continue
        for d, dsubj in date_subjects:
            col_ref = next((r for cd, r in col_dates if matching_dates(d, [cd])), None)
            if col_ref is not None:
                found.append(col_ref)
                continue
            ref = _find_date(d, dsubj, passages, about=about, deadline=deadline) if dsubj is not None else None
            if ref is None:
                ok = False
                break
            found.append(ref)
        if not ok:
            continue
        for q in claim.quotes:
            ref = _find_quote(q, passages, deadline=deadline)
            if ref is None:
                ok = False
                break
            found.append(ref)
        if ok and all(found):
            by_code = any(f.server == "sandbox" for f in found if f)
            return Finding(
                "calculated" if by_code else "supported", "rule", dedupe(f for f in found if f),
                note="Worked out by the agent's code from the files it loaded." if by_code else "",
            )  # fmt: skip
    return None


def _names(s: Source, cited: str) -> bool:
    return cited in (s.object_ref, s.artifact_id) or s.object_ref.startswith(f"{cited}#") or s.doc.endswith(f":{cited}")


def _find_figure(
    part: Figure,
    subj: _ClaimSubject,
    passages: Sequence[ReadySource],
    *,
    about: frozenset[str] = frozenset(),
    deadline: float | None = None,
) -> tuple[EvidenceRef | None, tuple[DateMention, ...]]:
    for p in passages:
        if deadline is not None and time.monotonic() >= deadline:
            return None, ()
        s = p.source
        cands = p.candidate_figures(part)
        if not cands:
            continue
        hits = matching_figures(part, cands)
        if not hits:
            continue
        if s.server == "sandbox" and not _sandbox_code_provenance_ok(s.code, part):
            continue
        for hit in hits:
            hit_info = p.hit_subject(hit, is_figure=True)
            if _subjects_match(subj, hit_info) and _same_thing(subj, about, p, hit, hit_info):
                dates = hit_info.col_dates
                if p.tables is not None and p.tables.cell_context(hit.start, hit.end) is not None:
                    dates += hit_info.hit_dates  # the row's own period: "Q3 revenue"
                return ref_for(s, snippet(s.text, hit.start, hit.end)), dates
    return None, ()


def _find_date(
    part: DateMention,
    subj: _ClaimSubject,
    passages: Sequence[ReadySource],
    *,
    about: frozenset[str] = frozenset(),
    deadline: float | None = None,
) -> EvidenceRef | None:
    for p in passages:
        if deadline is not None and time.monotonic() >= deadline:
            return None
        s = p.source
        cands = p.candidate_dates(part)
        if not cands:
            continue
        hits = matching_dates(part, cands)
        if not hits:
            continue
        if s.server == "sandbox" and not _sandbox_code_provenance_ok(s.code, None):
            continue
        for hit in hits:
            hit_info = p.hit_subject(hit, is_figure=False)
            if _subjects_match(subj, hit_info) and _same_thing(subj, about, p, hit, hit_info):
                return ref_for(s, snippet(s.text, hit.start, hit.end))
    return None


def _find_quote(
    quote: str,
    passages: Sequence[ReadySource],
    *,
    deadline: float | None = None,
) -> EvidenceRef | None:
    for p in passages:
        if deadline is not None and time.monotonic() >= deadline:
            return None
        if match_quote(quote, p.source.text) in ("exact", "close"):
            return ref_for(p.source, source_words(quote, p.source.text))
    return None


_Taint = Literal["none", "data", "ratio", "factor", "factor_pow", "rate"]
_USABLE_TAINT = frozenset({"data", "ratio", "rate"})
_PY_BUILTINS = frozenset(dir(builtins))
_SANDBOX_FORBIDDEN = frozenset({"eval", "exec", "compile", "__import__", "getattr", "globals", "locals", "vars"})
_SANDBOX_LOADERS = frozenset({
    "open", "load", "load_workbook", "read_csv", "read_excel", "read_parquet", "read_json", "read_table",
    "read_fwf", "read_sql", "read_sql_query", "read_html", "read_feather", "read_text", "read_bytes",
    "loadtxt", "genfromtxt", "connect", "PdfReader", "Document", "Presentation",
})
_SANDBOX_STRINGIO = frozenset({"StringIO", "BytesIO"})
_SANDBOX_SCALES = frozenset(
    Decimal(str(n))
    for n in (
        1, 2, 3, 4, 5, 6, 7, 10, 12, 24, 52, 100, 252, 360, 365,
        1_000, 10_000, 1_000_000, 1_000_000_000,
        "0.01", "0.001", "0.0001", "0.000001", "0.000000001",
    )
)
_SANDBOX_RATE_SCALES = frozenset(Decimal(str(n)) for n in (1, 2, 3, 4, 12, 100, 360, 365, 10_000))
_SANDBOX_MUTATING_METHODS = frozenset({
    "add", "sub", "mul", "div", "truediv", "floordiv", "radd", "rsub", "rmul", "rdiv",
    "fillna", "clip", "replace", "assign", "where", "mask", "insert", "apply", "map", "eval", "query",
})
_SANDBOX_WRITE_METHODS = frozenset({"write_text", "write_bytes"})


def _num_literal(node: ast.AST) -> Decimal | None:
    if isinstance(node, ast.Constant) and not isinstance(node.value, bool) and isinstance(node.value, (int, float)):
        try:
            return Decimal(str(node.value))
        except InvalidOperation:
            return None
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        v = _num_literal(node.operand)
        return (-v if isinstance(node.op, ast.USub) else v) if v is not None else None
    return None


def _is_plain_str_decoration(node: ast.AST) -> bool:
    """Plain string literal or digit-free separator decoration like ``'=' * 40``."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
        for a, b in ((node.left, node.right), (node.right, node.left)):
            if isinstance(a, ast.Constant) and isinstance(a.value, str) and not re.search(r"\d", a.value):
                n = _num_literal(b)
                if n is not None and n == int(n) and 0 <= int(n) <= 200:
                    return True
    return False


def _is_empty_container(node: ast.AST) -> bool:
    if isinstance(node, (ast.List, ast.Dict, ast.Set)):
        return not (node.elts if isinstance(node, (ast.List, ast.Set)) else node.keys)
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in ("list", "dict", "set")
        and not node.args
        and not node.keywords
    )


def _is_open_write(node: ast.Call) -> bool:
    name = node.func.id if isinstance(node.func, ast.Name) else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
    if name in _SANDBOX_WRITE_METHODS:
        return True
    if name != "open":
        return False
    mode_node = node.args[1] if len(node.args) >= 2 else next((kw.value for kw in node.keywords if kw.arg == "mode"), None)
    if isinstance(mode_node, ast.Constant) and isinstance(mode_node.value, str):
        return any(ch in mode_node.value for ch in ("w", "a", "x", "+"))
    return False


class _SandboxFlow:
    """Positive data-flow tracker for sandbox Python snippets.

    A figure printed by a sandbox step counts as ``calculated`` only when every computed value printed along the
    output path traces back to loaded files/tables (or prior-cell data variables) using valid arithmetic — never
    hardcoded numbers, ``sum([500, 499])``, in-memory ``StringIO``/``DataFrame`` literals, or control-flow laundering.
    """

    def __init__(self) -> None:
        self.taint: dict[str, _Taint] = {}
        self.assigned: set[str] = set()
        self.imported: set[str] = set()
        self.zero_vars: set[str] = set()
        self.one_vars: set[str] = set()
        self.empty_containers: set[str] = set()
        self.stringio_vars: set[str] = set()
        self.aliases: dict[str, str] = {}
        self.helper_fns: dict[str, ast.FunctionDef] = {}
        self.rejected = False
        self.has_tainted_output = False

    def _clone(self) -> _SandboxFlow:
        c = _SandboxFlow()
        c.taint = dict(self.taint)
        c.assigned = set(self.assigned)
        c.imported = set(self.imported)
        c.zero_vars = set(self.zero_vars)
        c.one_vars = set(self.one_vars)
        c.empty_containers = set(self.empty_containers)
        c.stringio_vars = set(self.stringio_vars)
        c.aliases = dict(self.aliases)
        c.helper_fns = dict(self.helper_fns)
        return c

    def _canon_key(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            cur = node.id
            seen: set[str] = set()
            while cur in self.aliases and cur not in seen:
                seen.add(cur)
                cur = self.aliases[cur]
            return f"Name({cur})"
        return ast.dump(node)

    def _is_stringio_expr(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return node.id in self.stringio_vars
        if isinstance(node, ast.Call):
            fn = node.func.id if isinstance(node.func, ast.Name) else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
            return fn in _SANDBOX_STRINGIO
        return False

    def _set_var(self, name: str, t: _Taint, rhs: ast.AST | None = None) -> None:
        self.assigned.add(name)
        self.taint[name] = t
        self.zero_vars.discard(name)
        self.one_vars.discard(name)
        self.empty_containers.discard(name)
        self.stringio_vars.discard(name)
        self.aliases.pop(name, None)
        if rhs is not None:
            num = _num_literal(rhs)
            if num == 0:
                self.zero_vars.add(name)
            elif num == 1:
                self.one_vars.add(name)
            if _is_empty_container(rhs):
                self.empty_containers.add(name)
            if self._is_stringio_expr(rhs):
                self.stringio_vars.add(name)
            if isinstance(rhs, ast.Name):
                self.aliases[name] = self.aliases.get(rhs.id, rhs.id)

    def _assign_target(self, target: ast.AST, t: _Taint, rhs: ast.AST | None = None) -> None:
        if isinstance(target, ast.Name):
            self._set_var(target.id, t, rhs)
        elif isinstance(target, (ast.Tuple, ast.List)):
            if isinstance(rhs, (ast.Tuple, ast.List)) and len(rhs.elts) == len(target.elts):
                for elt_t, elt_r in zip(target.elts, rhs.elts, strict=True):
                    self._assign_target(elt_t, self.eval_expr(elt_r), elt_r)
            else:
                for elt in target.elts:
                    self._assign_target(elt, t)
        elif isinstance(target, ast.Starred):
            self._assign_target(target.value, t)
        elif isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
            vname = target.value.id
            if t in _USABLE_TAINT and (vname in self.empty_containers or self.taint.get(vname) in _USABLE_TAINT):
                self.taint[vname] = "data"
                self.empty_containers.discard(vname)
            else:
                self.taint[vname] = "none"
                self.empty_containers.discard(vname)

    def eval_expr(self, node: ast.AST) -> _Taint:
        if self.rejected:
            return "none"
        if isinstance(node, ast.Constant):
            return "none"
        if isinstance(node, ast.Name):
            if node.id in self.assigned:
                return self.taint.get(node.id, "none")
            if node.id in self.imported or node.id in _PY_BUILTINS or node.id in self.helper_fns:
                return "none"
            # Free session variable loaded in an earlier notebook cell (is_primary already requires s.inputs).
            return "data"
        if isinstance(node, ast.UnaryOp):
            if isinstance(node.op, (ast.UAdd, ast.USub)):
                t = self.eval_expr(node.operand)
                return t if t in _USABLE_TAINT else "none"
            return "none"
        if isinstance(node, ast.Attribute):
            return "data" if self.eval_expr(node.value) in _USABLE_TAINT else "none"
        if isinstance(node, ast.Subscript):
            # Taint flows ONLY from the indexed collection, never from the index/slice ([999][len(df) % 1]).
            return "data" if self.eval_expr(node.value) in _USABLE_TAINT else "none"
        if isinstance(node, ast.IfExp):
            # Both branches must be tainted (closes 999 if len(df) else 0).
            bt, ot = self.eval_expr(node.body), self.eval_expr(node.orelse)
            return "data" if (bt in _USABLE_TAINT and ot in _USABLE_TAINT) else "none"
        if isinstance(node, ast.BoolOp):
            # Every operand must be tainted (closes len(df) and 999).
            vals = [self.eval_expr(v) for v in node.values]
            return "data" if vals and all(v in _USABLE_TAINT for v in vals) else "none"
        if isinstance(node, ast.Compare):
            return "none"
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            if not node.elts:
                return "none"
            vals = [self.eval_expr(e) for e in node.elts]
            return "data" if all(v in _USABLE_TAINT for v in vals) else "none"
        if isinstance(node, ast.Dict):
            if not node.values:
                return "none"
            vals = [self.eval_expr(v) for v in node.values]
            return "data" if all(v in _USABLE_TAINT for v in vals) else "none"
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return self._eval_comp(node.elt, node.generators)
        if isinstance(node, ast.DictComp):
            return self._eval_comp(node.value, node.generators)
        if isinstance(node, ast.NamedExpr):
            t = self.eval_expr(node.value)
            self._set_var(node.target.id, t, node.value)
            return t
        if isinstance(node, ast.JoinedStr):
            fvals = [v for v in node.values if isinstance(v, ast.FormattedValue)]
            if not fvals:
                return "none"
            for fv in fvals:
                if fv.format_spec and any(isinstance(x, ast.FormattedValue) for x in ast.walk(fv.format_spec)):
                    return "none"
                if self.eval_expr(fv.value) not in _USABLE_TAINT:
                    return "none"
            return "data"
        if isinstance(node, ast.BinOp):
            return self._eval_binop(node)
        if isinstance(node, ast.Call):
            return self._eval_call(node)
        return "none"

    def _eval_comp(self, elt: ast.AST, generators: list[ast.comprehension]) -> _Taint:
        sub = self._clone()
        any_iter_tainted = False
        for gen in generators:
            it = sub.eval_expr(gen.iter)
            if it in _USABLE_TAINT:
                any_iter_tainted = True
            sub._assign_target(gen.target, "data" if it in _USABLE_TAINT else "none")
        elt_t = sub.eval_expr(elt)
        if elt_t in _USABLE_TAINT:
            return "data"
        # Allow row-counting generator expressions like sum(1 for r in rows if ...).
        if any_iter_tainted and _num_literal(elt) == 1:
            return "data"
        return "none"

    def _eval_binop(self, node: ast.BinOp) -> _Taint:
        if isinstance(node.op, (ast.Sub, ast.Div, ast.FloorDiv)) and self._canon_key(node.left) == self._canon_key(node.right):
            return "none"
        lt, rt = self.eval_expr(node.left), self.eval_expr(node.right)
        ln, rn = _num_literal(node.left), _num_literal(node.right)

        # "%" string formatting: "Revenue is $%.1fM" % rev
        if isinstance(node.op, ast.Mod) and isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
            return "data" if rt in _USABLE_TAINT else "none"

        if isinstance(node.op, (ast.Add, ast.Sub)):
            if lt in _USABLE_TAINT and rt in _USABLE_TAINT:
                return "data"
            # String concatenation of plain label + tainted string.
            if isinstance(node.op, ast.Add):
                if _is_plain_str_decoration(node.left) and rt in _USABLE_TAINT:
                    return "data"
                if _is_plain_str_decoration(node.right) and lt in _USABLE_TAINT:
                    return "data"
            # Only literal 1 may be added/subtracted with a tainted value (a / b - 1, 1 - a / b, (1 + r) ** k - 1).
            if isinstance(node.op, ast.Sub):
                if lt in ("ratio", "factor_pow") and rn == 1:
                    return "rate"
                if ln == 1 and rt in ("ratio", "factor_pow"):
                    return "rate"
                if ln == 1 and rt in _USABLE_TAINT:
                    return "factor"
                return "none"
            if (lt in _USABLE_TAINT and rn == 1) or (rt in _USABLE_TAINT and ln == 1):
                return "factor"
            return "none"

        if isinstance(node.op, (ast.Mult, ast.Div, ast.FloorDiv, ast.Mod)):
            if ln == 0 or rn == 0:
                return "none"
            if lt != "none" and rt != "none":
                if isinstance(node.op, ast.Mult):
                    return "data"
                return "ratio" if (lt in _USABLE_TAINT and rt in _USABLE_TAINT) else "data"
            tainted, num = (lt, rn) if lt != "none" else (rt, ln)
            if tainted in ("none", "factor", "factor_pow") or num is None:
                return "none"
            if tainted == "rate":
                return "rate" if abs(num) in _SANDBOX_RATE_SCALES else "none"
            return "data" if abs(num) in _SANDBOX_SCALES else "none"

        if isinstance(node.op, ast.Pow):
            if lt == "none" or rn == 0:
                return "none"
            if lt == "factor":
                return "factor_pow"
            if lt == "ratio":
                return "factor_pow"
            return "data" if lt in _USABLE_TAINT else "none"

        return "none"

    def _eval_call(self, node: ast.Call) -> _Taint:
        fn_name = (
            node.func.id
            if isinstance(node.func, ast.Name)
            else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
        )
        if fn_name in _SANDBOX_FORBIDDEN or _is_open_write(node):
            self.rejected = True
            return "none"

        # File/table data loaders (unless reading an in-memory StringIO/BytesIO literal).
        if fn_name in _SANDBOX_LOADERS:
            if any(self._is_stringio_expr(a) for a in node.args):
                return "none"
            if isinstance(node.func, ast.Attribute) and self._is_stringio_expr(node.func.value):
                return "none"
            return "data"

        # Method call on an object: obj.method(...)
        if isinstance(node.func, ast.Attribute):
            obj_t = self.eval_expr(node.func.value)
            if fn_name == "format":
                vals = [self.eval_expr(a) for a in node.args] + [self.eval_expr(kw.value) for kw in node.keywords]
                return "data" if vals and all(v in _USABLE_TAINT for v in vals) else "none"
            if obj_t in _USABLE_TAINT:
                if fn_name in _SANDBOX_MUTATING_METHODS:
                    all_args = [*node.args, *(kw.value for kw in node.keywords)]
                    if fn_name == "fillna" and len(all_args) == 1 and _num_literal(all_args[0]) == 0:
                        return "data"
                    if fn_name in ("mul", "div", "truediv") and len(all_args) == 1:
                        num = _num_literal(all_args[0])
                        if num is not None and abs(num) in _SANDBOX_SCALES:
                            return "data"
                    if all_args and all(self.eval_expr(a) in _USABLE_TAINT for a in all_args):
                        return "data"
                    return "none"
                return "data"
            # Module function call (e.g. csv.DictReader(f), json.load(f), np.sum(arr), pd.to_numeric(s)).
            return self._eval_func_args(fn_name, node)

        # User-defined helper function in the same snippet.
        if fn_name in self.helper_fns:
            return self._eval_helper_call(self.helper_fns[fn_name], node)

        return self._eval_func_args(fn_name, node)

    def _eval_func_args(self, fn_name: str, node: ast.Call) -> _Taint:
        if not node.args:
            return "none"
        arg_taints = [self.eval_expr(a) for a in node.args]
        if fn_name == "round":
            return arg_taints[0] if arg_taints[0] in _USABLE_TAINT else "none"
        if fn_name == "sum":
            if arg_taints[0] not in _USABLE_TAINT:
                return "none"
            if len(node.args) >= 2 and _num_literal(node.args[1]) != 0 and arg_taints[1] not in _USABLE_TAINT:
                return "none"
            return "data"
        if fn_name in ("min", "max"):
            return "data" if all(t in _USABLE_TAINT for t in arg_taints) else "none"
        if fn_name in ("average", "weighted_average"):
            kw_w = next((kw.value for kw in node.keywords if kw.arg == "weights"), None)
            if arg_taints[0] not in _USABLE_TAINT:
                return "none"
            if kw_w is not None and self.eval_expr(kw_w) not in _USABLE_TAINT:
                return "none"
            return "data"
        # General single/multi-input transform: first arg must be tainted, and no untainted arbitrary numeric args.
        if arg_taints[0] not in _USABLE_TAINT:
            return "none"
        for a, t in zip(node.args[1:], arg_taints[1:], strict=True):
            num = _num_literal(a)
            if num is not None and t == "none" and abs(num) not in _SANDBOX_SCALES and num != 0:
                return "none"
        return "data"

    def _eval_helper_call(self, fn_def: ast.FunctionDef, call: ast.Call) -> _Taint:
        params = [a.arg for a in fn_def.args.args]
        if not params or len(call.args) > len(params):
            return "none"
        sub = self._clone()
        any_tainted = False
        for pname, arg in zip(params, call.args, strict=False):
            at = self.eval_expr(arg)
            if at in _USABLE_TAINT:
                any_tainted = True
            sub._set_var(pname, at, arg)
        for kw in call.keywords:
            if kw.arg and kw.arg in params:
                at = self.eval_expr(kw.value)
                if at in _USABLE_TAINT:
                    any_tainted = True
                sub._set_var(kw.arg, at, kw.value)
        if not any_tainted:
            return "none"
        ret_taints: list[_Taint] = []
        for st in fn_def.body:
            if isinstance(st, ast.Return) and st.value is not None:
                ret_taints.append(sub.eval_expr(st.value))
            else:
                sub._exec_stmt(st, is_last=False)
        if sub.rejected or not ret_taints:
            return "none"
        return ret_taints[0] if all(t in _USABLE_TAINT for t in ret_taints) else "none"

    def _check_output_arg(self, node: ast.AST) -> bool:
        """Validate one argument printed/written to output; sets ``has_tainted_output`` when tainted."""
        if _is_plain_str_decoration(node):
            return True
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return self._check_output_arg(node.left) and self._check_output_arg(node.right)
        t = self.eval_expr(node)
        if t in _USABLE_TAINT:
            self.has_tainted_output = True
            return True
        return False

    def _exec_stmt(self, stmt: ast.AST, *, is_last: bool) -> None:
        if self.rejected:
            return
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                self.imported.add(alias.asname or alias.name.split(".")[0])
        elif isinstance(stmt, ast.ImportFrom):
            for alias in stmt.names:
                self.imported.add(alias.asname or alias.name)
        elif isinstance(stmt, ast.FunctionDef):
            self.helper_fns[stmt.name] = stmt
        elif isinstance(stmt, ast.Assign):
            t = self.eval_expr(stmt.value)
            for target in stmt.targets:
                self._assign_target(target, t, stmt.value)
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            t = self.eval_expr(stmt.value)
            self._assign_target(stmt.target, t, stmt.value)
        elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name):
            name = stmt.target.id
            rt = self.eval_expr(stmt.value)
            if isinstance(stmt.op, (ast.Add, ast.Sub)):
                if rt in _USABLE_TAINT and (self.taint.get(name) in _USABLE_TAINT or name in self.zero_vars):
                    self._set_var(name, "data")
                else:
                    self._set_var(name, "none")
            elif isinstance(stmt.op, (ast.Mult, ast.Div)):
                rn = _num_literal(stmt.value)
                if (rt in _USABLE_TAINT and (self.taint.get(name) in _USABLE_TAINT or name in self.one_vars)) or (
                    self.taint.get(name) in _USABLE_TAINT and rn is not None and abs(rn) in _SANDBOX_SCALES
                ):
                    self._set_var(name, "data")
                else:
                    self._set_var(name, "none")
            else:
                self._set_var(name, "none")
        elif isinstance(stmt, ast.With):
            for item in stmt.items:
                ct = self.eval_expr(item.context_expr)
                if item.optional_vars is not None:
                    self._assign_target(item.optional_vars, ct)
            for sub in stmt.body:
                self._exec_stmt(sub, is_last=False)
        elif isinstance(stmt, ast.For):
            it = self.eval_expr(stmt.iter)
            self._assign_target(stmt.target, "data" if it in _USABLE_TAINT else "none")
            for sub in stmt.body:
                self._exec_stmt(sub, is_last=False)
        elif isinstance(stmt, ast.If):
            for sub in stmt.body:
                self._exec_stmt(sub, is_last=False)
            for sub in stmt.orelse:
                self._exec_stmt(sub, is_last=False)
        elif isinstance(stmt, ast.Expr):
            val = stmt.value
            if isinstance(val, ast.Call):
                fn = val.func.id if isinstance(val.func, ast.Name) else (val.func.attr if isinstance(val.func, ast.Attribute) else "")
                if fn in _SANDBOX_FORBIDDEN or _is_open_write(val):
                    self.rejected = True
                    return
                # List/set mutation: vals.append(x) / vals.extend(xs)
                if isinstance(val.func, ast.Attribute) and fn in ("append", "extend") and isinstance(val.func.value, ast.Name) and val.args:
                    vname = val.func.value.id
                    at = self.eval_expr(val.args[0])
                    if at in _USABLE_TAINT and (vname in self.empty_containers or self.taint.get(vname) in _USABLE_TAINT):
                        self.taint[vname] = "data"
                        self.empty_containers.discard(vname)
                    else:
                        self.taint[vname] = "none"
                        self.empty_containers.discard(vname)
                    return
                is_print = isinstance(val.func, ast.Name) and val.func.id in ("print", "display")
                is_write = isinstance(val.func, ast.Attribute) and val.func.attr in ("write", "display")
                if is_print or is_write:
                    for kw in val.keywords:
                        if (
                            kw.arg in ("sep", "end")
                            and isinstance(kw.value, ast.Constant)
                            and isinstance(kw.value.value, str)
                            and re.search(r"\d", kw.value.value)
                        ):
                            self.rejected = True
                            return
                    for arg in val.args:
                        if not self._check_output_arg(arg):
                            self.rejected = True
                            return
                    return
            t = self.eval_expr(val)
            if is_last and t in _USABLE_TAINT:
                self.has_tainted_output = True


def _sandbox_code_provenance_ok(code: str, part: Figure | None) -> bool:
    """True only when sandbox code shows a clean data-flow path from loaded data to every printed figure."""
    if not code or not code.strip():
        return False
    if part is not None and matching_figures(part, figures_in(code)):
        return False
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError):
        return False
    if not tree.body:
        return False
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            fn = (
                node.func.id
                if isinstance(node.func, ast.Name)
                else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
            )
            if fn in _SANDBOX_FORBIDDEN or _is_open_write(node):
                return False
    flow = _SandboxFlow()
    for idx, stmt in enumerate(tree.body):
        flow._exec_stmt(stmt, is_last=(idx == len(tree.body) - 1))
        if flow.rejected:
            return False
    return flow.has_tainted_output


def _strip_domain_compounds(text: str) -> str:
    cleaned = re.sub(r"\bno\.\s*\d", " ", text.casefold())
    cleaned = _DOMAIN_COMPOUNDS_RE.sub(" ", cleaned)
    return cleaned.replace("'", "").replace("’", "")


def _has_negation(text: str) -> bool:
    """True when ``text`` contains a truth-inverting negation, breach, or failure cue (defer to checker)."""
    tokens = re.findall(r"[a-z]+", _strip_domain_compounds(text))
    return bool(_NEGATIONS.intersection(tokens))


def _has_exclusion(text: str) -> bool:
    tokens = re.findall(r"[a-z]+", _strip_domain_compounds(text))
    return bool(_EXCLUSIONS.intersection(tokens))


def _clause(
    text: str,
    start: int,
    end: int,
    other_spans: Sequence[tuple[int, int]],
    *,
    other_starts: Sequence[int] | None = None,
    max_span_len: int = 0,
) -> tuple[str, bool, str]:
    """Narrow ``text`` to the clause owning ``[start:end]``; returns ``(clause, clear, lead_subject)``.

    ``lead_subject`` is the text before the first span in the sentence, used only when a trailing parallel clause
    like ``"$344M in FY2025"`` carries no metric words of its own.
    """
    line_lo = text.rfind("\n", 0, start) + 1
    line_hi = text.find("\n", end)
    line_hi = len(text) if line_hi < 0 else line_hi
    sent_lo = max((m.end() for m in _SENT_BREAK_RE.finditer(text, line_lo, start)), default=line_lo)
    stop = _SENT_STOP_RE.search(text, end, line_hi)
    sent_hi = stop.end() if stop else line_hi

    lo, hi = sent_lo, sent_hi
    ambiguous = False
    first_span_lo = start
    if other_starts is not None:
        i0 = bisect_left(other_starts, sent_lo - max_span_len)
        span_iter: Iterable[tuple[int, int]] = (other_spans[k] for k in range(i0, len(other_spans)))
    else:
        span_iter = other_spans
    for os_, oe in span_iter:
        if os_ >= sent_hi:
            if other_starts is not None:
                break
            continue
        if (os_, oe) == (start, end) or oe <= sent_lo:
            continue
        first_span_lo = min(first_span_lo, os_)
        if oe <= start:
            between = text[oe:start]
            if _RANGE_GAP_RE.fullmatch(between):
                continue
            pipes = [m for m in _CLAUSE_SEP_RE.finditer(between) if m[0] == "|"]
            seps = list(_CLAUSE_SEP_RE.finditer(between))
            if pipes:
                lo = max(lo, oe + pipes[0].end())
            elif seps:
                lo = max(lo, oe + seps[-1].end())
            else:
                ambiguous = True
        elif os_ >= end:
            between = text[end:os_]
            if _RANGE_GAP_RE.fullmatch(between):
                continue
            sep = _CLAUSE_SEP_RE.search(between)
            if sep:
                hi = min(hi, end + sep.start())
            else:
                ambiguous = True
    lead = text[sent_lo:first_span_lo].strip() if first_span_lo > sent_lo and lo > first_span_lo else ""
    return text[lo:hi].strip(), not ambiguous, lead


def _topic_stems(text: str, *, allow_proper_nouns: bool) -> set[str]:
    """Substantive metric/subject stems in ``text``.

    Excludes company proper nouns (unless they are financial nouns like 'Revolving Credit Facility') and avoids
    matching solely on generic qualifiers like 'net' or 'adjusted' ('Net debt' must not match 'Net revenue').
    """
    all_words = _words(text)
    if not all_words:
        return set()
    if allow_proper_nouns:
        substantive = {_stem(w) for w in all_words if w not in _QUALIFIERS}
        return substantive or {_stem(w) for w in all_words}
    proper = {
        w.casefold()
        for w in re.findall(r"\b[A-Z][a-z][\w&'-]*\b", text)
        if w.casefold() not in _STOP and w.casefold() not in _FINANCIAL_NOUNS
    }
    non_proper = [w for w in all_words if w not in proper]
    substantive = {_stem(w) for w in non_proper if w not in _QUALIFIERS}
    if substantive:
        return substantive
    if non_proper:
        return {_stem(w) for w in non_proper}
    return {_stem(w) for w in all_words}


def _claim_subject(claim: Claim, part: Figure | DateMention) -> _ClaimSubject | None:
    """Extract claim-side subject/polarity metadata once per (claim, part); returns ``None`` if it can never pass."""
    is_figure = isinstance(part, Figure)
    if claim.kind == "cell":
        near_mine = claim.context
    else:
        at = claim.text.find(part.raw)
        if at >= 0:
            claim_others = (
                [(claim.text.find(x.raw), claim.text.find(x.raw) + len(x.raw)) for x in claim.figures if claim.text.find(x.raw) >= 0]
                if is_figure
                else [(claim.text.find(x.raw), claim.text.find(x.raw) + len(x.raw)) for x in claim.dates if claim.text.find(x.raw) >= 0]
            )
            near_mine, _, mine_lead = _clause(claim.text, at, at + len(part.raw), claim_others)
            if mine_lead and not _topic_stems(near_mine, allow_proper_nouns=False):
                near_mine = f"{mine_lead} {near_mine}"
        else:
            near_mine = claim.text

    if _has_negation(near_mine):
        return None
    topics = frozenset(_topic_stems(near_mine, allow_proper_nouns=claim.kind == "cell"))
    if not topics:
        return None
    close_mine = frozenset(_WORD_ALPHA_RE.findall(near_mine.casefold())) if is_figure else frozenset()
    if is_figure:
        for one, other in ((_UP, _DOWN), (_BELOW, _ABOVE), (_GROSS, _NET)):
            if (close_mine & one) and (close_mine & other):
                return None
    return _ClaimSubject(
        is_figure=is_figure,
        topics=topics,
        has_exclusion=_has_exclusion(near_mine),
        mine_dates=tuple(dates_in(near_mine)) if is_figure else (),
        close_mine=close_mine,
        hard_limit=bool(close_mine & _HARD_LIMIT_ROLES),
        has_target_or_limit=bool(close_mine & (_TARGET_ROLES | _HARD_LIMIT_ROLES)),
        near=near_mine,
    )


def _subjects_match(subj: _ClaimSubject, hit: _HitSubject) -> bool:
    if not hit.clear or hit.has_negation or subj.has_exclusion != hit.has_exclusion:
        return False
    if not (subj.topics & hit.theirs):
        return False
    if subj.is_figure:
        if subj.mine_dates and hit.hit_dates and not any(matching_dates(md, hit.hit_dates) for md in subj.mine_dates):
            return False
        if subj.hard_limit != bool(hit.close_hit & _HARD_LIMIT_ROLES):
            return False
        if (hit.close_hit & _TARGET_ROLES) and not subj.has_target_or_limit:
            return False
        for one, other in ((_UP, _DOWN), (_BELOW, _ABOVE), (_GROSS, _NET)):
            if (hit.close_hit & one) and (hit.close_hit & other):
                return False
            for a, b in ((one, other), (other, one)):
                if subj.close_mine & a and not subj.close_mine & b and hit.close_hit & b and not hit.close_hit & a:
                    return False
    return True


def _same_thing(
    subj: _ClaimSubject, about: frozenset[str], p: ReadySource, hit: Figure | DateMention, info: _HitSubject
) -> bool:
    """The same company, metric and standing. Runs only on a hit that passed the cheaper tests."""
    text = p.source.text
    in_table = p.tables is not None and p.tables.cell_context(hit.start, hit.end) is not None
    lo = text.rfind("\n", 0, hit.start) + 1
    hi = text.find("\n", hit.end)
    hi = len(text) if hi < 0 else hi
    more = ""
    if not in_table:
        lo = max((m.end() for m in _SENT_BREAK_RE.finditer(text, lo, hit.start)), default=lo)
        stop = _SENT_STOP_RE.search(text, hit.end, hi)
        hi = stop.end() if stop else hi
        spans, starts = (p.other_figs, p.other_fig_starts) if subj.is_figure else (p.other_dates, p.other_date_starts)
        inside = [x for x in spans[bisect_left(starts, lo) : bisect_left(starts, hi)] if x[1] <= hit.start or x[0] >= hit.end]
        other_spans, other_starts = (p.other_dates, p.other_date_starts) if subj.is_figure else (p.other_figs, p.other_fig_starts)
        also = [x for x in other_spans[bisect_left(other_starts, lo) : bisect_left(other_starts, hi)] if x[1] <= hit.start or x[0] >= hit.end]
        # What the sentence opens with is its subject for every figure in it; what stands by another figure is that one's.
        more = text[lo : inside[0][0]] if inside and inside[0][0] < hit.start else text[lo:hit.end]
        next_one = min((s for s, _ in (*inside, *also) if s >= hit.end), default=hi)
        if not inside:
            more = text[lo:hi]
        after = text[hit.end : next_one]
        ended = [e for _, e in inside if e <= hit.start]
        own = re.split(r"[,;|]|\b(?:against|versus|vs\.?)\b", text[max(ended) if ended else lo : hit.start], flags=re.IGNORECASE)[-1]
        told = "" if text[hit.start : hit.end].endswith(")") else told_after(after, more_figures=next_one < hi)
    else:
        after = told = ""
        own = info.near
    mine = subj.near
    if not same_name(
        mine, info.near, about=about, source=text, title=p.source.title, at=lo if in_table else hit.start, after=after,
        in_table=in_table,
    ):  # fmt: skip
        return False
    earlier = text[max(0, lo - 400) : lo].rstrip()
    earlier = earlier[max((m.end() for m in _SENT_BREAK_RE.finditer(earlier)), default=0) :]
    if whom := names_in(mine) | about | owners_in(mine):
        # "Northwind" for "Northwind Logistics", when that is whom the document is about.
        known = whom | (beside(f"{more}\n{info.near}", whom) & words_of(p.source.title))
    else:
        title_words = words_of(p.source.title)
        known = beside(f"{more}\n{info.near}", names_in(f"{more}\n{info.near}", sure=True)) | (
            names_in(f"{more}\n{info.near}") & title_words
        )  # same_name has made sure there is nobody else it could be
    return same_metric(
        mine, info.near, more=more, earlier="" if in_table else earlier, before=text[lo : hit.start],
        after=text[hit.end : hi], own=own, told=told, ignore=names_in(mine), known=known,
    )  # fmt: skip


def _around(text: str, at: int, length: int, before: int, after: int) -> str:
    lo, hi = max(0, at - before), min(len(text), at + length + after)
    while lo > 0 and text[lo - 1].isalnum():
        lo -= 1
    while hi < len(text) and text[hi].isalnum():
        hi += 1
    return text[lo:hi]


def _words(text: str) -> list[str]:
    return [w for w in re.findall(r"[a-z][a-z&'-]{2,}", text.casefold().replace("_", " ")) if w not in _STOP]


def _stem(word: str) -> str:
    w = word.replace("'s", "").strip("'-")
    for tail in ("ings", "ing", "ies", "ed", "es", "s", "y"):
        if w.endswith(tail) and len(w) - len(tail) >= 4:
            return w[: -len(tail)]
    return w


def snippet(text: str, start: int, end: int, room: int = 220) -> str:
    """The sentence or line around a match, short enough to show and still word for word."""
    a, b = text.rfind("\n", 0, start) + 1, text.find("\n", end)
    b = len(text) if b < 0 else b
    a += max((m.end() for m in re.finditer(r"[.!?]\s+", text[a:start])), default=0)
    stop = re.search(r"[.!?](?=\s)", text[end:b])
    b = end + stop.end() if stop else b
    if start - a > room:
        a = start - room
        while a < start and not text[a - 1].isspace():
            a += 1
    if b - end > room:
        b = end + room
        while b > end and not text[b - 1].isspace():
            b -= 1
    return text[a:b].strip()


def ref_for(s: Source, quote: str) -> EvidenceRef:
    return EvidenceRef(
        server=s.server, object_ref=s.object_ref[:300], task_id=s.task_id, artifact_id=s.artifact_id, page=s.page,
        sheet=s.sheet, quote=quote[:1000],
    )  # fmt: skip


def dedupe(refs: Iterable[EvidenceRef], limit: int = 4) -> list[EvidenceRef]:
    """Without repeats: a quote inside another one from the same source adds nothing."""
    out: list[EvidenceRef] = []
    for r in refs:
        same = [o for o in out if (o.server, o.object_ref) == (r.server, r.object_ref)]
        if any(r.quote in o.quote for o in same):
            continue
        out = [o for o in out if not (o in same and o.quote in r.quote)]
        out.append(r)
    return out[:limit]


# ---------------------------------------------------------------- re-checking what the agent proposed


def _quote_figures_and_cols(quote: str, row_ctx: TableRowContext | None) -> list[tuple[Figure, str]]:
    """Figures in ``quote`` paired with their table column header (if any), preserving table scale and currency."""
    if row_ctx and row_ctx.columns:
        cells = split_table_cells(quote)
        if cells and len(cells) >= 2:
            out: list[tuple[Figure, str]] = []
            for idx, cell in enumerate(cells):
                col = row_ctx.columns[idx] if idx < len(row_ctx.columns) else ""
                hdr = row_ctx.cell_header(idx)
                for fig in figures_in(cell, context=hdr):
                    out.append((fig, col))
            if out:
                return out
    hdr = row_ctx.header if row_ctx else None
    return [(fig, "") for fig in figures_in(quote, context=hdr)]


def _covers(
    claim: Claim,
    quote_ctxs: Sequence[tuple[str, TableRowContext | None]],
    extra_col_dates: Sequence[DateMention] = (),
) -> tuple[list[Figure], int]:
    """Which figures of the claim no quote has, and how many of its dates and quoted words are missing.

    Table scale, currency and column headers travel with quoted table rows so re-checking a checker's row quote
    doesn't overrule a correct answer due to a lost table banner or column header.
    """
    parsed = [(q, ctx, _quote_figures_and_cols(q, ctx)) for q, ctx in quote_ctxs]
    missing: list[Figure] = []
    matched_col_dates: list[DateMention] = list(extra_col_dates)
    for f in claim.figures:
        at = claim.text.find(f.raw)
        if at >= 0:
            claim_others = [(claim.text.find(x.raw), claim.text.find(x.raw) + len(x.raw)) for x in claim.figures if claim.text.find(x.raw) >= 0]
            local_clause, _, _ = _clause(claim.text, at, at + len(f.raw), claim_others)
            local_dates = dates_in(local_clause)
        else:
            local_dates = claim.dates
        hit_ok = False
        for _, _, fig_cols in parsed:
            for cand_fig, col in fig_cols:
                if not matching_figures(f, [cand_fig]):
                    continue
                col_ds = dates_in(col) if col else []
                if local_dates and col_ds and not any(matching_dates(ld, col_ds) for ld in local_dates):
                    continue
                hit_ok = True
                matched_col_dates.extend(col_ds)
                break
            if hit_ok:
                break
        if not hit_ok:
            missing.append(f)

    quote_dates = [d for q, _, _ in parsed for d in dates_in(q)]
    if not claim.figures:
        for _, ctx, _ in parsed:
            if ctx and ctx.columns:
                matched_col_dates.extend(d for col in ctx.columns for d in dates_in(col))
    all_dates = quote_dates + matched_col_dates
    others = sum(not matching_dates(d, all_dates) for d in claim.dates)
    others += sum(not any(match_quote(q, s) in ("exact", "close") for s, _, _ in parsed) for q in claim.quotes)
    return missing, others


def recheck(claim: Claim, proposed: dict[str, Any], locate) -> Finding:
    """Turn an agent's answer about one claim into a verdict, trusting only what can be confirmed.

    ``locate(server, object_ref, page, quote)`` returns an ``EvidenceRef`` if a source that was really read contains
    the quote, else ``None``.
    """
    from .arithmetic import BadFormula, evaluate

    said = proposed.get("verdict")
    reason = " ".join(str(proposed.get("reason") or "").split())[:300]
    ctx_fn = getattr(locate, "context_for", None)
    refs: list[EvidenceRef] = []
    ref_ctxs: list[tuple[str, TableRowContext | None]] = []
    for s in (proposed.get("sources") or [])[:6]:
        ref = locate(s.get("server"), s.get("object_ref"), s.get("page"), s.get("quote"))
        if ref:
            refs.append(ref)
            ref_ctxs.append((ref.quote, ctx_fn(ref) if ctx_fn else None))
    if said == "not_supported":
        return Finding("unsupported", "agent", dedupe(refs), note=reason or "The sources don't say this.")
    if said not in ("supported", "calculated", "partly_supported"):
        return Finding("unchecked", "agent", dedupe(refs), note=reason or "The checker couldn't tell.")

    missing, others = _covers(claim, ref_ctxs)
    worked: list[dict[str, Any]] = []
    calc_col_dates: list[DateMention] = []
    problem = ""
    for calc in (proposed.get("calculations") or [])[:4]:
        inputs, shown, used, used_ctxs = {}, [], [], []
        this_col_dates: list[DateMention] = []
        for i in (calc.get("inputs") or [])[:8]:
            ref = locate(i.get("server"), i.get("object_ref"), i.get("page"), i.get("quote"))
            value = figures_in(str(i.get("value") or ""))
            row_ctx = ctx_fn(ref) if (ref and ctx_fn) else None
            fig_cols = _quote_figures_and_cols(ref.quote, row_ctx) if ref else []
            matched_pair = (
                next(((cf, col) for cf, col in fig_cols if matching_figures(value[0], [cf])), None)
                if (ref and len(value) == 1)
                else None
            )
            if not ref or len(value) != 1 or matched_pair is None:
                problem = "An input to this calculation isn't in its source."
                break
            if matched_pair[1]:
                this_col_dates.extend(dates_in(matched_pair[1]))
            name = str(i.get("name") or "")
            inputs[name] = value[0]
            shown.append({"name": name, "value": str(i["value"])[:60], "evidence": ref.model_dump(exclude_none=True)})
            used.append(ref)
            used_ctxs.append(row_ctx)
        else:
            expr = str(calc.get("expression") or calc.get("formula") or "")
            try:
                result = evaluate(expr, {k: v.value for k, v in inputs.items()})
            except BadFormula as exc:
                problem = f"The calculation couldn't be confirmed: {exc}."
                continue
            hits = [f for f in missing if _equals(f, result, inputs, expr, [r.quote for r in used], used_ctxs)]
            if not hits:
                problem = f"The inputs give {_show(result)}, not the figure in the answer."
                continue
            missing = [f for f in missing if f not in hits]
            refs.extend(used)
            ref_ctxs.extend((r.quote, c) for r, c in zip(used, used_ctxs, strict=True))
            calc_col_dates.extend(this_col_dates)
            worked.append(
                {"figure": hits[0].raw, "expression": expr[:300], "inputs": shown, "result": _show(result)}
            )
    if worked and others:
        # Re-check date coverage now that calculation input table columns are confirmed too.
        _, others = _covers(claim, ref_ctxs, extra_col_dates=calc_col_dates)
    if claim.kind == "statement" and not claim.parts:
        if not refs:
            return Finding("unsupported", "agent", note="No passage behind this was found in the sources.")
        return Finding("partial" if said == "partly_supported" else "supported", "agent", dedupe(refs), note=reason)
    if not missing and not others and said != "partly_supported":
        return Finding("calculated" if worked else "supported", "agent", dedupe(refs), worked, reason)
    if refs and (len(missing) + others < claim.parts or said == "partly_supported"):
        lacking = ", ".join(f.raw for f in missing[:3])
        note = problem or (f"Not found in a source: {lacking}." if lacking else reason) or "Only part of this was found."
        return Finding("partial", "agent", dedupe(refs), worked, note)
    return Finding("unsupported", "agent", dedupe(refs), note=problem or "No passage behind this was found in the sources.")


def _equals(
    claimed: Figure,
    result: Decimal,
    inputs: Mapping[str, Figure],
    expression: str = "",
    input_quotes: Sequence[str] = (),
    input_ctxs: Sequence[TableRowContext | None] = (),
) -> bool:
    """Whether ``result`` rounds to the figure as written.

    A ratio of non-percent inputs (like ``(a - b) / a`` = 0.1463) matches ``14.6%``; an input already in percent
    (``0.5%``) is never multiplied by 100 again, and bare inputs only scale when their source header declares a scale.
    """
    if claimed.kind == "amount" and claimed.currency:
        in_currencies = {v.currency for v in inputs.values() if v.currency}
        if in_currencies and claimed.currency not in in_currencies:
            return False
    options = [result]
    if claimed.kind == "percent":
        has_percent_input = any(v.kind == "percent" for v in inputs.values())
        try:
            tree = ast.parse(expression.strip(), mode="eval").body
            nodes = list(ast.walk(tree))
            has_100 = any(isinstance(n, ast.Constant) and n.value == 100 for n in nodes)
            has_ratio = any(isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Div, ast.Pow)) for n in nodes)
        except SyntaxError:
            has_100, has_ratio = True, False
        all_fractions = all(not v.has_unit and not v.has_currency and abs(v.value) < 1 and v.step < 1 for v in inputs.values())
        if not has_percent_input and not has_100 and (has_ratio or all_fractions):
            options.append(result * 100)
    elif claimed.kind == "amount" and claimed.has_unit and all(not v.has_unit and not v.has_currency for v in inputs.values()):
        scales = {n for q in input_quotes for f in figures_in(q) for n in f.header_scales}
        scales |= {n for ctx in input_ctxs if ctx for n in ctx.header.scales}
        options += [result.scaleb(n) for n in sorted(scales)]
    elif claimed.kind == "amount" and not claimed.has_unit and not claimed.has_currency and claimed.header_scales:
        options += [result.scaleb(-n) for n in sorted(claimed.header_scales)]
    signs = (1, -1) if claimed.either_sign else (1,)
    return any(abs(o * s - claimed.value) <= claimed.step / 2 for o in options for s in signs)


def _show(value: Decimal) -> str:
    rounded = round(value, 4) if abs(value) < 1000 else round(value, 2)
    return f"{rounded.normalize():,f}"
