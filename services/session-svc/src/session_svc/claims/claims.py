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
from functools import cached_property, lru_cache
from itertools import pairwise
from typing import Any, Literal

from conclave_contracts import EvidenceRef

from session_svc.claims.evidence import (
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
    is_unscaled,
    match_quote,
    matching_dates,
    matching_figures,
    parse_tables,
    source_words,
    split_table_cells,
)
from session_svc.claims.subjects import (
    _METRICS,
    beside,
    names_in,
    owners_in,
    same_metric,
    same_name,
    told_after,
    words_of,
)

Verdict = Literal["supported", "calculated", "partial", "unsupported", "unchecked"]
PASSING: frozenset[str] = frozenset({"supported", "calculated"})
MAX_CLAIMS = 200
MAX_CLAIM_CHARS = 800

_UP = {"rose", "rise", "rises", "rising", "up", "increase", "increased", "increases", "grew", "grow", "growth", "gain", "gained",
       "higher", "improved", "widened", "expanded", "profit"}  # fmt: skip
_DOWN = {"fell", "fall", "falls", "falling", "down", "decrease", "decreased", "decreases", "decline", "declined", "declines",
         "lower", "dropped", "drop", "shrank", "narrowed", "contracted", "loss", "losses", "lost"}  # fmt: skip
_BELOW = {"below", "under", "beneath", "maximum", "cap", "capped"}
_ABOVE = {"above", "over", "exceeds", "exceeded", "exceeding", "minimum", "floor"}
_GROSS = {"gross"}
_NET = {"net"}
_HARD_LIMIT_ROLES = frozenset(
    {
        "covenant",
        "covenants",
        "limit",
        "limits",
        "cap",
        "capped",
        "floor",
        "maximum",
        "max",
        "minimum",
        "min",
        "threshold",
        "thresholds",
        "requirement",
        "requirements",
        "required",
        "permitted",
        "ceiling",
    }
)
_TARGET_ROLES = frozenset({"target", "targets", "targeting", "guidance", "budget"})
_NEGATIONS = frozenset(
    {
        "no",
        "not",
        "never",
        "neither",
        "nor",
        "none",
        "nothing",
        "nowhere",
        "without",
        "non",
        "cannot",
        "cant",
        "didnt",
        "doesnt",
        "dont",
        "isnt",
        "arent",
        "wasnt",
        "werent",
        "wont",
        "wouldnt",
        "couldnt",
        "shouldnt",
        "hasnt",
        "havent",
        "hadnt",
        "mustnt",
        "fail",
        "failed",
        "fails",
        "failing",
        "failure",
        "breach",
        "breached",
        "breaches",
        "breaching",
        "default",
        "defaulted",
        "defaults",
        "defaulting",
        "unable",
        "lack",
        "lacks",
        "lacking",
        "absent",
        "unmet",
        "noncompliance",
        "violate",
        "violated",
        "violates",
        "violation",
    }
)
_EXCLUSIONS = frozenset({"exclude", "excluded", "excludes", "excluding"})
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
_FINANCIAL_NOUNS = frozenset(
    {
        "revolving",
        "credit",
        "facility",
        "term",
        "loan",
        "notes",
        "revolver",
        "ebitda",
        "ebit",
        "revenue",
        "revenues",
        "sales",
        "leverage",
        "covenant",
        "margin",
        "liquidity",
        "interest",
        "coverage",
        "headroom",
        "commitment",
        "commitments",
        "fee",
        "fees",
        "maturity",
        "default",
        "event",
        "income",
        "cash",
        "flow",
        "debt",
        "equity",
        "capital",
        "asset",
        "assets",
        "spread",
        "rate",
        "capex",
        "headcount",
        "dividend",
        "tranche",
        "exposure",
        "limit",
        "coupon",
        "yield",
        "valuation",
        "enterprise",
        "borrowing",
        "base",
        "sublimit",
        "availability",
        "balance",
        "ratio",
        "borrower",
        "lender",
        "collateral",
        "lien",
        "pricing",
        "floor",
        "cap",
        "amortization",
        "prepayment",
        "depreciation",
        "rent",
        "lease",
        "deposit",
        "profit",
        "earnings",
        "expense",
        "expenses",
        "cost",
        "costs",
        "opex",
        "fcf",
        "loss",
        "yoy",
        "qoq",
        "mom",
    }
)
_QUALIFIERS = frozenset(
    {
        "net",
        "gross",
        "adjusted",
        "consolidated",
        "senior",
        "secured",
        "unsecured",
        "subordinated",
        "operating",
        "current",
        "prior",
        "fiscal",
        "annual",
        "quarterly",
        "minimum",
        "maximum",
        "target",
        "average",
        "weighted",
        "projected",
        "estimated",
        "reported",
        "actual",
        "trailing",
        "forward",
        "non",
        "gaap",
        "forma",
        "pro",
        "first",
        "second",
        "third",
        "fourth",
        "final",
        "initial",
        "opening",
        "closing",
        "ending",
        "beginning",
        "available",
        "aggregate",
        "combined",
        "standalone",
        "core",
        "underlying",
        "recurring",
        "diluted",
        "basic",
        "continuing",
        "discontinued",
        "totaled",
        "totaling",
        "stood",
        "remained",
        "reached",
    }
)
_CLAUSE_SEP_RE = re.compile(
    r"(?<!\d),|,(?!\d)|[;:|—–]|\b(?:and|but|while|whereas|versus|vs\.?|against|compared\s+to|with|when|if|where)\b",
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
    context: str = ""
    figures: list[Figure] = field(default_factory=list)
    dates: list[DateMention] = field(default_factory=list)
    quotes: list[str] = field(default_factory=list)
    cited: list[str] = field(default_factory=list)
    about: frozenset[str] = frozenset()
    maybe_about: frozenset[str] = frozenset()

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
    extra_label_ids: tuple[int, ...] = ()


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
            out.append(
                Claim(
                    len(out) + 1, start, len(text), "The rest of this answer was too long to check.", "rest"
                )
            )
            break
        claim.n = len(out) + 1
        out.append(claim)
    _carry_names(text, out)
    return out


def _carry_names(text: str, claims: Sequence[Claim]) -> None:
    """ "Northwind had a strong year. Revenue was $344M." is a claim about Northwind."""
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


def _blocks(
    text: str, *, include_fenced: bool = False
) -> Iterable[tuple[int, int, str, str, HeaderContext | None]]:
    """Sentences, bullets, headings and table cells, in order."""
    lines: list[tuple[int, str]] = []
    pos = 0
    for line in text.split("\n"):
        lines.append((pos, line))
        pos += len(line) + 1
    i, para = 0, None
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
                i += 1
                continue
            inner = "\n".join(ln for _, ln in lines[i + 1 : j])
            if include_fenced or _fence_has_claims(fence[2] or "", inner):
                closing_delims.add(j)
                i += 1
                continue
            i = j + 1
            continue
        if (
            "|" in line
            and i + 1 < len(lines)
            and "-" in lines[i + 1][1]
            and _TABLE_RULE_RE.match(lines[i + 1][1])
        ):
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
                    order = (
                        (col_hdr, lbl_hdr, banner_hdr)
                        if col_hdr.kinds and not col_hdr.scales
                        else (lbl_hdr, col_hdr, banner_hdr)
                    )
                    eff_hdr = next((h for h in order if h.scales or h.kinds), HeaderContext())
                    if (eff_hdr is not lbl_hdr and is_unscaled(_plain(row if c else label))) or (
                        eff_hdr is banner_hdr and is_unscaled(_plain(head))
                    ):
                        eff_hdr = replace(eff_hdr, scales=eff_hdr.scales & {-2})
                    if own_cur := lbl_hdr.currencies or col_hdr.currencies:
                        eff_hdr = replace(eff_hdr, currencies=own_cur)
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
    """Markdown marks removed, for showing and for comparing (preserving arithmetic `*` operators, L1 & L-3 & Low 4)."""
    t = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", text)
    t = re.sub(r"(?m)^([ \t]*)\*[ \t]+", r"\1", t)
    t = re.sub(r"\*\*([^*\n]+?)\*\*", r"\1", t)
    t = re.sub(r"""(?<![^\s(\[{"'‘“—–])\*(?!\s)([^*\n]+?)(?<!\s)\*(?=$|[\s.,;:!?)}\]"'’”—–-])""", r"\1", t)
    t = re.sub(r"`|~(?=~)|(?<=~)~|~(?![$€£¥]?\d)|(?<!\w)_+|_+(?!\w)", "", t)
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
    blank = lambda m: " " * len(m[0])
    seen = _URL_RE.sub(blank, raw)
    cited: list[str] = []
    for i in ids:
        if dates_in(i) and not re.search(r"[-_#:/]", i):
            pat = rf"(?:(?<=`)|(?<=\[)|(?<=\()){re.escape(i)}(?:#\d+)?(?=[`\]\)])"
        else:
            pat = rf"(?<![\w-]){re.escape(i)}(?:#\d+)?(?![\w-])"
        if re.search(pat, seen):
            cited.append(i)
            seen = re.sub(pat, blank, seen)
    dates = dates_in(seen)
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
    return Claim(0, start, end, shown, kind, context[:300], figures, dates, quotes, cited)


def _is_claim_figure(text: str, f: Figure) -> bool:
    if (
        f.raw[-1:] in ("p", "c")
        and f.raw[-2:-1].isdigit()
        and re.search(r"\b[A-Z]\w*\s*$", text[max(0, f.start - 60) : f.start])
    ):
        return False
    if f.has_unit or f.has_currency:
        return True
    if _AFTER_REF_RE.match(text, f.end, min(len(text), f.end + 2)):
        return False
    if _REFERENCE_WORD_RE.search(text[max(0, f.start - 60) : f.start]):
        return False
    return not (f.step == 1 and abs(f.value) < 10)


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
    if len(hdr.currencies) == 1:
        return replace(f, has_currency=True, currency=next(iter(hdr.currencies)))
    return f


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
    own_dates: tuple[DateMention, ...] = ()
    own_near: str = ""
    claim_span: tuple[int, int] = (-1, -1)
    trailing_gap: str = ""
    is_directional_delta: bool = False
    bound_dates: tuple[DateMention, ...] = ()
    range_end: int = 0
    bounds: frozenset[str] = frozenset()
    compared: bool = False
    whole: str = ""


@dataclass(frozen=True)
class _HitRef:
    """Lightweight reference to a matched figure hit; full `_HitMeta` is materialized lazily only for inline arithmetic."""

    src_idx: int = -1
    passage: ReadySource | None = None
    hit: Figure | None = None
    hit_info: _HitSubject | None = None
    cell_ctx: TableRowContext | None = None
    src_dates: tuple[DateMention, ...] = ()


@dataclass(frozen=True)
class _HitMeta:
    """Source-side metadata materialized lazily for Strategy A / B period, scope-path, doc, and table checks."""

    src_dates: tuple[DateMention, ...] = ()
    near: str = ""
    near_raw_fig: str = ""
    hit_start: int = -1
    hit_end: int = -1
    source_text: str = ""
    hit_sentence: str = ""
    section_notes: tuple[str, ...] = ()
    heading: str = ""
    heading_path: tuple[str, ...] = ()
    in_table: bool = False
    col_name: str = ""
    row_label: str = ""
    non_metric_cells: tuple[tuple[int, str], ...] = ()
    table_col_subheaders: tuple[str, ...] = ()
    table_sec_banners: tuple[str, ...] = ()
    table_row_label_dup: bool = False
    hit_full_sentence: str = ""
    hit_sent_bounds: tuple[int, int] = (-1, -1)
    sec_bounds: tuple[int, int] = (0, 0)
    passage_has_subannual: bool = False
    passage_scope_fp: frozenset[str] = frozenset()
    passage_dates: tuple[tuple[tuple[int, int, int], tuple[int, int, int], str], ...] = ()
    passage_note_dates: tuple[tuple[tuple[int, int, int], tuple[int, int, int], str], ...] = ()
    doc_all_texts: tuple[str, ...] = ()
    doc_all_entries: tuple[tuple[str, str, str], ...] = ()
    table_footnotes: tuple[str, ...] = ()
    value_marker: str = ""
    doc: str = ""
    title: str = ""
    sheet: str = ""
    source_idx: int = -1
    sheet_or_loc: str = ""
    table_start: int = -1
    table_idx: int = -1
    row_idx: int = -1
    table_non_data_prefix: tuple[int, ...] = ()
    table_captions: tuple[str, ...] = ()
    table_corner: str = ""
    table_cols: tuple[str, ...] = ()
    passage_entities: frozenset[str] = frozenset()


_SHEET_ROW_SPAN_RE = re.compile(
    r"\s*(?:·|\(|\[|-|–|—)?\s*rows?\s+\d+(?:\s*[-–—]\s*\d+)?\s*[\)\]]?$",
    re.IGNORECASE,
)


_SHEET_ROW_START_RE = re.compile(r"\brows?\s+(\d+)", re.IGNORECASE)
_REF_ORD_RE = re.compile(r"#(\d+)$")


def _chunk_order_key(s: Source, idx: int) -> tuple[int, int, int, int]:
    """M-1: Deterministic document-order sort key independent of search-rank retrieval order."""
    m_row = _SHEET_ROW_START_RE.search(s.sheet) if s.sheet else None
    if m_row:
        return (0, int(m_row.group(1)), s.page if s.page is not None else 0, idx)
    m_ord = _REF_ORD_RE.search(s.object_ref or "")
    if m_ord:
        return (1, s.page if s.page is not None else 0, int(m_ord.group(1)), idx)
    return (2, s.page if s.page is not None else 0, 0, idx)


def _base_sheet_name(sheet: str | None) -> str:
    """H-1 + Low 2 (v20): Normalize real uploader sheet headings (`P&L · rows 1-2`, `Income Statement (rows 1–50)`)
    to base sheet name, preserving standalone sheet names like `Rows 2024-09` if stripping would empty them!"""
    if not sheet:
        return ""
    s_strip = sheet.strip()
    base = _SHEET_ROW_SPAN_RE.sub("", s_strip).strip()
    return base if base else s_strip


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
    sheet_sibling_texts: tuple[str, ...] = field(default=(), repr=False, compare=False)
    preceding_sheet_texts: tuple[str, ...] = field(default=(), repr=False, compare=False)
    preceding_col_subs: tuple[tuple[str, ...], ...] = field(default=(), repr=False, compare=False)
    doc_all_entries: tuple[tuple[str, str, str], ...] = field(default=(), repr=False, compare=False)
    _doc_subannual_box: list[bool | None] | None = field(default=None, repr=False, compare=False)
    doc_passages: list[ReadySource] = field(default_factory=list, repr=False, compare=False)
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
    _dates_by_year: dict[int | None, list[DateMention]] = field(
        default_factory=dict, repr=False, compare=False
    )
    _col_dates: dict[str, tuple[DateMention, ...]] = field(default_factory=dict, repr=False, compare=False)
    _hit_cache: dict[tuple[int, int, bool], _HitSubject] = field(
        default_factory=dict, repr=False, compare=False
    )
    _heading_idx: tuple[list[int], list[tuple[str, ...]], list[int]] | None = field(
        default=None, repr=False, compare=False
    )
    _passage_ents: frozenset[str] | None = field(default=None, repr=False, compare=False)
    _passage_scope_fp: frozenset[str] | None = field(default=None, repr=False, compare=False)
    _passage_dates_fp: tuple[tuple[tuple[int, int, int], tuple[int, int, int], str], ...] | None = field(
        default=None, repr=False, compare=False
    )
    _passage_note_dates_fp: tuple[tuple[tuple[int, int, int], tuple[int, int, int], str], ...] | None = field(
        default=None, repr=False, compare=False
    )
    _has_subannual: bool | None = field(default=None, repr=False, compare=False)
    _table_blk_idx: _TableBlockIndex | None = field(default=None, repr=False, compare=False)
    _indexed: bool = field(default=False, repr=False, compare=False)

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

    def has_subannual_cue(self, *, deadline: float | None = None) -> bool:
        """H-1 + H-2 + M-1: Cached document-wide scan across ALL chunks of the same `doc` (`Cover` + `P&L` sheets,
        PDF page 1 + page 2, plain doc `#0` + `#1`, and 600-chunk sheets with zero chunk-count cap!) — computed at most
        ONCE per document via `_doc_subannual_box`."""
        if self._doc_subannual_box is not None and self._doc_subannual_box[0] is not None:
            return self._doc_subannual_box[0]
        if self._has_subannual is not None:
            return self._has_subannual

        def _store(val: bool) -> bool:
            self._has_subannual = val
            if self._doc_subannual_box is not None:
                self._doc_subannual_box[0] = val
            return val

        entries: Sequence[tuple[str, str, str]] = (
            self.doc_all_entries
            if self.doc_all_entries
            else ((self.source.title or "", _base_sheet_name(self.source.sheet), self.source.text),)
        )
        seen_hdrs: set[str] = set()
        seen_blocks: set[str] = set()
        for title_s, sheet_s, blk_s in entries:
            for hdr_txt in (title_s, sheet_s):
                if hdr_txt and hdr_txt not in seen_hdrs:
                    seen_hdrs.add(hdr_txt)
                    if _text_has_non_annual_period(hdr_txt, is_scope_header=True):
                        return _store(True)
            if blk_s and blk_s not in seen_blocks:
                seen_blocks.add(blk_s)
                for idx_ln, raw_ln in enumerate(blk_s.splitlines()):
                    if (idx_ln & 255) == 0 and deadline is not None and time.monotonic() >= deadline:
                        return True
                    ln = raw_ln.strip()
                    if not ln:
                        continue
                    is_hdr = ("|" in ln) or ("\t" in ln) or ln.startswith("#") or not ln.endswith(".")
                    if is_hdr:
                        if _text_has_non_annual_period(ln, is_scope_header=True):
                            return _store(True)
                    else:
                        for sent in re.split(r"(?<=[.!?])\s+", ln):
                            sp = sent.strip()
                            if not sp or _STANDALONE_QTR_FACT_RE.fullmatch(sp):
                                continue
                            if _text_has_non_annual_period(sp, is_scope_header=False):
                                return _store(True)
        for extra_blk in (self.extra_header, *self.sheet_sibling_texts):
            if extra_blk and extra_blk not in seen_blocks:
                seen_blocks.add(extra_blk)
                for idx_ln, raw_ln in enumerate(extra_blk.splitlines()):
                    if (idx_ln & 255) == 0 and deadline is not None and time.monotonic() >= deadline:
                        return True
                    ln = raw_ln.strip()
                    if not ln:
                        continue
                    is_hdr = ("|" in ln) or ("\t" in ln) or ln.startswith("#") or not ln.endswith(".")
                    if is_hdr:
                        if _text_has_non_annual_period(ln, is_scope_header=True):
                            return _store(True)
                    else:
                        for sent in re.split(r"(?<=[.!?])\s+", ln):
                            sp = sent.strip()
                            if not sp or _STANDALONE_QTR_FACT_RE.fullmatch(sp):
                                continue
                            if _text_has_non_annual_period(sp, is_scope_header=False):
                                return _store(True)
        return _store(False)

    def table_block_info(
        self, hit_start: int, row_label: str = "", *, deadline: float | None = None
    ) -> tuple[
        int,
        int,
        int,
        tuple[str, ...],
        tuple[int, ...],
        tuple[tuple[str, ...], ...],
        tuple[tuple[str, ...], ...],
        tuple[bool, ...],
        bool,
        tuple[str, ...],
    ]:
        """H-1 + H-2 + M-1 + M-3 + L-1: O(1) lookup of table block, captions, non-data prefix, sub-headers (including
        order-independent, uncapped preceding sheet sub-headers), section banners, value-column mask, dup flag, and
        table footnotes underneath."""
        if self._table_blk_idx is None:
            self.ensure_indexed()
            self._table_blk_idx = _build_table_block_index(
                self.source.text,
                self.tables,
                extra_header=self.extra_header,
                preceding_col_subs=self.preceding_col_subs,
                preceding_sheet_texts=self.preceding_sheet_texts,
                deadline=deadline,
            )
        line_start = self.source.text.rfind("\n", 0, hit_start) + 1
        hit_loc = self._table_blk_idx.row_lookup.get(line_start)
        if hit_loc is None:
            return -1, -1, -1, (), (), (), (), (), False, ()
        t_idx, r_idx = hit_loc
        if t_idx < 0 or t_idx >= len(self._table_blk_idx.blocks):
            return -1, -1, -1, (), (), (), (), (), False, ()
        blk = self._table_blk_idx.blocks[t_idx]
        lbl_key = " ".join(row_label.split()).casefold() if row_label else ""
        lbl_dup = bool(lbl_key and blk.label_counts.get(lbl_key, 0) > 1)
        sec_rows = blk.row_sec_rows[r_idx] if r_idx < len(blk.row_sec_rows) else ()
        return (
            blk.table_start,
            t_idx,
            r_idx,
            blk.captions,
            blk.non_data_prefix,
            blk.top_col_subheaders,
            sec_rows,
            blk.col_is_hdr_val,
            lbl_dup,
            blk.footnotes,
        )

    @cached_property
    def _rows_by_label(self) -> dict[str, list[tuple[int, int]]]:
        out: dict[str, list[tuple[int, int]]] = {}
        for r in self.tables.rows if self.tables is not None else ():
            out.setdefault(_sheet_words(r.ctx.row_label), []).append((r.line_start, r.line_end))
        return out

    def figures_at(self, place: tuple[str, str]) -> list[Figure]:
        """The figures of this passage's tables with that row label and column header."""
        out: list[Figure] = []
        for lo, hi in self._rows_by_label.get(place[0], ()):
            row = self.figures[
                bisect_left(self.figures, lo, key=lambda f: f.start) : bisect_left(
                    self.figures, hi, key=lambda f: f.start
                )
            ]
            out += [f for f in row if _cell_place(self, f) == place]
        return out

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
        if part.has_unit or (part.has_currency and -2 in self._all_header_scales):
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
        cell_ctx = (
            self.tables.cell_context(hit.start, hit.end) if (is_figure and self.tables is not None) else None
        )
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


def is_primary(s: Source) -> bool:
    """A saved note, the room's own history and a file an agent wrote repeat claims; they don't prove them. Sandbox
    output counts only when the code worked on real inputs."""
    if s.server in ("memory", "history", "skills") or s.written_by_agent:
        return False
    return s.server != "sandbox" or bool(s.inputs and s.code)


def check_by_rule(
    claim: Claim,
    sources: Sequence[ReadySource],
    *,
    identities: Sequence[CalculatorIdentity] = (),
    deadline: float | None = None,
) -> Finding | None:
    """``supported`` or ``calculated`` when one document the run read (or multiple documents explicitly cited in
    ``claim.cited``) has every figure, date and quote of the claim, each in a passage about the same thing, or
    when a derived figure follows by deterministic inline arithmetic from already-verified figures in the same
    claim. ``None`` when that isn't certain, and an agent should look."""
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
    if claim.maybe_about:
        known = claim.maybe_about & frozenset().union(*(s.names for s in usable))
        about = known or about
    docs: dict[str, list[ReadySource]] = {}
    for s in usable:
        docs.setdefault(s.source.doc, []).append(s)
    periods = dates_in(claim.context)
    clean_claim_text = _strip_cited_refs(claim.text, claim.cited) if claim.kind != "cell" else ""
    fig_spans = (
        _locate_claim_parts(clean_claim_text, claim.figures)
        if claim.kind != "cell"
        else [(-1, -1)] * len(claim.figures)
    )
    date_spans = (
        _locate_claim_parts(clean_claim_text, claim.dates)
        if claim.kind != "cell"
        else [(-1, -1)] * len(claim.dates)
    )
    bare_expr_idxs = (
        _bare_arith_operand_indices(clean_claim_text, fig_spans) if claim.kind != "cell" else frozenset()
    )
    fig_subjects = [
        (fig, _claim_subject(claim, fig, span=sp, all_spans=fig_spans, clean_text=clean_claim_text))
        for fig, sp in zip(claim.figures, fig_spans, strict=True)
    ]
    if any(subj is None and idx not in bare_expr_idxs for idx, (_, subj) in enumerate(fig_subjects)):
        return None
    if claim.kind == "cell":
        bound = [tuple(periods)] * len(fig_subjects)
    else:
        bound = _bind_dates(
            clean_claim_text,
            fig_spans,
            [(d, sp) for d, sp in zip(claim.dates, date_spans, strict=True) if sp[0] >= 0],
        )
    shown_text = claim.text if claim.kind == "cell" else clean_claim_text
    ends = _range_ends(
        shown_text, _locate_claim_parts(shown_text, claim.figures), [f.kind for f in claim.figures]
    )
    fig_subjects = [
        (
            fig,
            subj
            and replace(
                subj,
                bound_dates=b,
                range_end=e,
                bounds=_bounds_said(f"{subj.near} {shown_text if claim.kind == 'cell' else ''}"),
                compared=bool(_COMPARED_RE.search(shown_text[: max(0, sp[0])])),
            ),
        )
        for (fig, subj), b, e, sp in zip(fig_subjects, bound, ends, fig_spans, strict=True)
    ]
    date_subjects = [
        (d, _claim_subject(claim, d, span=sp, all_spans=date_spans, clean_text=clean_claim_text))
        for d, sp in zip(claim.dates, date_spans, strict=True)
    ]

    def _try_passages(passages: Sequence[ReadySource]) -> Finding | None:
        if deadline is not None and time.monotonic() >= deadline:
            return None
        if periods and not all(
            any(matching_dates(d, p.candidate_dates(d)) for p in passages) for d in periods
        ):
            return None
        found: list[EvidenceRef] = []
        matched_figs: list[tuple[Figure, _ClaimSubject, EvidenceRef, _HitRef]] = []
        unmatched_figs: list[tuple[Figure, _ClaimSubject]] = []
        col_dates: list[tuple[DateMention, EvidenceRef]] = []
        total_figs = len(fig_subjects)
        can_inline_math = total_figs >= 3
        deferred_bare: list[tuple[int, Figure, _ClaimSubject | None]] = []
        for idx, (fig, subj) in enumerate(fig_subjects):
            if idx in bare_expr_idxs and can_inline_math:
                deferred_bare.append((idx, fig, subj))
                continue
            assert subj is not None
            ref, hit_col_dates, hit_ref = _find_figure(fig, subj, passages, about=about, deadline=deadline)
            if ref is None:
                if not can_inline_math:
                    return None
                unmatched_figs.append((fig, subj))
                remaining = total_figs - idx - 1
                if len(unmatched_figs) > 2 or (len(matched_figs) + remaining) < 2:
                    return None
            else:
                found.append(ref)
                matched_figs.append((fig, subj, ref, hit_ref))
                if hit_col_dates:
                    col_dates.extend((d, ref) for d in hit_col_dates)
        non_echo_matched = list(matched_figs)
        for idx, fig, subj in deferred_bare:
            sp = fig_spans[idx]
            exact_cands = [
                m
                for m in non_echo_matched
                if m[0].raw == fig.raw
                and m[0].kind == fig.kind
                and (m[0].currency or "") == (fig.currency or "")
            ]
            if not exact_cands:
                exact_cands = [
                    m
                    for m in non_echo_matched
                    if m[0].value == fig.value
                    and m[0].kind == fig.kind
                    and (m[0].currency or "") == (fig.currency or "")
                ]
            if len(exact_cands) == 1:
                _ef, e_subj, e_ref, e_href = exact_cands[0]
                bound_subj = replace(e_subj, claim_span=sp)
                found.append(e_ref)
                matched_figs.append((fig, bound_subj, e_ref, e_href))
                continue
            if subj is None:
                return None
            ref, hit_col_dates, hit_ref = _find_figure(fig, subj, passages, about=about, deadline=deadline)
            if ref is None:
                return None
            found.append(ref)
            matched_figs.append((fig, subj, ref, hit_ref))
            if hit_col_dates:
                col_dates.extend((d, ref) for d in hit_col_dates)
        if len(unmatched_figs) > 2 or (unmatched_figs and len(matched_figs) < 2):
            return None
        for d, dsubj in date_subjects:
            col_ref = next((r for cd, r in col_dates if matching_dates(d, [cd])), None)
            if col_ref is not None:
                found.append(col_ref)
                continue
            ref = (
                _find_date(d, dsubj, passages, about=about, deadline=deadline) if dsubj is not None else None
            )
            if ref is None:
                return None
            found.append(ref)
        for q in claim.quotes:
            ref = _find_quote(q, passages, deadline=deadline)
            if ref is None:
                return None
            found.append(ref)
        if _mixes_sheets(matched_figs, passages, about=about, deadline=deadline):
            return None
        if not unmatched_figs:
            if not found:
                return None
            by_code = any(f.server == "sandbox" for f in found)
            return Finding(
                "calculated" if by_code else "supported",
                "rule",
                dedupe(found),
                note="Worked out by the agent's code from the files it loaded." if by_code else "",
            )
        calc_res = _try_inline_arithmetic(
            claim, matched_figs, unmatched_figs, identities=identities, deadline=deadline
        )
        if calc_res is not None:
            calcs, calc_labels = calc_res
            return Finding(
                "calculated",
                "rule",
                dedupe(found),
                calcs,
                note="Derived directly from verified figures in the cited sources.",
                extra_label_ids=calc_labels,
            )
        return None

    for passages in docs.values():
        res = _try_passages(passages)
        if res is not None:
            return res

    if len(claim.cited) >= 2:
        cited_docs = {
            doc_key: ps
            for doc_key, ps in docs.items()
            if any(_names(p.source, c) for p in ps for c in claim.cited)
        }
        if len(cited_docs) >= 2:
            combined = [p for ps in cited_docs.values() for p in ps]
            res = _try_passages(combined)
            if res is not None:
                return res
    return None


_INLINE_UP = _UP - {"profit", "growth"}
_INLINE_DOWN = _DOWN - {"loss", "losses", "lost"}
_INLINE_TARGET_DIR_WORDS = frozenset(
    {
        *_INLINE_UP,
        *_INLINE_DOWN,
    }
)
_INLINE_CHANGE_WORDS = frozenset(
    {
        *_INLINE_UP,
        *_INLINE_DOWN,
        "change",
        "changed",
        "delta",
        "diff",
        "difference",
        "vs",
        "versus",
        "compared",
    }
)
_INLINE_CHANGE_STEMS_CACHE: frozenset[str] | None = None
_INLINE_GRAMMAR_WORDS = frozenset(
    {
        "a",
        "an",
        "the",
        "was",
        "were",
        "is",
        "are",
        "of",
        "in",
        "for",
        "and",
        "by",
        "as",
        "on",
        "with",
        "giving",
        "versus",
        "vs",
        "so",
        "had",
        "has",
        "have",
        "that",
        "this",
        "million",
        "billion",
        "thousand",
        "percent",
        "pct",
    }
)
_INLINE_LEVEL_BEFORE_TARGET_RE = re.compile(
    r"\b(?:from|to|at|reached|standing|stood|totaled|totalled|remained)\s*$",
    re.IGNORECASE,
)
_INLINE_INFINITIVE_CHANGE_RE = re.compile(
    r"\bto\s+(?:rise|grow|increase|fall|decline|drop|decrease|reach)\b",
    re.IGNORECASE,
)
_INLINE_FORECAST_WORDS = frozenset(
    {
        "forecast",
        "forecasts",
        "forecasted",
        "forecasting",
        "expect",
        "expects",
        "expected",
        "expecting",
        "expectation",
        "expectations",
        "estimate",
        "estimates",
        "estimated",
        "projected",
        "projection",
        "projections",
        "projects",
        "consensus",
        "guidance",
        "guided",
        "target",
        "targets",
        "targeting",
        "targeted",
        "budget",
        "budgeted",
        "planned",
        "plans",
        "anticipate",
        "anticipates",
        "anticipated",
        "outlook",
        "will",
        "would",
        "should",
        "shall",
        "may",
        "might",
        "could",
        "can",
        "likely",
        "potential",
        "hypothetical",
        "assumes",
        "assumed",
        "assuming",
        "scenario",
        "downside",
        "upside",
        "next",
        "forward",
        "future",
    }
)
_INLINE_ANNUALIZE_WORDS = frozenset(
    {
        "annualized",
        "annualised",
        "annually",
        "cagr",
        "yearly",
        "pa",
        "annum",
        "quarterly",
        "monthly",
    }
)
_INLINE_ANNUALIZE_PHRASE_RE = re.compile(
    r"\b(?:per\s+(?:year|annum|quarter|month)|a\s+(?:year|quarter|month)|each\s+(?:year|quarter|month)"
    r"|every\s+(?:year|quarter|month)|run[\s-]rate)\b"
    r"|(?<!\w)p\.?\s*a\.?(?!\w)|/\s*(?:year|yr|quarter|qtr|month|mo)\b",
    re.IGNORECASE,
)
_INLINE_BOUND_PHRASE_RE = re.compile(
    r"\b(?:more\s+than|less\s+than|or\s+more|or\s+less|up\s+to|at\s+least|at\s+most|over|under|above|below"
    r"|exceed(?:s|ed|ing)?|nearly|roughly|approx(?:imately)?)\b|[<>≤≥?~≈±]|(?<=\S)\*(?=\s|$|[.,;:])|\d\s*%\s*\+",
    re.IGNORECASE,
)
_INLINE_YOY_RE = re.compile(
    r"\b(?:yoy|y/y|y-o-y|year[\s-]+on[\s-]+year|year[\s-]+over[\s-]+year)\b", re.IGNORECASE
)
_INLINE_QOQ_RE = re.compile(
    r"\b(?:qoq|q/q|q-o-q|quarter[\s-]+on[\s-]+quarter|quarter[\s-]+over[\s-]+quarter)\b", re.IGNORECASE
)
_INLINE_MOM_RE = re.compile(
    r"\b(?:mom|m/m|m-o-m|month[\s-]+on[\s-]+month|month[\s-]+over[\s-]+month)\b", re.IGNORECASE
)
_INLINE_PP_RE = re.compile(
    r"(?:\b|(?<=\d))(?:pp|bps|percentage\s+points?|basis\s+points?|pts)\b", re.IGNORECASE
)
_INLINE_LEFTOVER_PERIOD_RE = re.compile(r"\b(?:years?|quarters?|months?)\b", re.IGNORECASE)
_INLINE_SUBANNUAL_WORD_RE = re.compile(
    r"(?:(?<![$€£¥.,\d])\b(?:[1-9]|1[01])(?:m|mons?|months?)\b|"
    r"\b(?:fy|cy|y|q|m|p)[.\-]t[.\-]d(?:\.(?!\w)|\b)|"
    r"\b(?:quarters?(?:\s+(?:ended|ending))?|quarterly|qtrs?|(?:qtr|quarter|fq|q)[\s\-]?(?:[1-4]|iii|ii|iv)(?:\d{2,4})?[aefbp]*|[1-4]q(?:\d{2,4})?[aefbp]*|[qm]e"
    r"|half[\s-]?year(?:ly)?|mid[\s-]?year|semi[\s-]?annual(?:ly)?|bi[\s-]?annual(?:ly)?|(?:1st|2nd|first|second)[\s-]+half|(?:half|fh|h)[\s\-]?[12](?:\d{2,4})?[aefbp]*|[12]h(?:\d{2,4})?[aefbp]*"
    r"|[12]hy(?:[12]|\d{2,4})?[aefbp]*|hy[\s\-]?[12](?:\d{2,4})?[aefbp]*|hy\s*['’/-]?\s*(?:fy|cy)?(?:19|20)?\d{2}|(?:(?:fy|cy)\s*(?:19|20)?\d{2}|(?:19|20)\d{2})\s*[-/]?\s*hy"
    r"|trimesters?(?:\s+\d+)?|tertials?(?:\s*[1-3])?|semesters?(?:\s*[12])?|s[12]\s*(?:fy|cy)?(?:19|20)\d{2}"
    r"|halbjahr(?:es?)?|quartal(?:e|s)?|trimestres?|semestres?|kvartal(?:er)?|monat(?:e|en)?|wochen|semaines|semanas"
    r"|three[\s-]+quarters?|half[\s-]+a[\s-]+year"
    r"|(?:[1-9]|1[01])mtd|(?:fy|cy|y|q|m|p)td[a-z0-9]*|(?:fy|cy|fiscal[\s-]?year|calendar[\s-]?year|year|quarter|month|period)[\s-]+to[\s-]+date"
    r"|mrq|lqa|[lt](?:[1-9]|1[01])m(?:\d{2,4})?[aefbp]*"
    r"|monthly|weekly|daily|interims?|10[\s-]?qt?|10[\s-]?kt|stub(?:\s+period)?|part(?:ial)?[\s-]?(?:year|period)"
    r"|transition\s+period|successor\s+period|predecessor\s+period|short\s+(?:fiscal\s+)?(?:year|period)"
    r"|since\s+(?:acquisition|inception|closing|merger|formation|incorporation)|(?:post|pre)[\s-]acquisition\s+period"
    r"|annualized|annualised|run[\s-]?rate"
    r"|periods?\s+\d{1,2}\s*(?:to|through|thru|[-–—])\s*\d{1,2}"
    r"|(?:first|last|initial|opening)\s+(?:one|two|three|four|five|six|seven|eight|nine|ten|eleven|[1-9]|1[01])\s+(?:periods?|quarters?|months?|weeks?|halves?)"
    r"|(?:one|two|three|four|five|six|seven|eight|nine|ten|eleven|0?[1-9]|1[01])\s+periods?"
    r"|(?:cw|kw|wks?|w)[\s\-]?0?(?:[1-9]|[1-4]\d|5[01])"
    r"|so\s+far|to\s+date|not\s+(?:a\s+)?full[\s-]?year|less\s+than\s+(?:a\s+)?(?:full\s+)?year|incomplete\s+year"
    r"|(?:period|per\.?|pd\.?)\s*(?::\s*|(?:(?:no\.?|nr\.?|number|#)\s*)?)(?:0?(?:[1-9]|1[0-2])|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|i{1,3}|iv|vi{0,3}|ix|xi{0,2})"
    r"|t[1-3]\s*(?:fy|cy)?(?:19|20)?\d{2}|[1-3]t(?:19|20)?\d{2}"
    r"|s[12]\s*(?:fy|cy)?(?:19|20)?\d{2}|[12]s(?:19|20)?\d{2}|ytg|r(?:[1-9]|1[01])m"
    r"|(?:ap|fp|p)[\s\-]?0?(?:[1-9]|1[0-2]))\b)",
    re.IGNORECASE,
)
_ROMAN_QTR_RE = re.compile(r"\bQ(?:I{1,3}|IV)\b")
_FRACTIONAL_YEAR_RE = re.compile(
    r"[¼½¾⅓⅔⅛⅜⅝⅞]\s*(?:year|yr|fy|cy)?|\b[1-9]\s*/\s*(?:2|3|4|6|12)\s*(?:year|yr)\b",
    re.IGNORECASE,
)
_FOREIGN_MONTH_RE = re.compile(
    r"\b(?:janvier|f[eé]vrier|mars(?!,?\s+(?:inc\.?|incorporated|corp(?:oration)?\.?|co\.?|llc|ltd\.?|group|holdings?|partners?|company)\b)"
    r"|avril|mai|juin|juillet|ao[uû]t|septembre|octobre|novembre|d[eé]cembre"
    r"|januar|februar|m[aä]rz|juni|juli|oktober|dezember"
    r"|enero|febrero|marzo|abril|mayo(?!,?\s+(?:inc\.?|incorporated|corp(?:oration)?\.?|co\.?|llc|ltd\.?|clinic|group|holdings?|partners?|company)\b)"
    r"|junio|julio|agosto|septiembre|octubre|noviembre|diciembre"
    r"|gennaio|febbraio|aprile|maggio|giugno|luglio|settembre|ottobre|dicembre)\b"
    r"|\b(?:[1-9]|1[01])\s*(?:mois|meses|monate|mesi)\b"
    r"|(?:19|20)\d{2}\s*年\s*(?:0?[1-9]|1[0-2])\s*月"
    r"|\bno\.?\s*of\s*periods?\s*[|:\t]\s*(?:[1-9]|1[01])\b"
    r"|\bperiods?(?:\s+length)?\s*[|:\t]\s*(?:(?:12|full\s*year)\s*[|:\t]\s*)?(?:[1-9]|1[01])\b",
    re.IGNORECASE,
)
_CORP_3M_RE = re.compile(r"\b3M\s+(?:Company|Corp(?:oration)?\.?|Co\.?|Inc\.?)\b")
_CORP_MONTH_FIRM_RE = re.compile(
    r"\b(?:March|May|June|August)\s+(?:Capital|Partners|Advisors|Ventures|Management|Holdings|Group|Bank|Financial|Asset|Investments)\b"
)
_GLUED_MONTH_DATE_RE = re.compile(
    r"(?<![A-Za-z])(?:"
    r"\d{1,4}(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sept?(?:ember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)(?:\d{2,4})?"
    r"|(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sept?(?:ember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\d{2,4}"
    r")(?![A-Za-z])",
    re.IGNORECASE,
)
_SPLIT_12M_RE = re.compile(
    r"(?<![A-Za-z\d.$€£¥+])(?:"
    r"([1-9]|1[01])\s*(?:[AEFB]|act(?:uals?)?)?\s*[+/]\s*([1-9]|1[01])\s*(?:[AEFB]|fcst|forecast|est|budget)?"
    r"|([1-9]|1[01])[AEFB]([1-9]|1[01])[AEFB]"
    r")(?!(?:\.\d|[\d%x+A-Za-z]))",
    re.IGNORECASE,
)
_SPACED_SUBANNUAL_M_HEADER_RE = re.compile(r"(?<![$€£¥.,\d])\b(?:[1-9]|1[01])\s+m\b", re.IGNORECASE)
_SPACED_SUBANNUAL_M_PROSE_RE = re.compile(
    r"(?<![$€£¥.,\d])\b(?:[1-9]|1[01])\s+m(?:\s*['’/-]\s*(?:fy|cy)?(?:19|20)?\d{2}\b|\b(?=\s+(?:(?:fy|cy)?(?:19|20)\d{2}\b|results?|ended|ending|to\b|through\b|actual|ytd|basis)))",
    re.IGNORECASE,
)
_NUMERIC_SUBANNUAL_DATE_RE = re.compile(
    r"(?<![A-Za-z\d.$€£¥/])(?:19|20)\d{2}([-/._ ])(?:0?[1-9]|1[0-2])\1(?:0?[1-9]|[12]\d|3[01])(?!(?:[._]\d|[\d/\-%x]))"
    r"|(?<![A-Za-z\d.$€£¥/])(?:19|20)\d{2}[-/._ ](?:0?[1-9]|1[0-2])(?!(?:[._]\d|[\d\-/%x]))"
    r"|(?<![A-Za-z\d.$€£¥/])(?:0?[1-9]|1[0-2])[-/._](?:19|20)\d{2}(?!(?:[._]\d|[\d\-/%x]))"
    r"|(?<![A-Za-z\d.$€£¥/])(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:(?:0[1-9]|[12]\d|3[01]))?(?!(?:[._]\d|[\d,%x]))"
    r"|(?<![A-Za-z\d.$€£¥/])(?:0[1-9]|[12]\d|3[01])(?:0[1-9]|1[0-2])(?:19|20)\d{2}(?!(?:[._]\d|[\d,%x]))"
    r"|(?<![A-Za-z\d.$€£¥/])(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])(?:19|20)\d{2}(?!(?:[._]\d|[\d,%x]))"
    r"|(?<![A-Za-z\d.$€£¥/])(?:0?[1-9]|1[0-2])\s*[-–—]\s*(?:0?[1-9]|1[01])\s*/\s*(?:19|20)?\d{2}(?!(?:[._]\d|[\d/%x]))"
    r"|(?<![A-Za-z\d.$€£¥/])(?:0?[1-9]|1[0-2])/(?:19|20)\d{2}(?!(?:[._]\d|[\d/%x]))"
    r"|(?<![A-Za-z\d.$€£¥/])(?:0?[1-9]|1[0-2])/(?:[0-3]\d|9\d)(?!(?:[._]\d|[\d/%x]))"
    r"|(?<![A-Za-z\d.$€£¥/])(?:0?[1-9]|1[0-2])([-/.])(?:0?[1-9]|[12]\d|3[01])\2(?:19|20)?\d{2}(?!(?:[._]\d|[\d/\-%x]))"
    r"|(?<![A-Za-z\d.$€£¥/])(?:0?[1-9]|[12]\d|3[01])([-/.])(?:0?[1-9]|1[0-2])\3(?:19|20)?\d{2}(?!(?:[._]\d|[\d/\-%x]))"
    r"|(?<![A-Za-z\d.$€£¥/])(?:0?[1-9]|[12]\d|3[01])_(?:0?[1-9]|1[0-2])_(?:[0-3]\d|9\d)(?!(?:[._]\d|[\d/\-%x]))"
    r"|(?<![A-Za-z\d.$€£¥/])(?:[0-3]\d|9\d)_(?:0?[1-9]|1[0-2])_(?:0?[1-9]|[12]\d|3[01])(?!(?:[._]\d|[\d/\-%x]))"
    r"|\b(?:through|thru|to|until|ended|ending|as\s+of|as\s+at|at|on|by)\s+(?:(?:0?[1-9]|1[0-2])[/.\-](?:0?[1-9]|[12]\d|3[01])|(?:0?[1-9]|[12]\d|3[01])[/.\-](?:0?[1-9]|1[0-2]))(?!(?:[._]\d|[\d/%x]))"
    r"|(?<![\d.$€£¥/])(?:(?:0?[1-9]|1[0-2])[/.\-](?:2[89]|3[01])|(?:2[89]|3[01])[/.\-](?:0?[1-9]|1[0-2]))(?!(?:[._]\d|[\d/%x]))",
    re.IGNORECASE,
)
_FULL_YEAR_END_DATE_RE = re.compile(
    r"(?<![A-Za-z\d.$€£¥/])(?:"
    r"(?:19|20)\d{2}([-/._])12\1(?:31)"
    r"|31([-/.])12\2(?:19|20)\d{2}"
    r"|12([-/.])31\3(?:19|20)\d{2}"
    r"|(?:dec(?:ember|\.)?\s+31|31\s+dec(?:ember|\.)?),?\s*(?:19|20)\d{2}"
    r")(?!(?:[._]\d|[\d/\-%x]))",
    re.IGNORECASE,
)
_NON_DATE_ID_PREFIX_RE = re.compile(
    r"\b(store|warehouse|entity|unit|account|order|ticket|case|plant|branch|site|fund|deal|batch|lot|facility|code|id|item|sku|ref|no\.?"
    r"|rows?|sections?|pages?|lines?)"
    r"\s+(\d{1,8}(?:\s*[-–—]\s*\d{1,8})?)(?![A-Za-z0-9_/.:\-–—])",
    re.IGNORECASE,
)
_SPAN_RANGE_PREFIXES = frozenset({"row", "rows", "page", "pages", "line", "lines"})
_ID_SPAN_REAL_DATE_RE = re.compile(
    r"^(?:"
    r"(?:19|20)\d{2}[-/._](?:0?[1-9]|1[0-2])(?:[-/._](?:0?[1-9]|[12]\d|3[01]))?"
    r"|(?:0?[1-9]|1[0-2])[-/._](?:19|20)\d{2}"
    r"|(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])?"
    r"|(?:0?[1-9]|[12]\d|3[01])[-/.](?:0?[1-9]|1[0-2])[-/.](?:19|20)\d{2}"
    r"|(?:0?[1-9]|1[0-2])[-/.](?:0?[1-9]|[12]\d|3[01])[-/.](?:19|20)\d{2}"
    r")$"
)


def _strip_non_date_ids(txt: str) -> str:
    """H-2 (v18) + M-2 (v19): Strip ONLY pure-numeric record/row IDs (`Store 200115`, `Section 2409`, `rows 1-2`)
    when the ENTIRE token is numeric and NOT a date/period — NEVER touches `Period no. 9`, `Fund 9 M 2024`,
    `Rows 2024-09`, `Key figures 9M 2024`, `Table 1H24`, `Sheet 9M24`, `Fund 30.09.24`, or `Fund 09/2024`!"""

    def _repl(m: re.Match[str]) -> str:
        prefix = m.group(1).casefold().rstrip(".")
        num_span = m.group(2)
        if _ID_SPAN_REAL_DATE_RE.fullmatch(num_span):
            return m.group(0)
        if prefix == "no":
            before = txt[max(0, m.start() - 25) : m.start()]
            if re.search(
                r"\b(?:period|month|week|quarter|half|semester|trimester|tertial)\s*$", before, re.IGNORECASE
            ):
                return m.group(0)
        after = txt[m.end() : m.end() + 20]
        if re.match(
            r"\s+(?:[MQHW]\b|months?|mos?\.?|mths?\.?|mnths?\.?|quarters?|qtrs?\.?|weeks?|wks?\.?|periods?)",
            after,
            re.IGNORECASE,
        ):
            return m.group(0)
        if "-" in num_span or "–" in num_span or "—" in num_span:
            if prefix not in _SPAN_RANGE_PREFIXES:
                return m.group(0)
            return " "
        if re.fullmatch(r"(?:19|20)\d{2}", num_span) and re.match(r"\s+(?:0?[1-9]|1[0-2])\b", after):
            return m.group(0)
        return " "

    return _NON_DATE_ID_PREFIX_RE.sub(_repl, txt)


_PROJECT_MONTH_RE = re.compile(
    r"\bproject\s+(?:january|february|march|april|may|june|july|august|september|october|november|december)\b(?!\s+(?:\d{1,2}\b|(?:19|20)\d{2}\b))",
    re.IGNORECASE,
)
_HEADER_SHORT_DATE_RE = re.compile(
    r"(?<![A-Za-z\d.$€£¥/])(?:"
    r"(?:0[1-9]|[12]\d|3[01])[/.\-_](?:0[1-9]|1[0-2])"
    r"|(?:0[1-9]|1[0-2])[/.\-_](?:0[1-9]|[12]\d|3[01])"
    r"|(?:1[89]|2\d|3[0-5]|9\d)[_\-](?:0[1-9]|1[0-2])"
    r"|(?:0[1-9]|1[0-2])[_\-](?:1[89]|2\d|3[0-5]|9\d)"
    r"|(?:1[89]|2\d|3[0-5])(?:0[1-9]|1[0-2])"
    r"|(?:0[1-9]|1[0-2])(?:1[89]|2\d|3[0-5])"
    r")(?!(?:[._]\d|[\d/\-%xA-Za-z]))"
)
_YYMMDD_HEADER_RE = re.compile(
    r"(?<![A-Za-z\d.$€£¥/,])(?:[0-3]\d)(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])(?!(?:[._]\d|[\d,%x]))"
)
_DATE_HINT_RE = re.compile(r"(?:19|20)\d\d|[/\-]|[Qq][1-4]|[Hh][12]")
_FULL_YEAR_POS_RE = re.compile(
    r"\b(?:full[\s-]?year|fiscal[\s-]?year|calendar[\s-]?year|years?\s+(?:ended|ending|through|to)"
    r"|annual\s+(?:report|results?|filing|accounts|statement|period|summary|totals?|figures?)"
    r"|ltm|ttm|fye|trailing[\s-]+(?:twelve|12)"
    r"|(?:twelve|12)\s*(?:\(\s*12\s*\)\s*)?(?:months?|mos?\.?|mths?\.?|mnths?\.?)"
    r"|(?:fifty[\s-]?(?:two|three)|5[23])\s*(?:\(\s*5[23]\s*\)\s*)?(?:weeks?|wks?\.?)"
    r"|(?:365|366)\s*(?:\(\s*(?:365|366)\s*\)\s*)?days?"
    r"|fy\s*(?:19|20)?\d{2}|cy\s*(?:19|20)?\d{2})\b",
    re.IGNORECASE,
)
_FULL_YEAR_HAS_END_RE = re.compile(r"(?:ended|ending|through|to|ltm|ttm|fye)$", re.IGNORECASE)
_ANNUAL_END_TAIL_WITH_VERB_RE = re.compile(
    r"^(?:\s*\([^)]{0,30}\))?\s*(?:on\s+)?(?:the\s+)?(?:\d{1,2}(?:st|nd|rd|th)?\s+(?:of\s+)?)?$",
    re.IGNORECASE,
)
_ANNUAL_END_TAIL_NEED_VERB_RE = re.compile(
    r"^(?:\s*\([^)]{0,30}\))?\s*(?:period\s+)?(?:ended|ending|to|through|thru)(?:\s+on)?\s*(?:the\s+)?(?:\d{1,2}(?:st|nd|rd|th)?\s+(?:of\s+)?)?$",
    re.IGNORECASE,
)
_DURATION_UNIT_RE = re.compile(
    r"\b(months?|mos?\.?|mths?\.?|mnths?\.?|weeks?|wks?\.?|days?)\b", re.IGNORECASE
)
_ANNUAL_MONTHS_PREFIX_RE = re.compile(r"\b(?:twelve|12)\s*(?:\(\s*12\s*\)\s*)?$", re.IGNORECASE)
_ANNUAL_WEEKS_PREFIX_RE = re.compile(
    r"\b(?:fifty[\s-]?(?:two|three)|5[23])\s*(?:\(\s*5[23]\s*\)\s*)?$", re.IGNORECASE
)
_ANNUAL_DAYS_PREFIX_RE = re.compile(r"\b(?:365|366)\s*(?:\(\s*(?:365|366)\s*\)\s*)?$", re.IGNORECASE)
_PERIOD_ENDING_RE = re.compile(r"\bperiods?\s+(?:ended|ending|through|to)\b", re.IGNORECASE)
_MONTH_NAME_RE = re.compile(
    r"\b(?:january|february|march|april|june|july|august|september|october|november|december"
    r"|jan|feb|mar|apr|jun|jul|aug|sept?|oct|nov|dec)\b",
    re.IGNORECASE,
)
_CAP_MAY_HEADER_RE = re.compile(r"\bMay\b")
_CAP_MAY_PROSE_RE = re.compile(
    r"\bMay\b(?:\s+\d|\s*[-/–—]|\s+(?:to|through|results?|update|report|accounts|ended|ending|management))"
    r"|\b(?:to|through|thru|ended|ending|in|until)\s+May\b",
)
_PUB_DATE_SPAN_RE = re.compile(
    r"\b(?:published|filed|dated|issued|released|printed|approved|signed)\s+(?:on\s+|in\s+)?"
    r"(?:(?:january|february|march|april|may|june|july|august|september|october|november|december"
    r"|jan|feb|mar|apr|jun|jul|aug|sept?|oct|nov|dec)\.?\s+(?:\d{1,2}(?:,?\s*(?:19|20)\d{2})?|(?:19|20)\d{2})"
    r"|\d{1,2}\s+(?:january|february|march|april|may|june|july|august|september|october|november|december"
    r"|jan|feb|mar|apr|jun|jul|aug|sept?|oct|nov|dec)\.?(?:,?\s*(?:19|20)\d{2})?"
    r"|(?:19|20)\d{2}-\d{2}-\d{2})\b",
    re.IGNORECASE,
)
_BENIGN_TERMS_DAYS_RE = re.compile(
    r"\b(?:(?:payment|credit|billing|settlement|notice|grace|warranty|delivery|invoice)\s+terms?\b[^.;:\n]{0,40}?\b\d{1,3}\s*days?"
    r"|net\s+\d{1,3}\s*days?)\b",
    re.IGNORECASE,
)
_STANDALONE_QTR_FACT_RE = re.compile(
    r"^(?:In\s+)?Q[1-4]\s+(?:19|20)\d{2}\s+[A-Za-z][A-Za-z\s]{1,40}\s+"
    r"(?:was|were|is|are|totaled|totalled|reached|stood\s+at)\s+"
    r"[$€£¥]?\d[\d,.]*(?:\s*(?:%|bps|x|[kmbt]n?|million|billion))?\.?$",
    re.IGNORECASE,
)
_ASOF_YEAR_END_RE = re.compile(
    r"\b(?:as\s+of|as\s+at)\s+(?:(?:dec(?:ember|\.)?\s+31|31\s+dec(?:ember|\.)?)(?:,?\s*(?:19|20)\d{2})?"
    r"|(?:19|20)\d{2}(?:[-/._]?12[-/._]?31)"
    r"|12([-/.])31\1(?:19|20)?\d{2}|31([-/.])12\2(?:19|20)?\d{2})\b",
    re.IGNORECASE,
)
_MIXED_ALNUM_TOK_RE = re.compile(
    r"(?<![$€£¥\w])(?<!\d[.,])(?=[A-Za-z0-9]*[A-Za-z])(?=[A-Za-z0-9]*\d)[A-Za-z0-9]+\b"
)
_SAFE_ANNUAL_ALNUM_RE = re.compile(
    r"^(?:(?:fy|cy)(?:19|20)?\d{2}[aefbp]?|(?:19|20)\d{2}[aefbp]?|12m(?:(?:fy|cy)?(?:19|20)?\d{2}[aefbp]?)?"
    r"|5[23]w(?:(?:fy|cy)?(?:19|20)?\d{2})?|36[56]d|10k|20f|40f|8k|s[13]|co2|h2o|cet1|b2b|b2c|v\d+)$",
    re.IGNORECASE,
)
_SUBANNUAL_ALNUM_CODE_RE = re.compile(
    r"^(?:"
    r"(?:[1-9]|1[01])(?:m|mo|mos|mon|mons|mth|mths|mnth|mnths|month|months|mtd)(?:(?:fy|cy)?(?:19|20)?\d{2})?(?:pf|[aefbp])?"
    r"|[ltr](?:[1-9]|1[01])m(?:(?:fy|cy)?(?:19|20)?\d{2})?(?:pf|[aefbp])?"
    r"|(?:[1-9]|[1-4]\d|5[01])(?:w|wk|wks|week|weeks)(?:(?:fy|cy)?(?:19|20)?\d{2})?(?:pf|[aefbp])?"
    r"|(?:cw|kw|wks?|w)0?(?:[1-9]|[1-4]\d|5[01])(?:(?:fy|cy)?(?:19|20)?\d{2})?(?:pf|[aefbp])?"
    r"|(?:[1-9]\d?|[12]\d{2}|3[0-5]\d|36[0-4])(?:d|day|days)(?:(?:fy|cy)?(?:19|20)?\d{2})?(?:pf|[aefbp])?"
    r"|(?:f?q[1-4]|[1-4]q|qtr[1-4]|quarter[1-4]|f?h[12]|[12]h|[12]?hy[12]?|[1-3]t|t[1-3]|[12]s(?:(?:fy|cy)?(?:19|20)?\d{2})|s[12](?:(?:fy|cy)?(?:19|20)?\d{2})|(?:fy|cy)?ytd[a-z0-9]*|ytg[a-z0-9]*|qtd[a-z0-9]*|mtd[a-z0-9]*|ptd[a-z0-9]*)(?:(?:fy|cy)?(?:19|20)?\d{2})?(?:pf|[aefbp])?"
    r"|(?:(?:fy|cy)?(?:19|20)?\d{2})(?:f?q[1-4]|qtr[1-4]|f?h[12]|hy[12]?|t[1-3]|w0?(?:[1-9]|[1-4]\d|5[01])|m0?[1-9]|m1[01]|p0?[1-9]|p1[0-2]|ap0?[1-9]|ap1[0-2]|ytd|qtd|mtd|fytd|cytd)(?:pf|[aefbp])?"
    r"|(?:ap|fp|pd|per|p)0?(?:[1-9]|1[0-2])(?:(?:fy|cy)?(?:19|20)?\d{2})?(?:pf|[aefbp])?"
    r"|(?:m0?[1-9]|m1[01])(?:(?:fy|cy)?(?:19|20)?\d{2})?(?:pf|[aefbp])?"
    r"|(?:jan|feb|mar|apr|may|jun|jul|aug|sept?|oct|nov|dec)(?:(?:19|20)?\d{2})(?:pf|[aefbp])?"
    r")$",
    re.IGNORECASE,
)
_DATE_RANGE_BEFORE_RE = re.compile(r"\b(?:through|thru|to|until)\s*$|[-–—]\s*$", re.IGNORECASE)
_INLINE_ANNUAL_CUE_RE = re.compile(
    r"\b(?:annual|annually|yearly|ltm|fy|full[\s-]?year|trailing[\s-]+twelve)\b", re.IGNORECASE
)
_INLINE_SERIES_NOUN_RE = re.compile(
    r"\b(?:loan|series|tranche|class|tier|grade|note|bond|share|stock)\s+([a-z0-9]{1,3})\b", re.IGNORECASE
)
_NON_SERIES_FOLLOWERS = _INLINE_GRAMMAR_WORDS | frozenset(
    {
        "not",
        "due",
        "per",
        "to",
        "at",
        "be",
        "all",
        "new",
        "old",
        "net",
        "has",
        "had",
        "was",
        "is",
        "are",
        "for",
    }
)
_CALC_NUMERIC_TYPES = frozenset({"number", "percent", "bps", "multiple", "currency"})
_CALC_UNIT_PAREN_RE = re.compile(
    r"\s*\(\s*(?:[$€£¥%x]+|[$€£¥]?\s*(?:k|m|mm|mn|b|bn|000s?|millions?|billions?|thousands?)"
    r"|usd|eur|gbp|bps|pts?|pct|ratio|years?|yrs?|months?|mos?|days?|units?|count)\s*\)\s*$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class CalculatorIdentity:
    """One deterministic binary identity ``target = lhs op rhs`` compiled from a governed Calculator document.

    Replaces any hardcoded domain allowlist so Stage-1 Strategy A works for arbitrary tenant/domain formulas
    (credit, SaaS, real estate, operations, healthcare, etc.) strictly under Calculator Library governance.
    """

    calc_id: str
    output_name: str
    op: Literal["+", "-", "*", "/"]
    target_tokens: frozenset[frozenset[str]]
    lhs_tokens: frozenset[frozenset[str]]
    rhs_tokens: frozenset[frozenset[str]]
    lhs_kind: str = ""
    rhs_kind: str = ""
    output_kind: str = ""
    require_annual: bool = False
    guard: Literal["", "rhs_gt_0", "rhs_ne_0"] = ""
    label_ids: tuple[int, ...] = ()
    calc_db_id: str = ""


def _calc_label_token_sets(name: str, label: str) -> frozenset[frozenset[str]]:
    """Build exact closed non-grammar token sets from a calculator symbol's `name` and `label`.

    M3: NEVER strips semantic qualifiers in parentheses like ``Debt (net of cash)``; ONLY strips trailing pure
    unit/scale hints such as ``Revenue ($M)`` or ``Cap Rate (%)``.
    """
    candidates: list[str] = []
    if name:
        candidates.append(name.replace("_", " "))
    if label:
        candidates.append(label)
        stripped_unit = _CALC_UNIT_PAREN_RE.sub("", label).strip()
        if stripped_unit and stripped_unit != label:
            candidates.append(stripped_unit)
    out: set[frozenset[str]] = set()
    for text in candidates:
        toks = frozenset(
            m.group(0).casefold()
            for m in re.finditer(r"[^\W_]+", text)
            if m.group(0).casefold() not in _INLINE_GRAMMAR_WORDS
        )
        if toks:
            out.add(toks)
    return frozenset(out)


def _figure_matches_calc_kind(fig: Figure, calc_kind: str) -> bool:
    if not calc_kind:
        return True
    if calc_kind == "percent":
        return fig.kind == "percent"
    if calc_kind == "bps":
        return fig.kind == "bps"
    if calc_kind == "multiple":
        return fig.kind == "multiple"
    if calc_kind == "currency":
        return fig.kind == "amount" and bool(fig.currency)
    if calc_kind == "number":
        return fig.kind == "amount" and not fig.currency
    return False


def _is_zero_num_ast(node: Any) -> bool:
    return isinstance(node, tuple) and len(node) >= 2 and node[0] == "num" and node[1] == 0.0


def _unwrap_zero_div_guard(ast_node: Any) -> tuple[Any, Literal["", "rhs_gt_0", "rhs_ne_0"]]:
    """M2: Unwrap ONLY an explicit denominator zero-guard ``if(denom > 0, a / b, 0)`` or ``if(denom != 0, a / b, 0)``
    where the guarded variable matches the division's RHS operand and the fallback is literal ``0``."""
    if not (
        isinstance(ast_node, tuple)
        and len(ast_node) == 3
        and ast_node[0] == "call"
        and ast_node[1] == "if"
        and isinstance(ast_node[2], tuple)
        and len(ast_node[2]) == 3
        and _is_zero_num_ast(ast_node[2][2])
    ):
        return ast_node, ""
    cond, true_br, _false_br = ast_node[2]
    if not (
        isinstance(true_br, tuple)
        and len(true_br) == 4
        and true_br[0] == "op"
        and true_br[1] == "/"
        and isinstance(true_br[2], tuple)
        and true_br[2][0] == "name"
        and isinstance(true_br[3], tuple)
        and true_br[3][0] == "name"
    ):
        return ast_node, ""
    denom_name = true_br[3][1]
    if not (isinstance(cond, tuple) and len(cond) == 4 and cond[0] == "op"):
        return ast_node, ""
    cop, cl, cr = cond[1], cond[2], cond[3]
    is_denom_l = isinstance(cl, tuple) and cl == ("name", denom_name)
    is_denom_r = isinstance(cr, tuple) and cr == ("name", denom_name)
    if (cop == ">" and is_denom_l and _is_zero_num_ast(cr)) or (
        cop == "<" and _is_zero_num_ast(cl) and is_denom_r
    ):
        return true_br, "rhs_gt_0"
    if cop == "!=" and ((is_denom_l and _is_zero_num_ast(cr)) or (_is_zero_num_ast(cl) and is_denom_r)):
        return true_br, "rhs_ne_0"
    return ast_node, ""


def identities_from_calculator(
    doc: dict[str, Any],
    *,
    calc_id: str = "",
    calc_db_id: str = "",
    label_ids: Sequence[int] = (),
) -> list[CalculatorIdentity]:
    """Compile binary ``target = lhs op rhs`` identities from a Calculator document using ``scenario_lang.parse``."""
    from session_svc.calculators import formula_language as lang

    if not isinstance(doc, dict):
        return []
    raw_inputs = doc.get("inputs")
    raw_formulas = doc.get("formulas")
    inputs_list = raw_inputs if isinstance(raw_inputs, list) else []
    formulas_list = [f for f in raw_formulas if isinstance(f, dict)] if isinstance(raw_formulas, list) else []

    sym_tokens: dict[str, frozenset[frozenset[str]]] = {}
    sym_kind: dict[str, str] = {}
    sym_annual: dict[str, bool] = {}
    sym_subannual: dict[str, bool] = {}

    for item in inputs_list:
        if not isinstance(item, dict):
            continue
        nm = str(item.get("name") or "").strip()
        tp = str(item.get("type") or "number").strip().lower()
        if not nm or tp not in _CALC_NUMERIC_TYPES:
            continue
        lbl = str(item.get("label") or "").strip()
        note = str(item.get("note") or "").strip()
        tsets = _calc_label_token_sets(nm, lbl)
        if tsets:
            sym_tokens[nm] = tsets
            sym_kind[nm] = tp
            meta_txt = f"{nm.replace('_', ' ')} {lbl} {note}"
            sym_annual[nm] = bool(_INLINE_ANNUAL_CUE_RE.search(meta_txt))
            sym_subannual[nm] = bool(_INLINE_SUBANNUAL_WORD_RE.search(meta_txt))

    for item in formulas_list:
        nm = str(item.get("name") or "").strip()
        fmt = str(item.get("format") or "").strip().lower()
        if not nm or (fmt and fmt not in _CALC_NUMERIC_TYPES):
            continue
        lbl = str(item.get("label") or "").strip()
        note = str(item.get("note") or "").strip()
        tsets = _calc_label_token_sets(nm, lbl)
        if tsets:
            sym_tokens[nm] = tsets
            sym_kind[nm] = fmt
            meta_txt = f"{nm.replace('_', ' ')} {lbl} {note}"
            sym_annual[nm] = bool(_INLINE_ANNUAL_CUE_RE.search(meta_txt))
            sym_subannual[nm] = bool(_INLINE_SUBANNUAL_WORD_RE.search(meta_txt))

    out: list[CalculatorIdentity] = []
    cid = calc_id or str(doc.get("title") or "calculator")
    norm_labels = tuple(sorted({int(x) for x in label_ids}))
    doc_subannual = bool(_INLINE_SUBANNUAL_WORD_RE.search(str(doc.get("title") or "")))
    for item in formulas_list:
        nm = str(item.get("name") or "").strip()
        raw_expr = str(item.get("formula") or "").strip()
        if not nm or not raw_expr or nm not in sym_tokens:
            continue
        try:
            ast_node = lang.parse(raw_expr)
        except (lang.FormulaError, ValueError, TypeError):
            continue
        ast_node, guard = _unwrap_zero_div_guard(ast_node)
        if (
            isinstance(ast_node, tuple)
            and len(ast_node) == 4
            and ast_node[0] == "op"
            and ast_node[1] in ("+", "-", "*", "/")
            and isinstance(ast_node[2], tuple)
            and ast_node[2][0] == "name"
            and isinstance(ast_node[3], tuple)
            and ast_node[3][0] == "name"
        ):
            op = ast_node[1]
            a_nm, b_nm = str(ast_node[2][1]), str(ast_node[3][1])
            if a_nm == b_nm or a_nm not in sym_tokens or b_nm not in sym_tokens:
                continue
            explicit_sub = (
                doc_subannual
                or sym_subannual.get(nm, False)
                or sym_subannual.get(a_nm, False)
                or sym_subannual.get(b_nm, False)
            )
            req_annual = (
                sym_annual.get(a_nm, False)
                or sym_annual.get(b_nm, False)
                or (op == "/" and sym_kind.get(nm, "") == "multiple" and not explicit_sub)
            )
            out.append(
                CalculatorIdentity(
                    calc_id=cid,
                    output_name=nm,
                    op=op,
                    target_tokens=sym_tokens[nm],
                    lhs_tokens=sym_tokens[a_nm],
                    rhs_tokens=sym_tokens[b_nm],
                    lhs_kind=sym_kind.get(a_nm, ""),
                    rhs_kind=sym_kind.get(b_nm, ""),
                    output_kind=sym_kind.get(nm, ""),
                    require_annual=req_annual,
                    guard=guard,
                    label_ids=norm_labels,
                    calc_db_id=calc_db_id,
                )
            )
    return out


def _inline_change_stems() -> frozenset[str]:
    global _INLINE_CHANGE_STEMS_CACHE
    if _INLINE_CHANGE_STEMS_CACHE is None:
        _INLINE_CHANGE_STEMS_CACHE = frozenset(_stem(w) for w in _INLINE_CHANGE_WORDS)
    return _INLINE_CHANGE_STEMS_CACHE


_INLINE_BINOP_RE = re.compile(r"^\s*([+\-−*/×])\s*$")
_INLINE_BEFORE_PAREN_RE = re.compile(r"^\s*\(\s*$")
_INLINE_EQ_AFTER_RE = re.compile(r"^\s*\)?\s*[=≈]\s*$")
_INLINE_EQ_BEFORE_RE = re.compile(r"^\s*[=≈]\s*\(?\s*$")


def _date_granularity(d: DateMention) -> str | None:
    if d.year is None or d.either_order:
        return None
    if d.day is not None:
        return "day"
    if d.month is not None:
        return "month"
    if d.quarter is not None:
        return "quarter"
    if d.half is not None:
        return "half"
    return "year"


def _date_interval(d: DateMention) -> tuple[tuple[int, int, int], tuple[int, int, int]] | None:
    """Return a strict inclusive ``(start_ymd, end_ymd)`` interval for chronological comparison, or ``None`` if ambiguous."""
    if d.year is None or d.either_order:
        return None
    y = d.year
    if d.month is not None:
        if d.day is not None:
            return ((y, d.month, d.day), (y, d.month, d.day))
        return ((y, d.month, 1), (y, d.month, 31))
    if d.quarter is not None:
        return ((y, 3 * d.quarter - 2, 1), (y, 3 * d.quarter, 31))
    if d.half is not None:
        return ((y, 1, 1), (y, 6, 30)) if d.half == 1 else ((y, 7, 1), (y, 12, 31))
    return ((y, 1, 1), (y, 12, 31))


def _same_date(d1: DateMention, d2: DateMention) -> bool:
    iv1, iv2 = _date_interval(d1), _date_interval(d2)
    return iv1 is not None and iv1 == iv2 and _date_granularity(d1) == _date_granularity(d2)


def _are_consecutive_periods(d_earlier: DateMention, d_later: DateMention) -> bool:
    """True when ``d_earlier`` and ``d_later`` are immediately consecutive periods of identical granularity."""
    gran = _date_granularity(d_earlier)
    if gran is None or gran != _date_granularity(d_later) or d_earlier.year is None or d_later.year is None:
        return False
    if gran == "year":
        return d_later.year - d_earlier.year == 1
    if gran == "half" and d_earlier.half is not None and d_later.half is not None:
        return (d_later.year * 2 + d_later.half) - (d_earlier.year * 2 + d_earlier.half) == 1
    if gran == "quarter" and d_earlier.quarter is not None and d_later.quarter is not None:
        return (d_later.year * 4 + d_later.quarter) - (d_earlier.year * 4 + d_earlier.quarter) == 1
    if gran == "month" and d_earlier.month is not None and d_later.month is not None:
        return (d_later.year * 12 + d_later.month) - (d_earlier.year * 12 + d_earlier.month) == 1
    return False


def _has_positive_annual_before(txt: str, pos: int) -> bool:
    """H-3: Require the month/date to follow `ended`, `ending`, `to`, or `through` directly after the full-year
    phrase (blocking `FY2024 September results` and `Full-year and September results`)."""
    before = txt[max(0, pos - 60) : pos]
    if _DATE_RANGE_BEFORE_RE.search(before):
        return False
    fy_matches = list(_FULL_YEAR_POS_RE.finditer(before))
    if not fy_matches:
        return False
    last_m = fy_matches[-1]
    tail_after_fy = before[last_m.end() :]
    if _FULL_YEAR_HAS_END_RE.search(last_m.group(0)):
        return bool(_ANNUAL_END_TAIL_WITH_VERB_RE.fullmatch(tail_after_fy))
    return bool(_ANNUAL_END_TAIL_NEED_VERB_RE.fullmatch(tail_after_fy))


def _text_has_non_annual_period(txt: str, *, is_scope_header: bool = False) -> bool:
    """H-2 + H-3 + L-2 + Low 5 (inverted positive-annual check): Reject ANY sub-annual marker, non-full-year
    duration, unqualified `period ended/ending`, multilingual sub-annual period/month, fractional year (`¾ year`),
    sub-annual numeric/short/compact date (`30-09`, `30.09`, `PnL_24_09`, `PnL_2409`, `15/09`, `2024 09 30`), or
    non-annual period code (`9M24A`, `3Q24A`, `1H24PF`, `FY24H1A`, `KW39`, `2024W39`, `3T24`), while allowing
    exact Dec-31 full-year-end dates (`2024-12-31`, `31/12/2024`), `Project March`, and IDs (`Store 200115`)."""
    if not txt:
        return False
    base_txt = _CORP_MONTH_FIRM_RE.sub(
        " ", _CORP_3M_RE.sub(" ", _PROJECT_MONTH_RE.sub(" ", _strip_non_date_ids(txt)))
    )
    base_txt = _FULL_YEAR_END_DATE_RE.sub(
        lambda m: (
            m.group(0) if _DATE_RANGE_BEFORE_RE.search(base_txt[max(0, m.start() - 25) : m.start()]) else " "
        ),
        base_txt,
    )
    raw_cleaned = (
        _ASOF_YEAR_END_RE.sub(" ", base_txt)
        if is_scope_header
        else _BENIGN_TERMS_DAYS_RE.sub(" ", _ASOF_YEAR_END_RE.sub(" ", _PUB_DATE_SPAN_RE.sub(" ", base_txt)))
    )
    for m in _NUMERIC_SUBANNUAL_DATE_RE.finditer(raw_cleaned):
        if not _has_positive_annual_before(raw_cleaned, m.start()):
            return True
    if is_scope_header:
        for m in _HEADER_SHORT_DATE_RE.finditer(raw_cleaned):
            if not _has_positive_annual_before(raw_cleaned, m.start()):
                return True
    if is_scope_header:
        raw_cleaned = re.sub(
            r"(?i)\.(?:xlsx|xlsm|xlsb|xls|csv|tsv|pdf|docx|pptx|md|txt|ods|odt|odp)\b", " ", raw_cleaned
        )
        raw_cleaned = re.sub(r"((?:19|20)\d{2}|[A-Za-z]+\d{1,4}|[A-Za-z]{2,})[.,]", r"\1 ", raw_cleaned)
    cleaned = raw_cleaned.replace("_", " ")
    if (
        _INLINE_SUBANNUAL_WORD_RE.search(cleaned)
        or _ROMAN_QTR_RE.search(cleaned)
        or _FRACTIONAL_YEAR_RE.search(cleaned)
        or _FOREIGN_MONTH_RE.search(cleaned)
    ):
        return True
    if is_scope_header and _YYMMDD_HEADER_RE.search(cleaned):
        return True
    spaced_m_re = _SPACED_SUBANNUAL_M_HEADER_RE if is_scope_header else _SPACED_SUBANNUAL_M_PROSE_RE
    if spaced_m_re.search(cleaned):
        return True
    for m in _DURATION_UNIT_RE.finditer(cleaned):
        unit = m.group(1).casefold()
        before = cleaned[max(0, m.start() - 45) : m.start()]
        if unit.startswith(("month", "mo", "mth", "mnth")):
            if not _ANNUAL_MONTHS_PREFIX_RE.search(before):
                return True
        elif unit.startswith(("week", "wk")):
            if not _ANNUAL_WEEKS_PREFIX_RE.search(before):
                return True
        elif unit.startswith("day") and not _ANNUAL_DAYS_PREFIX_RE.search(before):
            return True
    for m in _PERIOD_ENDING_RE.finditer(cleaned):
        if not _has_positive_annual_before(cleaned, m.start()):
            return True
    for m in _MONTH_NAME_RE.finditer(cleaned):
        if not _has_positive_annual_before(cleaned, m.start()):
            return True
    for m in _GLUED_MONTH_DATE_RE.finditer(cleaned):
        if not _has_positive_annual_before(cleaned, m.start()):
            return True
    for m in _SPLIT_12M_RE.finditer(cleaned):
        a_s = m.group(1) or m.group(3)
        b_s = m.group(2) or m.group(4)
        if a_s and b_s and int(a_s) + int(b_s) == 12:
            return True
    may_re = _CAP_MAY_HEADER_RE if is_scope_header else _CAP_MAY_PROSE_RE
    for m in may_re.finditer(cleaned):
        if not _has_positive_annual_before(cleaned, m.start()):
            return True
    for m in _NUMERIC_SUBANNUAL_DATE_RE.finditer(cleaned):
        if not _has_positive_annual_before(cleaned, m.start()):
            return True
    if is_scope_header:
        for m in _HEADER_SHORT_DATE_RE.finditer(cleaned):
            if not _has_positive_annual_before(cleaned, m.start()):
                return True
    if _DATE_HINT_RE.search(cleaned):
        for dm in dates_in(cleaned):
            if dm.quarter is not None or dm.half is not None:
                return True
            if (dm.month is not None or dm.day is not None) and not _has_positive_annual_before(
                cleaned, dm.start
            ):
                return True
    for m in _MIXED_ALNUM_TOK_RE.finditer(cleaned):
        tok = m.group(0)
        if not _SAFE_ANNUAL_ALNUM_RE.fullmatch(tok) and _SUBANNUAL_ALNUM_CODE_RE.fullmatch(tok):
            return True
    return False


def _meta_has_subannual_cue(meta: _HitMeta) -> bool:
    """H-1 + H-2 + M-1 + M-5: Use the cached whole-passage + sheet-wide scan (`title`, base `sheet`, `extra_header`,
    ALL lines of `source.text`, AND sibling chunks of the same sheet) so NO period note is ever missed."""
    if meta.passage_has_subannual:
        return True
    for txt in (
        meta.title,
        _base_sheet_name(meta.sheet),
        *meta.heading_path,
        *meta.table_captions,
        meta.table_corner,
        meta.col_name,
        meta.row_label,
        *(cv for _, cv in meta.non_metric_cells),
        *meta.table_col_subheaders,
        *meta.table_sec_banners,
    ):
        if txt and _text_has_non_annual_period(txt, is_scope_header=True):
            return True
    for txt in (meta.near, meta.hit_sentence):
        if txt and _text_has_non_annual_period(txt, is_scope_header=False):
            return True
    return False


def _same_period_or_undated(
    subj1: _ClaimSubject,
    meta1: _HitMeta,
    subj2: _ClaimSubject,
    meta2: _HitMeta,
    target_subj: _ClaimSubject,
    *,
    require_annual_if_dated: bool = False,
) -> bool:
    """Require both claim dates AND evidence source dates (plus all scope layers) to be undated or share the exact
    same single period. When ``require_annual_if_dated`` is True or claim dates are annual, sub-annual dates OR
    sub-annual period wording anywhere in the claim or source scope path are rejected (H-2, H-3, M-3, M-B)."""
    d1, d2, dt = subj1.own_dates, subj2.own_dates, target_subj.own_dates
    hd1 = (
        tuple(dates_in(meta1.heading))
        if meta1.heading
        else (tuple(dates_in(meta1.title)) if meta1.title else ())
    )
    hd2 = (
        tuple(dates_in(meta2.heading))
        if meta2.heading
        else (tuple(dates_in(meta2.title)) if meta2.title else ())
    )
    sd1 = meta1.src_dates if meta1.src_dates else hd1
    sd2 = meta2.src_dates if meta2.src_dates else hd2
    eff1 = d1 if d1 else sd1
    eff2 = d2 if d2 else sd2
    claim_is_annual = any(_date_granularity(dm) == "year" for dm in (*d1, *d2, *dt))
    if require_annual_if_dated or claim_is_annual:
        for dm in (*d1, *d2, *dt, *sd1, *sd2):
            if dm.quarter is not None or dm.half is not None or dm.month is not None or dm.day is not None:
                return False
        for txt in (subj1.near, subj2.near, target_subj.near):
            if txt and _text_has_non_annual_period(txt):
                return False
        if _meta_has_subannual_cue(meta1) or _meta_has_subannual_cue(meta2):
            return False
    if d1 or d2:
        if len(d1) != 1 or len(d2) != 1 or not _same_date(d1[0], d2[0]):
            return False
        if dt and not (len(dt) == 1 and _same_date(dt[0], d1[0])):
            return False
    elif dt:
        return False
    if sd1 or sd2:
        if not eff1 or not eff2:
            return False
        if len(eff1) != 1 or len(eff2) != 1 or not _same_date(eff1[0], eff2[0]):
            return False
        if d1 and not any(_same_date(d1[0], s) for s in sd1):
            return False
        if d2 and not any(_same_date(d2[0], s) for s in sd2):
            return False
    return True


def _source_date_matches_claim(meta: _HitMeta, claim_date: DateMention) -> bool:
    """H-2 / H-B / M-2 / M4: Require exact interval & granularity match on source/heading/title dates AND reject
    sub-annual wording anywhere in the passage on annual claims."""
    if _date_granularity(claim_date) == "year" and _meta_has_subannual_cue(meta):
        return False
    sd = (
        meta.src_dates
        if meta.src_dates
        else (
            tuple(dates_in(meta.heading))
            if meta.heading
            else (tuple(dates_in(meta.title)) if meta.title else ())
        )
    )
    if not sd:
        return True
    return len(sd) == 1 and _same_date(sd[0], claim_date)


_GENERIC_DOC_TITLE_WORDS = frozenset(
    {
        "annual",
        "quarterly",
        "financial",
        "report",
        "reports",
        "statement",
        "statements",
        "result",
        "results",
        "filing",
        "filings",
        "summary",
        "overview",
        "data",
        "table",
        "document",
        "memo",
        "memorandum",
        "presentation",
        "update",
        "review",
        "release",
        "earnings",
        "10",
        "k",
        "q",
        "10k",
        "10q",
        "pack",
        "deck",
        "model",
        "sheet",
        "workbook",
        "account",
        "accounts",
        "credit",
        "term",
        "balance",
        "management",
        "income",
        "cash",
        "flow",
        "p",
        "l",
    }
)
_PROSE_SCOPE_IGNORE = _INLINE_GRAMMAR_WORDS | frozenset(
    {
        "totaled",
        "totalled",
        "stood",
        "standing",
        "reached",
        "remained",
        "reported",
        "recorded",
        "posted",
        "held",
        "carried",
        "amounted",
        "came",
        "equaled",
        "equalled",
        "equals",
        "at",
        "to",
        "from",
        "about",
        "approx",
        "approximately",
        "around",
        "its",
        "also",
        "then",
    }
)
_SCOPE_NUM_MARKER_RE = re.compile(
    r"\b(fund|store|tranche|series|class|tier|facility|loan|pool|portfolio|property|asset|site|plant|branch|"
    r"unit|division|segment|group|entity|account|sub|subsidiary)\s+([a-z0-9][a-z0-9.-]*)\b",
    re.IGNORECASE,
)
_SCOPE_ROLE_SUBJECT_RE = re.compile(
    r"\b(borrower|issuer|obligor|guarantor|company|entity|client|customer|tenant|subsidiary|sponsor|parent|"
    r"segment|division|group|arm|region|geography)\s*[:\-–—]?\s*([a-z][a-z0-9&-]{1,30}(?:\s+[a-z][a-z0-9&-]{1,20})?)",
    re.IGNORECASE,
)
_SCOPE_QUAL_MARKER_RE = re.compile(
    r"\b(restricted|unrestricted|consolidated|standalone|unconsolidated|pro[\s-]?forma|discontinued|continuing)\b",
    re.IGNORECASE,
)


def _extract_passage_scope_fp(text: str) -> frozenset[str]:
    """M-2: Extract generic entity/fund/tranche/group/role scope markers (including lowercase `borrower acme`,
    `Fund 1`, `restricted`/`unrestricted`) so distinct docs with different subjects never combine."""
    out: set[str] = set()
    for m in _SCOPE_NUM_MARKER_RE.finditer(text):
        noun, val = m.group(1).casefold(), m.group(2).casefold()
        if val not in _INLINE_GRAMMAR_WORDS and val not in (
            "was",
            "were",
            "is",
            "are",
            "of",
            "in",
            "for",
            "at",
        ):
            out.add(f"num:{noun}:{val}")
    for m in _SCOPE_ROLE_SUBJECT_RE.finditer(text):
        role = m.group(1).casefold()
        subj = " ".join(w.casefold() for w in m.group(2).split() if w.casefold() not in _PROSE_SCOPE_IGNORE)
        if subj:
            out.add(f"role:{role}:{subj}")
    for m in _SCOPE_QUAL_MARKER_RE.finditer(text):
        out.add("qual:" + re.sub(r"[\s-]+", "_", m.group(1).casefold()))
    return frozenset(out)


_SAME_SENT_SPLIT_RE = re.compile(
    r"\s*(?:,\s*(?:and|while|whereas|but)\b|\b(?:and|while|whereas|but)\b|,)\s*", re.IGNORECASE
)
_CONTRAST_CONJ_RE = re.compile(r"\b(?:while|whereas|but)\b", re.IGNORECASE)
_PURE_UNIT_CAPTION_RE = re.compile(
    r"^\s*\(?\s*(?:amounts?|figures?|values?|dollars?)?\s*(?:in\s+)?(?:[$€£¥]|usd|eur|gbp)?\s*"
    r"(?:in\s+)?(?:thousands?|millions?|billions?|trillions?|'?000s?|mm|mn|bn|tn|%)\s*\)?\s*$",
    re.IGNORECASE,
)


def _has_metric_figure(txt: str) -> bool:
    """True when ``txt`` contains a reported metric figure (currency, unit, decimal, or >= 1,000) rather than a
    small plain scope ordinal like ``Fund 1``, ``Store 12``, or ``Tranche 2``."""
    cleaned = _strip_dates_only(txt)
    return any(
        f.has_unit
        or f.has_currency
        or f.kind != "amount"
        or f.step < 1
        or abs(f.value) >= 1000
        or "," in f.raw
        for f in figures_in(cleaned)
    )


def _strip_dates_only(txt: str, *, erase_fig_raw: str = "") -> str:
    """Erase ONLY date mentions (and optionally one matched figure token) — KEEPING non-year numbers like
    `Fund 1` vs `Fund 2`, `Store 12` vs `Store 14`, `Tranche 1` vs `Tranche 2` (H-1)."""
    spans: list[tuple[int, int]] = [(dm.start, dm.end) for dm in dates_in(txt)]
    if erase_fig_raw:
        for fg in figures_in(txt):
            if fg.raw == erase_fig_raw:
                spans.append((fg.start, fg.end))
    if not spans:
        return txt
    spans.sort()
    merged: list[list[int]] = []
    for s, e in spans:
        if merged and s <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])
    parts: list[str] = []
    cur = 0
    for s, e in merged:
        parts.append(txt[cur:s])
        parts.append(" ")
        cur = e
    parts.append(txt[cur:])
    return "".join(parts)


def _norm_scope_tokens(txt: str, *, erase_fig_raw: str = "") -> frozenset[str]:
    """H-1: Stemmed scope tokens with dates stripped and non-year numbers PRESERVED (`Fund 1` != `Fund 2`,
    `Store 12` != `Store 14`, `Tranche 1` != `Tranche 2`)."""
    cleaned = _strip_dates_only(txt, erase_fig_raw=erase_fig_raw)
    out: set[str] = set()
    for m in re.finditer(r"[^\W_]+", cleaned):
        low = m.group(0).casefold()
        if low in _INLINE_GRAMMAR_WORDS:
            continue
        out.add(_stem(low) if low.isalpha() and len(low) >= 4 else low)
    return frozenset(out)


def _norm_source_tokens(txt: str) -> frozenset[str]:
    return _norm_scope_tokens(txt)


def _source_entities_or_segments(txt: str, *, ignore_tokens: frozenset[str] = frozenset()) -> frozenset[str]:
    cleaned = _strip_dates_only(txt)
    ents = names_in(cleaned, sure=False) | owners_in(cleaned)
    geo = {
        m.group(0).casefold()
        for m in re.finditer(r"\b(?:us|usa|eu|uk|emea|apac|latam)\b", cleaned, re.IGNORECASE)
    }
    ignore = (
        _INLINE_GRAMMAR_WORDS
        | ignore_tokens
        | frozenset({"usd", "eur", "gbp", "fy", "ltm", "ytd", "m", "b", "k"})
    )
    return frozenset(e for e in (ents | geo) if e not in ignore)


def _substantive_caption_tokens(captions: tuple[str, ...]) -> tuple[frozenset[str], ...]:
    out: list[frozenset[str]] = []
    for cap in captions:
        if not cap or _PURE_UNIT_CAPTION_RE.match(cap):
            continue
        toks = _norm_scope_tokens(cap)
        if toks:
            out.append(toks)
    return tuple(out)


def _prose_hits_adjacent_same_scope(text: str, start1: int, end1: int, start2: int, end2: int) -> bool:
    """H2 (fail-closed): In prose within a single passage, allow inline arithmetic ONLY when both figures sit in
    the same sentence OR in immediately adjacent sentences/lines of the same paragraph (zero blank lines, zero
    intervening headings/titles/sections, zero intervening sentences)."""
    if start1 < 0 or start2 < 0 or not text:
        return False
    if start1 > start2:
        start1, end1, start2, end2 = start2, end2, start1, end1
    if end1 > start2:
        return True
    gap = text[end1:start2]
    if re.search(r"\n[ \t]*\n", gap):
        return False
    if "\n" not in gap:
        line_hi = text.find("\n", end1)
        line_hi = len(text) if line_hi < 0 else line_hi
        stop1 = _SENT_STOP_RE.search(text, end1, min(start2, line_hi))
        if stop1 is None:
            return True
        return _SENT_BREAK_RE.search(text, stop1.end(), start2) is None
    if gap.count("\n") > 1:
        return False
    nl_pos = text.index("\n", end1, start2)
    stop1 = _SENT_STOP_RE.search(text, end1, nl_pos)
    if stop1 is not None and text[stop1.end() : nl_pos].strip():
        return False
    return _SENT_BREAK_RE.search(text, nl_pos + 1, start2) is None


def _prose_clause_residual(
    txt: str,
    *,
    erase_fig_raw: str,
    metric_allow: frozenset[str],
    strip_dates: bool = False,
) -> frozenset[str]:
    """M-1: Residual scope tokens of a full prose clause/sentence (preserving pre-comma/pre-colon lead-ins,
    store/fund numbers, and unmatched month names like `March` vs `June`!)."""
    cleaned = _strip_dates_only(txt, erase_fig_raw=erase_fig_raw) if strip_dates else txt
    if not strip_dates and erase_fig_raw:
        spans = [(fg.start, fg.end) for fg in figures_in(cleaned) if fg.raw == erase_fig_raw]
        if spans:
            parts: list[str] = []
            cur = 0
            for s, e in spans:
                parts.append(cleaned[cur:s])
                parts.append(" ")
                cur = e
            parts.append(cleaned[cur:])
            cleaned = "".join(parts)
    allow_stems = frozenset(_stem(w) if w.isalpha() and len(w) >= 4 else w for w in metric_allow)
    out: set[str] = set()
    for m in re.finditer(r"[^\W_]+", cleaned):
        low = m.group(0).casefold()
        if low in _PROSE_SCOPE_IGNORE or low in metric_allow:
            continue
        st = _stem(low) if low.isalpha() and len(low) >= 4 else low
        if st in allow_stems:
            continue
        out.add(st)
    return frozenset(out)


_PROSE_CLAUSE_BOUND_RE = re.compile(
    r"(?:;\s*(?:and|while|whereas|but)?\b|,\s*(?:and|while|whereas|but)\b|[;,]|(?:\b(?:and|while|whereas|but)\b))",
    re.IGNORECASE,
)
_DURATION_PHRASE_RE = re.compile(
    r"\b\d+(?:\.\d+)?\s*(?:months?|mos?\.?|mths?\.?|weeks?|wks?\.?|days?|quarters?|qtrs?|years?|yrs?)\b",
    re.IGNORECASE,
)


def _prose_own_scope_clause(
    text: str,
    hit_start: int,
    hit_end: int,
    sent_lo: int,
    sent_hi: int,
    *,
    extra_spans: tuple[tuple[int, int], ...] = (),
) -> tuple[str, int, int]:
    """M-1: Extract the hit's own clause INCLUDING any figure-free scope lead-in (`For the retail arm,`,
    `In retail,`, `Store 1042:`, `at unrestricted subsidiaries,`) and post-figure qualifier (`in March`),
    stopping at the delimiter separating any OTHER metric figure (or the sibling hit span) in the same sentence."""
    other_figs: list[tuple[int, int]] = [
        (sent_lo + f.start, sent_lo + f.end)
        for f in figures_in(text[sent_lo:sent_hi])
        if (sent_lo + f.start, sent_lo + f.end) != (hit_start, hit_end)
        and (f.has_unit or f.has_currency or f.kind != "amount" or f.step < 1)
    ]
    for es, ee in extra_spans:
        if (
            (es, ee) != (hit_start, hit_end)
            and sent_lo <= es
            and ee <= sent_hi
            and (es, ee) not in other_figs
        ):
            other_figs.append((es, ee))
    other_figs.sort()
    lo = sent_lo
    for fs, fe in other_figs:
        if fe <= hit_start:
            between = text[fe:hit_start]
            m_sep = _PROSE_CLAUSE_BOUND_RE.search(between)
            if m_sep is not None:
                lo = max(lo, fe + m_sep.end())
    hi = sent_hi
    for fs, fe in other_figs:
        if fs >= hit_end:
            between = text[hit_end:fs]
            m_sep = _PROSE_CLAUSE_BOUND_RE.search(between)
            if m_sep is not None:
                hi = min(hi, hit_end + m_sep.start())
            break
    return text[lo:hi].strip(), lo, hi


def _prose_clauses_compatible(
    meta1: _HitMeta,
    meta2: _HitMeta,
    *,
    same_metric: bool,
    claim_allow1: frozenset[str],
    claim_allow2: frozenset[str],
) -> bool:
    """M-1: Compare full prose clauses/sentences (including pre-comma/pre-colon lead-ins and unmatched month names)."""
    m_first, m_second, a_first, a_second = (
        (meta1, meta2, claim_allow1, claim_allow2)
        if (meta1.source_idx != meta2.source_idx or meta1.hit_start <= meta2.hit_start)
        else (meta2, meta1, claim_allow2, claim_allow1)
    )
    same_sent = (
        m_first.source_idx == m_second.source_idx
        and m_first.hit_sent_bounds[0] >= 0
        and m_first.hit_sent_bounds == m_second.hit_sent_bounds
    )
    strip_dates = same_metric or bool(m_first.src_dates and m_second.src_dates)
    if same_sent:
        src_txt = m_first.source_text
        s_lo, s_hi = m_first.hit_sent_bounds
        between = src_txt[m_first.hit_end : m_second.hit_start]
        both_spans = ((m_first.hit_start, m_first.hit_end), (m_second.hit_start, m_second.hit_end))
        c1, c1_lo, c1_hi = _prose_own_scope_clause(
            src_txt, m_first.hit_start, m_first.hit_end, s_lo, s_hi, extra_spans=both_spans
        )
        c2, _c2_lo, _c2_hi = _prose_own_scope_clause(
            src_txt, m_second.hit_start, m_second.hit_end, s_lo, s_hi, extra_spans=both_spans
        )
        r1 = _prose_clause_residual(
            c1, erase_fig_raw=m_first.near_raw_fig, metric_allow=a_first, strip_dates=strip_dates
        )
        r2 = _prose_clause_residual(
            c2, erase_fig_raw=m_second.near_raw_fig, metric_allow=a_second, strip_dates=strip_dates
        )
        if r1 == r2:
            return True
        if not r2 and ";" not in between and not _CONTRAST_CONJ_RE.search(between) and c1_lo == s_lo:
            post1 = src_txt[m_first.hit_end : c1_hi]
            if not _prose_clause_residual(
                post1, erase_fig_raw="", metric_allow=a_first, strip_dates=strip_dates
            ):
                return True
        return False

    c1 = m_first.hit_full_sentence or m_first.near
    c2 = m_second.hit_full_sentence or m_second.near
    r1 = _prose_clause_residual(
        c1, erase_fig_raw=m_first.near_raw_fig, metric_allow=a_first, strip_dates=strip_dates
    )
    r2 = _prose_clause_residual(
        c2, erase_fig_raw=m_second.near_raw_fig, metric_allow=a_second, strip_dates=strip_dates
    )
    return r1 == r2


_FOOTNOTE_PAREN_INNER = (
    r"(?:\d{1,2}|\*+|†|‡|§|#|[ivxIVX]{2,4}|(?!(?:k|m|mm|mn|b|bn|x|us|eu|uk|fx|fy|cy)\b)[A-Za-z]{1,2})"
)
_FOOTNOTE_NOTE_INNER = rf"(?:(?:[Ss][Ee][Ee]\s+)?[Nn][Oo][Tt][Ee]\s+\d{{1,2}}|{_FOOTNOTE_PAREN_INNER})"
_FOOTNOTE_MARKER_RE = re.compile(
    rf"(?:\*+|†|‡|§|¶|#+|\+"
    rf"|[⁰¹²³⁴⁵⁶⁷⁸⁹]+⁾?|[ᵃᵇᶜᵈᵉᶠᵍʰⁱʲᵏˡᵐⁿᵒᵖʳˢᵗᵘᵛʷˣʸᶻ]+⁾?|⁽[⁰¹²³⁴⁵⁶⁷⁸⁹ᵃ-ᶻ]+⁾|[①-⑳❶-❿㉑-㉟]"
    rf"|\^[A-Za-z0-9*†‡§#]+"
    rf"|\s+(?:[Pp][Ff]|[Pp]\.[Ff]\.?|LE|E|F)(?![A-Za-z])"
    rf"|\s*\(\s*{_FOOTNOTE_NOTE_INNER}\s*\)|\s*\[\s*{_FOOTNOTE_NOTE_INNER}\s*\])$"
)
_PROSE_VALUE_MARKER_RE = re.compile(
    rf"^(?:\*+|†|‡|§|¶|#+|\+"
    rf"|[⁰¹²³⁴⁵⁶⁷⁸⁹]+⁾?|[ᵃᵇᶜᵈᵉᶠᵍʰⁱʲᵏˡᵐⁿᵒᵖʳˢᵗᵘᵛʷˣʸᶻ]+⁾?|⁽[⁰¹²³⁴⁵⁶⁷⁸⁹ᵃ-ᶻ]+⁾|[①-⑳❶-❿㉑-㉟]"
    rf"|\^[A-Za-z0-9*†‡§#]+"
    rf"|[ \t]+(?:[Pp][Ff]|[Pp]\.[Ff]\.?|LE|E|F)(?![A-Za-z])"
    rf"|[ \t]*\(\s*{_FOOTNOTE_NOTE_INNER}\s*\)|[ \t]*\[\s*{_FOOTNOTE_NOTE_INNER}\s*\])"
)
_PRE_VALUE_APPROX_RE = re.compile(
    r"(?:(?:~|≈|≅|±|>|<|≥|≤)|\b(?:c\.|ca\.?|circa|about|approx\.?|approximately|roughly|close\s+to|some|over|under|above|below|at\s+least|more\s+than|less\s+than))\s*[$€£¥]?\s*$",
    re.IGNORECASE,
)
_COL_EST_PF_SUFFIX_RE = re.compile(
    r"(?:\b(?:fy|cy)?(?:19|20)?\d{2}[EFBP]\b|\b(?:PF|P\.F\.?|EST\.?|LE|F|FLASH|DRAFT|PROVISIONAL|PRELIM(?:INARY)?|FCST|REFORECAST|AOP|PRO[\s-]?FORMA|BUDGET|FORECAST)\b)",
    re.IGNORECASE,
)
_NOTES_HEADING_RE = re.compile(
    r"\b(?:notes?|footnotes?|basis|caveats?|comments?|disclosures?|assumptions?|explanations?|remarks?|appendix)\b",
    re.IGNORECASE,
)
_SHORT_LABEL_VERB_RE = re.compile(
    r"\b(?:is|are|was|were|be|been|being|relates?|includes?|excludes?|reflects?|represents?|applies?|"
    r"covers?|consists?|comprises?|contains?|has|have|had|does|do|did|holds?|held|pertains?|refers?|"
    r"adjusts?|restates?|excludes?|equals?|totaled|totalled|reached|stood|remained)\b",
    re.IGNORECASE,
)
_CLEAN_METRIC_FIG = r"[$€£¥+\-−]?\d[\d,.]*(?:\s*(?:%|bps|x|[kmbt]n?|million|billion|thousand))?"
_CLEAN_METRIC_PER = r"(?:FY|CY|Q[1-4]|H[12])?\s*(?:19|20)\d{2}"
_CLEAN_METRIC_CLAUSE_RE = re.compile(
    r"^(?:In\s+" + _CLEAN_METRIC_PER + r",?\s+)?"
    r"(?:(?:FY|CY|Q[1-4]|H[12])\s*(?:19|20)\d{2}\s+)?"
    r"(?P<subj>[A-Za-z][A-Za-z &/'’-]{1,35})\s+"
    r"(?:was|were|is|are|totaled|totalled|reached|stood\s+at)\s+"
    + _CLEAN_METRIC_FIG
    + r"(?:\s+(?:in|for)\s+"
    + _CLEAN_METRIC_PER
    + r")?$",
    re.IGNORECASE,
)
_CLEAN_METRIC_CONT_RE = re.compile(
    r"^" + _CLEAN_METRIC_FIG + r"\s+(?:in|for)\s+" + _CLEAN_METRIC_PER + r"$",
    re.IGNORECASE,
)
_CLEAN_METRIC_SPLIT_RE = re.compile(r"\s*(?:,\s*and\s+|,\s+|\s+and\s+)", re.IGNORECASE)
_BARE_PERIOD_SUBJ_RE = re.compile(
    r"^(?:(?:FY|CY|Q[1-4]|H[12])\s*(?:19|20)?\d{2}|(?:19|20)\d{2})$", re.IGNORECASE
)
_BENIGN_NOTE_NOISE_WORDS = frozenset(
    {
        *_PROSE_SCOPE_IGNORE,
        "report",
        "document",
        "statement",
        "statements",
        "filing",
        "accounts",
        "financial",
        "financials",
        "table",
        "schedule",
        "summary",
        "results",
        "figures",
        "amounts",
        "values",
        "numbers",
        "all",
        "year",
        "years",
        "ended",
        "ending",
        "as",
        "of",
        "at",
        "december",
        "dec",
        "31",
        "2020",
        "2021",
        "2022",
        "2023",
        "2024",
        "2025",
        "2026",
        "2027",
        "2028",
        "2029",
        "2030",
    }
)
_QUALIFIER_CAVEAT_RE = re.compile(
    r"\b(?:pro[\s-]?forma|restated|restricted|unrestricted|unaudited|preliminary|estimated|escrow|"
    r"pledged|encumbered|excluding|excludes?|except|only|wholesale|retail|budget|forecast|projected|"
    r"adjusted|constant[\s-]?currency|constant|discontinued|continuing|standalone|unconsolidated|"
    r"as\s+acquired|as\s+reported|as\s+adjusted|carve[\s-]?out|illustrative|management|normalized|normalised|"
    r"underlying|non[\s-]?gaap|like[\s-]?for[\s-]?like|organic|pre[\s-]?ifrs|post[\s-]?ifrs|"
    r"former|latter|second|first|most\s+recent)\b",
    re.IGNORECASE,
)
_TABLE_NOTE_ROW_HINT_RE = re.compile(
    r"(?:"
    + _QUALIFIER_CAVEAT_RE.pattern
    + r"|\b(?:notes?|footnotes?|basis|caveats?|comments?|disclosures?|remarks?|memo|"
    r"includes?|trapped|client|prior|subsequent|acquisition|divestiture|merger|disposal)\b)",
    re.IGNORECASE,
)


def _is_benign_non_qualifier_sentence(
    sp: str,
    *,
    hit_metric_sets: Sequence[frozenset[str]],
    is_before_hits: bool = False,
    allow_other_section_metric: bool = False,
) -> bool:
    """M-1 / M-3 (reversed default): Defer to Stage-2 whenever ANY unexplained text sits anywhere in the document
    (above/below tables, earlier/later paragraphs, blank-row sibling chunks, or `## Notes` sections)!
    Allow ONLY pure unit captions, standalone unrelated metric facts (`EBITDA was $100M in FY2024.`), standalone
    quarter facts, pure publication-date / payment-terms / year-end lines, or a short verb-free, figure-free,
    hit-metric-free label strictly BEFORE the hits (`Borrower: Acme Corp.`, `Acme Corp`)."""
    s = sp.strip()
    if not s or _PURE_UNIT_CAPTION_RE.match(s):
        return True
    if _STANDALONE_QTR_FACT_RE.fullmatch(s):
        return True
    if not _QUALIFIER_CAVEAT_RE.search(s):
        body = s.rstrip(".!?").strip()
        parts = _CLEAN_METRIC_SPLIT_RE.split(body)
        if parts and len(parts) <= 6:
            subjs: list[frozenset[str]] = []
            ok_all = True
            for i_p, part in enumerate(parts):
                p_clean = part.strip()
                mc = _CLEAN_METRIC_CLAUSE_RE.fullmatch(p_clean)
                if mc:
                    sb = mc.group("subj").strip()
                    if _BARE_PERIOD_SUBJ_RE.fullmatch(sb):
                        ok_all = False
                        break
                    s_toks = frozenset(
                        (
                            _stem(m.group(0).casefold())
                            if m.group(0).isalpha() and len(m.group(0)) >= 4
                            else m.group(0).casefold()
                        )
                        for m in re.finditer(r"[^\W_]+", sb)
                        if m.group(0).casefold() not in _PROSE_SCOPE_IGNORE
                    )
                    if not s_toks:
                        ok_all = False
                        break
                    subjs.append(s_toks)
                elif i_p > 0 and _CLEAN_METRIC_CONT_RE.fullmatch(p_clean):
                    continue
                else:
                    ok_all = False
                    break
            if ok_all and subjs:
                if allow_other_section_metric:
                    return True
                conflict = any(bool(ms) and (st <= ms or ms <= st) for st in subjs for ms in hit_metric_sets)
                if not conflict:
                    return True
    stripped = _PUB_DATE_SPAN_RE.sub(" ", s)
    stripped = _BENIGN_TERMS_DAYS_RE.sub(" ", stripped)
    stripped = _ASOF_YEAR_END_RE.sub(" ", stripped)
    stripped = _FULL_YEAR_POS_RE.sub(" ", stripped)
    if stripped != s:
        rem_toks = [
            m.group(0).casefold()
            for m in re.finditer(r"[^\W_]+", stripped)
            if m.group(0).casefold() not in _BENIGN_NOTE_NOISE_WORDS
        ]
        if not rem_toks:
            return True
    if (
        re.match(r"^sources?\s*:", s, re.IGNORECASE)
        and not _has_metric_figure(s)
        and not _QUALIFIER_CAVEAT_RE.search(s)
        and not _SHORT_LABEL_VERB_RE.search(s)
        and len(re.findall(r"[^\W_]+", s)) <= 10
    ):
        return True
    if (
        is_before_hits
        and not _has_metric_figure(s)
        and not _QUALIFIER_CAVEAT_RE.search(s)
        and not _SHORT_LABEL_VERB_RE.search(s)
    ):
        words_s = re.findall(r"[^\W_]+", s)
        if 1 <= len(words_s) <= 6:
            stems_s = {
                (_stem(w.casefold()) if w.isalpha() and len(w) >= 4 else w.casefold())
                for w in words_s
                if w.casefold() not in _PROSE_SCOPE_IGNORE
            }
            if not any(bool(ms) and (stems_s & ms) for ms in hit_metric_sets):
                return True
    return False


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


_TABLE_NOTE_KEY_RE = re.compile(
    r"^(?:notes?|footnotes?|basis|caveats?|comments?|remarks?|memo|disclosure|disclosures)\s*:?"
    r"|^\(\s*\d{1,2}\s*\)$|^\[\s*\d{1,2}\s*\]$|^[*†‡§#]+$",
    re.IGNORECASE,
)


def _is_clean_numeric_table_row(raw_cells: Sequence[str]) -> bool:
    if len(raw_cells) < 2 or not raw_cells[0].strip():
        return False
    first = raw_cells[0].strip()
    if _TABLE_NOTE_KEY_RE.fullmatch(first) or _SHORT_LABEL_VERB_RE.search(first) or "." in first:
        return False
    if len(re.findall(r"[A-Za-z]+", first)) > 5:
        return False
    tail_non_empty = [c.strip() for c in raw_cells[1:] if c.strip()]
    if not tail_non_empty:
        return False
    return all(
        _is_pure_metric_value_cell(c) or c.casefold() in ("-", "—", "–", "n/a", "nm", "nil")
        for c in tail_non_empty
    )


def _is_pure_period_or_unit_cell(c: str) -> bool:
    s = c.strip()
    if not s:
        return False
    if _PURE_UNIT_CAPTION_RE.match(s):
        return True
    if not dates_in(s):
        return False
    rem = _strip_dates_only(s).strip(" ()[]|,-–—")
    return not rem


_QUALIFIER_HEADER_KEY_RE = re.compile(
    r"\b(?:status|scenario|currency|perimeter|audit|basis|case|version|standard|scope|segment|entity|"
    r"region|division|accounting|reporting|assumptions?|notes?|footnotes?|caveats?)\b",
    re.IGNORECASE,
)
_CLEAN_HEADER_FIRST_CELLS = _GENERIC_KV_HEADER_KEYS | frozenset(
    {
        "name",
        "field",
        "kpi",
        "indicator",
        "parameter",
        "component",
        "label",
        "period",
        "year",
        "date",
        "quarter",
    }
)


def _is_clean_column_header_row(
    raw_cells: Sequence[str],
    *,
    is_block_top_or_before_rule: bool = False,
) -> bool:
    """M-1 (v21): Exempt a non-numeric multi-cell row ONLY when every non-first cell is a pure period/unit, OR when
    it sits at the top of a numeric table block (or before `|---|`) AND its first cell is blank or a generic header
    noun (`Metric`, `Item`, etc.) — NEVER exempts qualifier rows (`Scenario | Downside case`, `Status | Draft`,
    `Audit status | Not audited`, `Perimeter | Ex-Acme`, `Currency | EUR`) even when followed by `| Tax rate | 25% |`!"""
    non_empty = [c.strip() for c in raw_cells if c.strip()]
    if len(non_empty) < 2:
        return False
    first_raw = raw_cells[0].strip()
    if _TABLE_NOTE_KEY_RE.fullmatch(non_empty[0]) or (
        first_raw and _QUALIFIER_HEADER_KEY_RE.search(first_raw)
    ):
        return False
    for c in non_empty:
        if _QUALIFIER_CAVEAT_RE.search(c) or _SHORT_LABEL_VERB_RE.search(c):
            return False
        if any(fg.has_currency or fg.kind in ("percent", "bps", "multiple") for fg in figures_in(c)):
            return False
        if "." in c or len(re.findall(r"[A-Za-z]+", c)) > 4:
            return False
    tail_non_empty = [c.strip() for c in raw_cells[1:] if c.strip()]
    if tail_non_empty and all(_is_pure_period_or_unit_cell(c) for c in tail_non_empty):
        return True
    return bool(
        is_block_top_or_before_rule
        and (not first_raw or " ".join(first_raw.split()).casefold() in _CLEAN_HEADER_FIRST_CELLS)
    )


def _table_row_has_unexplained_qualifier(
    ln_body: str,
    *,
    hit_metric_sets: Sequence[frozenset[str]],
    is_notes_sheet: bool,
    is_block_top_or_before_rule: bool = False,
) -> bool:
    """H-1 + M-1 (v19, reversed default): Inspect ANY non-numeric, non-header pipe/tab table row (including 1-cell
    rows and multi-cell qualifier rows like `| Currency | USD | EUR |`, `| Status | Actual | Draft |`,
    `| Perimeter | Ex-Acme | Incl Acme |`, `| Lease standard | IAS 17 | IFRS 16 |`) and defer by default unless
    proven benign! Unrelated numeric data rows (`| Adjusted EBITDA | $120M |`) remain allowed unless their caveat
    label shares a metric stem with the claim."""
    if _TABLE_RULE_ROW_RE.match(ln_body.strip()):
        return False
    raw_cells = _split_any_pipe_or_tab_row(ln_body)
    cells = [c.strip() for c in raw_cells if c.strip()]
    if not cells:
        return False
    is_note_or_basis_key = bool(_TABLE_NOTE_KEY_RE.fullmatch(cells[0]))
    if is_note_or_basis_key or is_notes_sheet:
        payload = " ".join(cells[1:]) if (is_note_or_basis_key and len(cells) > 1) else " ".join(cells)
        if not payload or _PURE_UNIT_CAPTION_RE.match(payload):
            return False
        if _QUALIFIER_CAVEAT_RE.search(payload):
            return True
        for m_s in re.finditer(r"[^.!?\n]+(?:[.!?]+|$)", payload):
            sp = m_s.group(0).strip()
            if sp and not _is_benign_non_qualifier_sentence(
                sp, hit_metric_sets=hit_metric_sets, is_before_hits=False
            ):
                return True
        return False

    if _is_clean_numeric_table_row(raw_cells):
        if _QUALIFIER_CAVEAT_RE.search(raw_cells[0]):
            lbl_stems = {
                (_stem(w.casefold()) if w.isalpha() and len(w) >= 4 else w.casefold())
                for w in re.findall(r"[^\W_]+", raw_cells[0])
                if w.casefold() not in _PROSE_SCOPE_IGNORE
            }
            if any(bool(ms) and (lbl_stems & ms) for ms in hit_metric_sets):
                return True
        return False

    if _is_clean_column_header_row(raw_cells, is_block_top_or_before_rule=is_block_top_or_before_rule):
        return False

    for cell in cells:
        if _PURE_UNIT_CAPTION_RE.match(cell):
            continue
        if _QUALIFIER_CAVEAT_RE.search(cell):
            return True
        for m_s in re.finditer(r"[^.!?\n]+(?:[.!?]+|$)", cell):
            sp = m_s.group(0).strip()
            if sp and not _is_benign_non_qualifier_sentence(
                sp, hit_metric_sets=hit_metric_sets, is_before_hits=False
            ):
                return True
    return False


_TABLE_FN_KEY_PREFIX_RE = re.compile(
    r"^[|\s]*(?:\(\s*\d{1,2}\s*\)|\[\s*\d{1,2}\s*\]|[*†‡§#]+)\s*[|\t]",
    re.MULTILINE,
)


@lru_cache(maxsize=128)
def _scan_doc_block_lines(
    blk: str, is_notes_sheet: bool
) -> tuple[tuple[tuple[int, int, str, bool, bool], ...], tuple[frozenset[str], ...], bool]:
    """M-1 (v20) + Low 1 + Low 3: Pre-scan a document block ONCE so repeated claims on 20k-row tables pay O(1):
    - Clean numeric data rows are skipped; caveat-labeled numeric rows deduplicate into `caveat_data_stems`,
      failing CLOSED (`caveat_overflow=True`) if >256 distinct caveat stems appear!
    - A top-of-block table row (or row directly above `|---|`) is ONLY exempted as a column header if a clean
      numeric data row actually follows it in the SAME contiguous table block (no blank line in between!), so
      standalone qualifier rows separated by a blank line, in another chunk, or on a `Cover` sheet (`| Status |
      Actual | Draft |`, `| Currency | USD | EUR |`, `| Scenario | Stress |`, `| Audit status | Not audited |`)
      are NEVER misclassified as column headers!"""
    raw_lines = blk.splitlines(keepends=True)
    n_lns = len(raw_lines)
    is_tbl_flags = [bool((s := raw_ln.strip()) and ("|" in raw_ln or "\t" in s)) for raw_ln in raw_lines]
    is_rule_flags = [
        bool(is_tbl_flags[i] and _TABLE_RULE_ROW_RE.match(raw_lines[i].strip())) for i in range(n_lns)
    ]
    first_data_in_run: list[int] = [-1] * n_lns
    parsed_tbl_cells: dict[int, list[str]] = {}
    i_r = 0
    while i_r < n_lns:
        if not is_tbl_flags[i_r]:
            i_r += 1
            continue
        run_lo = i_r
        while i_r < n_lns and is_tbl_flags[i_r]:
            i_r += 1
        run_hi = i_r
        first_d = -1
        for k in range(run_lo, run_hi):
            if is_rule_flags[k]:
                continue
            rc = _split_any_pipe_or_tab_row(raw_lines[k].rstrip("\r\n"))
            parsed_tbl_cells[k] = rc
            if first_d < 0 and _is_clean_numeric_table_row(rc):
                first_d = k
        if first_d >= 0:
            for k in range(run_lo, run_hi):
                first_data_in_run[k] = first_d

    out: list[tuple[int, int, str, bool, bool]] = []
    caveat_stems_seen: set[frozenset[str]] = set()
    caveat_overflow = False
    pos = 0
    in_notes_heading = is_notes_sheet
    prev_was_tbl = False
    for idx_l, raw_ln in enumerate(raw_lines):
        ln_lo = pos
        ln_hi = pos + len(raw_ln)
        pos = ln_hi
        ln_body = raw_ln.rstrip("\r\n")
        ln_strip = ln_body.strip()
        if not ln_strip:
            prev_was_tbl = False
            continue
        if is_tbl_flags[idx_l]:
            if is_rule_flags[idx_l]:
                prev_was_tbl = True
                continue
            next_is_rule = idx_l + 1 < n_lns and is_rule_flags[idx_l + 1]
            first_d = first_data_in_run[idx_l]
            is_top_or_rule = (first_d > idx_l) and ((not prev_was_tbl) or next_is_rule)
            prev_was_tbl = True
            if in_notes_heading:
                out.append((ln_lo, ln_hi, ln_body, True, is_top_or_rule))
                continue
            raw_cells = parsed_tbl_cells[idx_l]
            if _is_clean_numeric_table_row(raw_cells):
                if _QUALIFIER_CAVEAT_RE.search(raw_cells[0]):
                    lbl_stems = frozenset(
                        (_stem(w.casefold()) if w.isalpha() and len(w) >= 4 else w.casefold())
                        for w in re.findall(r"[^\W_]+", raw_cells[0])
                        if w.casefold() not in _PROSE_SCOPE_IGNORE and not w.isdigit()
                    )
                    if lbl_stems and lbl_stems not in caveat_stems_seen:
                        if len(caveat_stems_seen) >= 256:
                            caveat_overflow = True
                        else:
                            caveat_stems_seen.add(lbl_stems)
                continue
            if _is_clean_column_header_row(raw_cells, is_block_top_or_before_rule=is_top_or_rule):
                continue
            out.append((ln_lo, ln_hi, ln_body, True, is_top_or_rule))
        else:
            prev_was_tbl = False
            atx = _parse_atx_heading(ln_body)
            if atx is not None:
                in_notes_heading = bool(_NOTES_HEADING_RE.search(atx[1].strip()))
            elif _NOTES_HEADING_RE.search(ln_strip) and len(ln_strip) <= 80:
                in_notes_heading = True
            out.append((ln_lo, ln_hi, ln_body, False, False))
    return tuple(out), tuple(caveat_stems_seen), caveat_overflow


def _doc_has_unexplained_context(
    meta1: _HitMeta,
    meta2: _HitMeta,
    *,
    claim_allow1: frozenset[str],
    claim_allow2: frozenset[str],
) -> bool:
    """M-1 + M-3 + Low 2 + Low 3 (reversed default, document-wide): Defer whenever ANY unexplained prose sentence,
    heading caveat, or non-numeric pipe/tab table row sits ANYWHERE in the document — above/below tables, earlier/later
    paragraphs, blank-row uploader chunks (`P&L · rows 5-5`), under `## Notes`, or on a `Notes` sheet! Cached block
    pre-scan + deduplicated numeric-row caveat stems keep 40 claims on 20k-row tables well under 0.5 s."""
    hit_metric_sets = tuple(
        frozenset(
            _stem(w) if w.isalpha() and len(w) >= 4 else w for w in aset if w not in _PROSE_SCOPE_IGNORE
        )
        for aset in (claim_allow1, claim_allow2)
        if aset
    )

    def _check_one_meta(
        meta: _HitMeta,
        other_same_src: _HitMeta | None,
    ) -> bool:
        if not meta.source_text:
            return False
        hit_spans: list[tuple[int, int]] = []
        if not meta.in_table and meta.hit_sent_bounds[0] >= 0:
            hit_spans.append(meta.hit_sent_bounds)
        if (
            other_same_src is not None
            and not other_same_src.in_table
            and other_same_src.hit_sent_bounds[0] >= 0
        ):
            hit_spans.append(other_same_src.hit_sent_bounds)
        hit_line_ranges: list[tuple[int, int]] = []
        for hm in (meta, other_same_src):
            if hm is not None and hm.in_table and hm.hit_start >= 0:
                h_lo = hm.source_text.rfind("\n", 0, hm.hit_start) + 1
                h_hi = hm.source_text.find("\n", hm.hit_end)
                hit_line_ranges.append((h_lo, len(hm.source_text) if h_hi < 0 else h_hi))
        sec_lo, sec_hi = meta.sec_bounds if meta.sec_bounds[1] > 0 else (0, len(meta.source_text))
        hit_lo = min(
            (b[0] for b in hit_spans),
            default=(meta.table_start if meta.in_table and meta.table_start >= 0 else meta.hit_start),
        )
        meta_base_sheet = _base_sheet_name(meta.sheet).casefold()
        title_echo = f"title: {meta.title.strip()}".casefold() if meta.title and meta.title.strip() else ""
        entries = (
            meta.doc_all_entries
            if meta.doc_all_entries
            else ((meta.title, _base_sheet_name(meta.sheet), meta.source_text),)
        )
        checked_hit_blk = False
        for _et, e_sheet, blk in entries:
            if not blk:
                continue
            is_hit_blk = (not checked_hit_blk) and (blk == meta.source_text)
            if is_hit_blk:
                checked_hit_blk = True
            same_sheet = bool(meta_base_sheet) and e_sheet.casefold() == meta_base_sheet
            is_notes_sheet = bool(e_sheet and _NOTES_HEADING_RE.search(e_sheet))
            cur_heading_is_notes = is_notes_sheet
            lines_to_check, caveat_data_stems, caveat_overflow = _scan_doc_block_lines(blk, is_notes_sheet)
            if caveat_overflow:
                return True
            for lbl_stems in caveat_data_stems:
                if any(bool(ms) and (lbl_stems & ms) for ms in hit_metric_sets):
                    return True
            for ln_lo, ln_hi, ln_body, is_tbl_ln, is_top_or_rule in lines_to_check:
                ln_strip = ln_body.strip()
                if is_tbl_ln:
                    if is_hit_blk and any(
                        ln_lo <= r_lo < ln_hi or r_lo <= ln_lo < r_hi for r_lo, r_hi in hit_line_ranges
                    ):
                        continue
                    if _table_row_has_unexplained_qualifier(
                        ln_body,
                        hit_metric_sets=hit_metric_sets,
                        is_notes_sheet=(is_notes_sheet or cur_heading_is_notes),
                        is_block_top_or_before_rule=is_top_or_rule,
                    ):
                        return True
                    continue
                if title_echo and ln_strip.casefold() == title_echo:
                    continue
                atx = _parse_atx_heading(ln_body)
                if atx is not None:
                    h_txt = atx[1].strip()
                    cur_heading_is_notes = bool(_NOTES_HEADING_RE.search(h_txt))
                    if (
                        h_txt
                        and (
                            _QUALIFIER_CAVEAT_RE.search(h_txt)
                            or _has_metric_figure(h_txt)
                            or _SHORT_LABEL_VERB_RE.search(h_txt)
                            or len(re.findall(r"[^\W_]+", h_txt)) > 8
                        )
                        and not _is_benign_non_qualifier_sentence(
                            h_txt, hit_metric_sets=hit_metric_sets, is_before_hits=False
                        )
                    ):
                        return True
                    continue
                if _HEADING_SETEXT_RE.match(ln_strip):
                    continue
                if (
                    is_hit_blk
                    and not (sec_lo <= ln_lo < sec_hi)
                    and not ln_strip.endswith((".", "!", "?"))
                    and len(ln_strip) <= 80
                    and not _SHORT_LABEL_VERB_RE.search(ln_strip)
                    and not _QUALIFIER_CAVEAT_RE.search(ln_strip)
                    and not _has_metric_figure(ln_strip)
                ):
                    if _NOTES_HEADING_RE.search(ln_strip):
                        cur_heading_is_notes = True
                    continue
                in_hit_sec = is_hit_blk and (sec_lo <= ln_lo < sec_hi)
                strict_here = in_hit_sec or same_sheet or cur_heading_is_notes
                for m_s in re.finditer(r"[^.!?\n]+(?:[.!?]+|$)", ln_body):
                    s_lo = ln_lo + m_s.start()
                    s_hi = ln_lo + m_s.end()
                    if is_hit_blk and any(s_lo < b1 and s_hi > b0 for b0, b1 in hit_spans):
                        continue
                    sp = m_s.group(0).strip()
                    if not sp:
                        continue
                    before_here = is_hit_blk and in_hit_sec and (s_hi <= hit_lo)
                    if not _is_benign_non_qualifier_sentence(
                        sp,
                        hit_metric_sets=hit_metric_sets,
                        is_before_hits=before_here,
                        allow_other_section_metric=(not strict_here),
                    ):
                        return True
        return False

    if meta1.source_idx == meta2.source_idx:
        return _check_one_meta(meta1, meta2)
    return _check_one_meta(meta1, None) or _check_one_meta(meta2, None)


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


def _gap_clean_for_trailing_delta(
    text: str,
    pair_end: int,
    target_start: int,
    pair_sig: frozenset[str],
    *,
    allow_pp_words: bool = False,
) -> bool:
    """H-A: When a trailing delta clause has no metric of its own (`sigt` empty), verify the entire span from the
    end of the pair's last figure/date to the target contains ONLY grammar, direction/cadence words, or the pair's
    own metric — never an intervening un-numbered metric like `and EBITDA grew strongly, up 25%`!"""
    if target_start < pair_end:
        return False
    gap = text[pair_end:target_start]
    if ";" in gap:
        return False
    cleaned = _strip_clause_literals(gap, strip_cadence=True)
    if allow_pp_words:
        cleaned = _INLINE_PP_RE.sub(" ", cleaned)
    allowed_raw = (
        _INLINE_GRAMMAR_WORDS
        | _INLINE_TARGET_DIR_WORDS
        | {"change", "changed", "delta", "diff", "difference"}
        | pair_sig
    )
    allowed_stems = frozenset(_stem(w) if w.isalpha() and len(w) >= 4 else w for w in allowed_raw)
    for m in re.finditer(r"[^\W_]+", cleaned):
        low = m.group(0).casefold()
        st = _stem(low) if low.isalpha() and len(low) >= 4 else low
        if low not in allowed_raw and st not in allowed_stems:
            return False
    return True


def _chronological_order(subj1: _ClaimSubject, subj2: _ClaimSubject) -> int:
    """Compare two operand subjects chronologically: ``-1`` if ``subj1 < subj2``, ``1`` if ``subj2 < subj1``, ``0`` if missing/equal/ambiguous/different period length."""
    if len(subj1.own_dates) != 1 or len(subj2.own_dates) != 1:
        return 0
    d1, d2 = subj1.own_dates[0], subj2.own_dates[0]
    if _date_granularity(d1) != _date_granularity(d2):
        return 0
    iv1, iv2 = _date_interval(d1), _date_interval(d2)
    if iv1 is None or iv2 is None:
        return 0
    if iv1[1] < iv2[0]:
        return -1
    if iv2[1] < iv1[0]:
        return 1
    return 0


def _cadence_matches(target_subj: _ClaimSubject, d_earlier: DateMention, d_later: DateMention) -> bool:
    """Verify normalized YoY/QoQ/MoM labels match exact period distance and reject leftover year/quarter/month wording."""
    near = target_subj.near
    has_yoy = bool(_INLINE_YOY_RE.search(near))
    has_qoq = bool(_INLINE_QOQ_RE.search(near))
    has_mom = bool(_INLINE_MOM_RE.search(near))
    gran = _date_granularity(d_earlier)
    if has_yoy:
        if d_earlier.year is None or d_later.year is None or d_later.year - d_earlier.year != 1:
            return False
        if gran == "quarter" and d_earlier.quarter != d_later.quarter:
            return False
        if gran == "month" and d_earlier.month != d_later.month:
            return False
        if gran == "half" and d_earlier.half != d_later.half:
            return False
        if gran == "day" and (d_earlier.month != d_later.month or d_earlier.day != d_later.day):
            return False
    if has_qoq:
        if (
            gran != "quarter"
            or d_earlier.year is None
            or d_later.year is None
            or d_earlier.quarter is None
            or d_later.quarter is None
        ):
            return False
        if (d_later.year * 4 + d_later.quarter) - (d_earlier.year * 4 + d_earlier.quarter) != 1:
            return False
    if has_mom:
        if (
            gran != "month"
            or d_earlier.year is None
            or d_later.year is None
            or d_earlier.month is None
            or d_later.month is None
        ):
            return False
        if (d_later.year * 12 + d_later.month) - (d_earlier.year * 12 + d_earlier.month) != 1:
            return False
    rem = _INLINE_YOY_RE.sub(" ", near)
    rem = _INLINE_QOQ_RE.sub(" ", rem)
    rem = _INLINE_MOM_RE.sub(" ", rem)
    for dm in target_subj.own_dates:
        rem = rem.replace(dm.raw, " ")
    return not _INLINE_LEFTOVER_PERIOD_RE.search(rem)


def _has_trailing_qualifier(gap: str) -> bool:
    """H4: Reject orphaned trailing qualifiers sitting between a figure and the next figure's clause
    (e.g. ``, on a constant currency basis,``, ``, excluding leases,``, ``if the merger closes,``, ``, annualized,``)."""
    if not gap or not gap.strip():
        return False
    if _has_exclusion(gap) or _has_negation(gap):
        return True
    cleaned = _strip_clause_literals(gap, strip_cadence=True)
    return bool(re.search(r"[^\W_]+", cleaned))


def _has_forecast_annualize_or_bound(subj: _ClaimSubject) -> bool:
    if _has_trailing_qualifier(subj.trailing_gap):
        return True
    words = subj.close_mine | set(_words(subj.near))
    if (words & _INLINE_FORECAST_WORDS) or (words & _INLINE_ANNUALIZE_WORDS):
        return True
    if _INLINE_ANNUALIZE_PHRASE_RE.search(subj.near) or _INLINE_INFINITIVE_CHANGE_RE.search(subj.near):
        return True
    without_cadence = _INLINE_MOM_RE.sub(" ", _INLINE_QOQ_RE.sub(" ", _INLINE_YOY_RE.sub(" ", subj.near)))
    return bool(_INLINE_BOUND_PHRASE_RE.search(without_cadence))


_INLINE_BASE_DATE_BEFORE_RE = re.compile(
    r"\b(?:vs\.?|versus|from|since|against|compared\s+(?:to|with)|over|on|after|before|until|by)\s*$",
    re.IGNORECASE,
)


_AGAINST_RE = re.compile(
    r"^[^.;,()\d]{0,40}?\b(?:vs\.?|versus|against|relative\s+to|compared\s+(?:to|with)|than)\s+(?P<base>[^.;,()]*)",
    re.IGNORECASE,
)
_EARLIER_PERIOD_WORDS = frozenset(
    [
        "a",
        "an",
        "the",
        "same",
        "prior",
        "previous",
        "preceding",
        "last",
        "year",
        "years",
        "quarter",
        "quarters",
        "month",
        "months",
        "half",
        "period",
        "earlier",
        "ago",
        "before",
        "in",
        "of",
        "for",
        "its",
        "and",
        "fiscal",
        "calendar",
        "financial",
        "twelve",
        "nine",
        "six",
        "three",
        "pcp",
    ]
)
_VAGUE_BASE_WORDS = frozenset(
    "level levels figure figures actual actuals result results comparable corresponding time this".split()
)
_OTHER_BASE_WORDS = frozenset(
    [
        "guidance",
        "budget",
        "budgeted",
        "plan",
        "planned",
        "target",
        "targets",
        "forecast",
        "forecasts",
        "consensus",
        "estimate",
        "estimates",
        "expectations",
        "street",
        "peers",
        "peer",
        "sector",
        "industry",
        "market",
        "benchmark",
        "index",
        "covenant",
    ]
)


def _measured_against_other(text: str, start: int, end: int) -> bool:
    """Whether a change is given against something other than an earlier period: "up 25% vs. guidance". What it comes to
    from one period to the next then says nothing about it."""
    m = _AGAINST_RE.match(text[end:]) if end > 0 else None
    if m is None:
        return False
    base = [
        w.removesuffix("'s")
        for w in _words(_strip_clause_literals(re.sub(r"[-–]", " ", m["base"].replace("’", "'"))))
    ]
    if any(w in _VAGUE_BASE_WORDS for w in base) and not (
        dates_in(m["base"]) or any(w in _EARLIER_PERIOD_WORDS for w in base)
    ):
        return True
    known = (
        _EARLIER_PERIOD_WORDS | _VAGUE_BASE_WORDS | {w.removesuffix("'s") for w in _words(text[:start])}
    ) - _OTHER_BASE_WORDS
    return any(w not in known for w in base)


def _target_date_is_base_ref(subj: _ClaimSubject, d: DateMention) -> bool:
    """True when a target clause's date names a comparison base (`up 25% vs FY2023`, `from FY2022`) rather than the target period."""
    src_txt = subj.own_near or subj.near
    pos = src_txt.find(d.raw)
    if pos <= 0:
        return False
    return bool(_INLINE_BASE_DATE_BEFORE_RE.search(src_txt[:pos]))


def _has_level_cue_before_target(subj: _ClaimSubject, target: Figure) -> bool:
    """True when level-indicating words ('from', 'to', 'at', 'reached', 'standing', etc.) sit directly before target (H-2)."""
    pos = subj.near.find(target.raw)
    if pos <= 0:
        return False
    before = subj.near[:pos]
    return bool(_INLINE_LEVEL_BEFORE_TARGET_RE.search(before))


def _strip_clause_literals(
    txt: str,
    *,
    fig: Figure | None = None,
    extra_figs: Sequence[Figure] = (),
    strip_cadence: bool = False,
) -> str:
    """Erase matched date spans and ONLY the clause's own figure span(s) by exact character offsets (L-3).

    Preserves unrelated numbers in segment/series names (e.g. ``Level 2 assets``, ``Table 1 revenue``, ``Fund 1``).
    """
    spans: list[tuple[int, int]] = []
    for dm in dates_in(txt):
        spans.append((dm.start, dm.end))
    target_raws = {f.raw for f in extra_figs}
    if fig is not None:
        target_raws.add(fig.raw)
    for fg in figures_in(txt):
        if fig is None or fg.raw in target_raws:
            spans.append((fg.start, fg.end))
    if spans:
        spans.sort()
        merged: list[list[int]] = []
        for s, e in spans:
            if merged and s <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], e)
            else:
                merged.append([s, e])
        parts: list[str] = []
        cur = 0
        for s, e in merged:
            parts.append(txt[cur:s])
            parts.append(" ")
            cur = e
        parts.append(txt[cur:])
        txt = "".join(parts)
    if strip_cadence:
        txt = _INLINE_YOY_RE.sub(" ", txt)
        txt = _INLINE_QOQ_RE.sub(" ", txt)
        txt = _INLINE_MOM_RE.sub(" ", txt)
    return txt


def _exact_clause_tokens(
    subj: _ClaimSubject,
    fig: Figure | None = None,
    *,
    extra_figs: Sequence[Figure] = (),
    use_own: bool = False,
    keep_tokens: frozenset[str] = frozenset(),
) -> frozenset[str]:
    """Strictly closed residual token set for Strategy A calculator identities: ignores ONLY `_INLINE_GRAMMAR_WORDS`,
    the clause's matched figure/dates, and verified company names (`sure=True` / possessives) not declared by the
    calculator's own symbols (so metric acronyms like `LTV CAC` or `NOI` are never stripped as company names)."""
    src_txt = (subj.own_near or subj.near) if use_own else subj.near
    ent = (names_in(src_txt, sure=True) | owners_in(src_txt)) - keep_tokens
    cleaned = _strip_clause_literals(src_txt, fig=fig, extra_figs=extra_figs)
    out: set[str] = set()
    for m in re.finditer(r"[^\W_]+", cleaned):
        tok = m.group(0)
        low = tok.casefold()
        if low in ent or low in _INLINE_GRAMMAR_WORDS:
            continue
        out.add(low)
    for m in _INLINE_SERIES_NOUN_RE.finditer(cleaned):
        sv = m.group(1).casefold()
        if sv not in _NON_SERIES_FOLLOWERS:
            out.add(f"series:{sv}")
    return frozenset(out)


def _metric_signature(
    subj: _ClaimSubject,
    fig: Figure | None = None,
    *,
    extra_figs: Sequence[Figure] = (),
    is_target: bool = False,
    allow_pp_words: bool = False,
    allow_change_nouns: bool = False,
) -> frozenset[str]:
    """Closed stemmed residual signature for Strategy B and same-metric differences.

    Operands keep ALL non-grammar words (including Unicode letters, segment numbers like ``Level 2`` / ``Fund 1``,
    ``us``, ``other``, ``new``, ``growth``, ``increase``, ``ratio``, ``b1``, ``I``, ``net``, ``profit``, ``loss``).
    Target clauses use strictly ``subj.own_near`` (never ``mine_lead`` from an earlier clause!) and strip ONLY pure
    directional verbs/adverbs (`_INLINE_TARGET_DIR_WORDS`), NEVER metric nouns like `spread`, `gap`, `variance`,
    `swing`, or `growth` (H-1, M-2).
    """
    src_txt = (subj.own_near or subj.near) if is_target else subj.near
    ent = names_in(src_txt, sure=True) | owners_in(src_txt)
    cleaned = _strip_clause_literals(src_txt, fig=fig, extra_figs=extra_figs, strip_cadence=is_target)
    if is_target and allow_pp_words:
        cleaned = _INLINE_PP_RE.sub(" ", cleaned)
    ignore = set(_INLINE_GRAMMAR_WORDS) | ent
    if is_target:
        ignore |= _INLINE_CHANGE_WORDS if allow_change_nouns else _INLINE_TARGET_DIR_WORDS
    sig: set[str] = set()
    for m in re.finditer(r"[^\W_]+", cleaned):
        tok = m.group(0)
        low = tok.casefold()
        if low in ignore:
            continue
        sig.add(_stem(low) if low.isalpha() and len(low) >= 4 else low)
    for m in _INLINE_SERIES_NOUN_RE.finditer(cleaned):
        sv = m.group(1).casefold()
        if sv not in _NON_SERIES_FOLLOWERS:
            sig.add(f"series:{sv}")
    return frozenset(sig)


def _strategy_a_metric_compatible(
    op: str,
    target: Figure,
    target_subj: _ClaimSubject,
    f1: Figure,
    subj1: _ClaimSubject,
    meta1: _HitMeta,
    f2: Figure,
    subj2: _ClaimSubject,
    meta2: _HitMeta,
    *,
    identities: Sequence[CalculatorIdentity] = (),
    prev_matched_subj: _ClaimSubject | None = None,
    claim_text: str = "",
    pair_end: int = -1,
    target_start: int = -1,
    expr_trailing_gap: str = "",
) -> tuple[bool, CalculatorIdentity | None]:
    """Strictly verify target metric, exact residual tokens, claim+source periods, source compatibility, and sign for Strategy A ``a op b``.

    Named cross-metric identities come EXCLUSIVELY from governed ``CalculatorIdentity`` definitions (never a
    hardcoded domain allowlist); same-metric chronological differences remain purely domain-agnostic.
    """
    if (
        _has_forecast_annualize_or_bound(target_subj)
        or _has_forecast_annualize_or_bound(subj1)
        or _has_forecast_annualize_or_bound(subj2)
        or _has_trailing_qualifier(expr_trailing_gap)
        or _has_level_cue_before_target(target_subj, target)
    ):
        return False, None

    t_words = target_subj.close_mine
    want_up = bool(t_words & _INLINE_UP) and not bool(t_words & _INLINE_DOWN)
    want_down = bool(t_words & _INLINE_DOWN) and not bool(t_words & _INLINE_UP)
    has_dir_word = bool(t_words & (_INLINE_UP | _INLINE_DOWN))
    has_change_word = has_dir_word or bool(t_words & {"change", "changed", "delta", "diff", "difference"})

    if identities and not has_dir_word:
        for ident in identities:
            if ident.op != op:
                continue
            ident_keep = frozenset().union(*ident.target_tokens, *ident.lhs_tokens, *ident.rhs_tokens)
            st = _exact_clause_tokens(
                target_subj, target, extra_figs=(f1, f2), use_own=True, keep_tokens=ident_keep
            )
            if st not in ident.target_tokens:
                continue
            sa = _exact_clause_tokens(subj1, f1, keep_tokens=ident_keep)
            sb = _exact_clause_tokens(subj2, f2, keep_tokens=ident_keep)
            direct = sa in ident.lhs_tokens and sb in ident.rhs_tokens
            swapped = op in ("+", "*") and sa in ident.rhs_tokens and sb in ident.lhs_tokens
            if not (direct or swapped):
                continue
            f_lhs, f_rhs = (f1, f2) if direct else (f2, f1)
            if ident.guard == "rhs_gt_0" and f_rhs.value <= 0:
                continue
            if ident.guard == "rhs_ne_0" and f_rhs.value == 0:
                continue
            allow1 = frozenset().union(*(ident.lhs_tokens if direct else ident.rhs_tokens))
            allow2 = frozenset().union(*(ident.rhs_tokens if direct else ident.lhs_tokens))
            if not (
                _figure_matches_calc_kind(f_lhs, ident.lhs_kind)
                and _figure_matches_calc_kind(f_rhs, ident.rhs_kind)
                and _figure_matches_calc_kind(target, ident.output_kind)
            ):
                continue
            if op in ("+", "-"):
                if f1.kind != f2.kind or target.kind != f1.kind:
                    continue
                if (f1.currency or "") != (f2.currency or "") or (target.currency or "") != (
                    f1.currency or ""
                ):
                    continue
                if op == "+" and f1.kind != "amount":
                    continue
            elif op == "/":
                if f1.kind == "amount" and f2.kind == "amount" and (f1.currency or "") != (f2.currency or ""):
                    continue
            elif op == "*":
                if f1.currency and f2.currency and f1.currency != f2.currency:
                    continue
                expected_cur = f1.currency or f2.currency
                if expected_cur and target.currency and target.currency != expected_cur:
                    continue
            if not _same_period_or_undated(
                subj1, meta1, subj2, meta2, target_subj, require_annual_if_dated=ident.require_annual
            ):
                continue
            if _source_hits_compatible(
                meta1, meta2, same_metric=False, claim_allow1=allow1, claim_allow2=allow2
            ):
                return True, ident

    if op == "-":
        if target.kind != f1.kind or (target.currency or "") != (f1.currency or ""):
            return False, None
        sig1 = _metric_signature(subj1, f1, is_target=False)
        sig2 = _metric_signature(subj2, f2, is_target=False)
        sigt = _metric_signature(
            target_subj, target, extra_figs=(f1, f2), is_target=True, allow_change_nouns=True
        )
        if not (sig1 and sig1 == sig2 and (not sigt or sigt == sig1)):
            return False, None
        if not _source_hits_compatible(meta1, meta2, same_metric=True, claim_allow1=sig1, claim_allow2=sig1):
            return False, None
        if not sigt:
            if (
                prev_matched_subj is not None
                and _metric_signature(prev_matched_subj, is_target=False) != sig1
            ):
                return False, None
            if (
                claim_text
                and pair_end >= 0
                and target_start >= 0
                and not _gap_clean_for_trailing_delta(claim_text, pair_end, target_start, sig1)
            ):
                return False, None
        if not has_change_word:
            return False, None
        if bool(t_words & _INLINE_UP) and bool(t_words & _INLINE_DOWN):
            return False, None
        order = _chronological_order(subj1, subj2)
        if order == 0:
            return False, None
        if not _source_date_matches_claim(meta1, subj1.own_dates[0]) or not _source_date_matches_claim(
            meta2, subj2.own_dates[0]
        ):
            return False, None
        d_earlier = subj1.own_dates[0] if order < 0 else subj2.own_dates[0]
        d_later = subj2.own_dates[0] if order < 0 else subj1.own_dates[0]
        if target_subj.own_dates and not (
            len(target_subj.own_dates) == 1 and _same_date(target_subj.own_dates[0], d_later)
        ):
            return False, None
        if not _cadence_matches(target_subj, d_earlier, d_later):
            return False, None
        chrono_delta = (f2.value - f1.value) if order < 0 else (f1.value - f2.value)
        raw_clean = target.raw.lstrip()
        explicit_sign = (
            1 if raw_clean.startswith("+") else (-1 if raw_clean.startswith(("-", "−", "(")) else 0)
        )
        if want_up:
            return (chrono_delta > 0 and explicit_sign >= 0), None
        if want_down:
            return (chrono_delta < 0 and explicit_sign <= 0), None
        if explicit_sign > 0 and chrono_delta <= 0:
            return False, None
        if explicit_sign < 0 and chrono_delta >= 0:
            return False, None
        eval_delta = f1.value - f2.value
        return (not ((eval_delta > 0 and chrono_delta < 0) or (eval_delta < 0 and chrono_delta > 0))), None

    return False, None


def _try_inline_arithmetic(
    claim: Claim,
    matched_figs: Sequence[tuple[Figure, _ClaimSubject, EvidenceRef, _HitRef]],
    unmatched_figs: Sequence[tuple[Figure, _ClaimSubject]],
    *,
    identities: Sequence[CalculatorIdentity] = (),
    deadline: float | None = None,
) -> tuple[list[dict[str, Any]], tuple[int, ...]] | None:
    """Deterministically prove 1-2 derived figures in a claim from already-verified figures in the same claim."""
    from session_svc.claims.arithmetic import BadFormula, evaluate

    if len(matched_figs) < 2 or not unmatched_figs:
        return None

    text = _strip_cited_refs(claim.text, claim.cited)
    matched_pos: list[tuple[int, int, Figure, _ClaimSubject, EvidenceRef, _HitMeta]] = []
    for fig, subj, ref, hit_ref in matched_figs:
        s, e = subj.claim_span
        if s >= 0 and e > s:
            matched_pos.append((s, e, fig, subj, ref, _materialize_hit_meta(hit_ref, deadline=deadline)))
    matched_pos.sort(key=lambda item: item[0])
    all_fig_spans = sorted(
        [(s, e) for s, e, *_ in matched_pos]
        + [subj.claim_span for _, subj in unmatched_figs if subj.claim_span[0] >= 0]
    )

    explicit_exprs: list[
        tuple[
            int,
            int,
            Figure,
            _ClaimSubject,
            EvidenceRef,
            _HitMeta,
            str,
            Figure,
            _ClaimSubject,
            EvidenceRef,
            _HitMeta,
        ]
    ] = []
    for i in range(len(matched_pos) - 1):
        s1, e1, f1, subj1, r1, m1 = matched_pos[i]
        s2, e2, f2, subj2, r2, m2 = matched_pos[i + 1]
        between = text[e1:s2]
        m = _INLINE_BINOP_RE.match(between)
        if m:
            raw_op = m[1]
            op = "-" if raw_op == "−" else ("*" if raw_op == "×" else raw_op)
            if f1.currency and f2.currency and f1.currency != f2.currency:
                continue
            if op in ("+", "-") and (f1.kind != f2.kind or (f1.currency or "") != (f2.currency or "")):
                continue
            explicit_exprs.append((s1, e2, f1, subj1, r1, m1, op, f2, subj2, r2, m2))

    calcs: list[dict[str, Any]] = []
    used_calc_labels: set[int] = set()
    for target, subj in unmatched_figs:
        t_start, t_end = subj.claim_span
        target_names = names_in(subj.near) | owners_in(subj.near)
        prev_matched = max(
            (mp for mp in matched_pos if t_start >= 0 and mp[1] <= t_start),
            key=lambda mp: mp[1],
            default=None,
        )
        proved: dict[str, Any] | None = None

        if t_start >= 0:
            calc_known_toks = (
                frozenset().union(
                    *(frozenset().union(*i.target_tokens, *i.lhs_tokens, *i.rhs_tokens) for i in identities)
                )
                if identities
                else frozenset()
            )
            for expr_s, expr_e, f1, subj1, r1, m1, op, f2, subj2, r2, m2 in explicit_exprs:
                n1 = (names_in(subj1.near) | owners_in(subj1.near)) - calc_known_toks
                n2 = (names_in(subj2.near) | owners_in(subj2.near)) - calc_known_toks
                if n1 and n2 and n1 != n2:
                    continue
                allowed_names = n1 | n2 | (claim.about - calc_known_toks)
                tn_clean = target_names - calc_known_toks
                if tn_clean and allowed_names and not tn_clean <= allowed_names:
                    continue
                adjacent = False
                expr_close_end = expr_e
                if t_end <= expr_s:
                    gap = text[t_end:expr_s]
                    after_rest = text[expr_e:]
                    if _INLINE_BEFORE_PAREN_RE.match(gap) and after_rest.lstrip().startswith(")"):
                        adjacent = True
                        expr_close_end = expr_e + after_rest.index(")") + 1
                    elif _INLINE_EQ_BEFORE_RE.match(gap):
                        adjacent = True
                elif expr_e <= t_start:
                    gap = text[expr_e:t_start]
                    if _INLINE_EQ_AFTER_RE.match(gap):
                        adjacent = True
                if not adjacent:
                    continue
                expr_tgap = (
                    _trailing_gap_after_pos(text, expr_close_end, all_fig_spans) if t_end <= expr_s else ""
                )
                ok_a, matched_ident = _strategy_a_metric_compatible(
                    op,
                    target,
                    subj,
                    f1,
                    subj1,
                    m1,
                    f2,
                    subj2,
                    m2,
                    identities=identities,
                    prev_matched_subj=prev_matched[3] if prev_matched is not None else None,
                    claim_text=text,
                    pair_end=prev_matched[1] if prev_matched is not None else -1,
                    target_start=t_start,
                    expr_trailing_gap=expr_tgap,
                )
                if not ok_a:
                    continue
                expr = f"a {op} b"
                val_a, val_b = f1.value, f2.value
                eval_f1, eval_f2 = f1, f2
                scaled_pct = False
                if op in ("*", "/"):
                    if f1.kind == "percent":
                        val_a = f1.value / Decimal(100)
                        eval_f1 = replace(
                            f1, value=val_a, kind="amount", has_unit=False, step=f1.step / Decimal(100)
                        )
                        scaled_pct = True
                    elif f1.kind == "bps":
                        val_a = f1.value / Decimal(10_000)
                        eval_f1 = replace(
                            f1, value=val_a, kind="amount", has_unit=False, step=f1.step / Decimal(10_000)
                        )
                        scaled_pct = True
                    if f2.kind == "percent":
                        val_b = f2.value / Decimal(100)
                        eval_f2 = replace(
                            f2, value=val_b, kind="amount", has_unit=False, step=f2.step / Decimal(100)
                        )
                        scaled_pct = True
                    elif f2.kind == "bps":
                        val_b = f2.value / Decimal(10_000)
                        eval_f2 = replace(
                            f2, value=val_b, kind="amount", has_unit=False, step=f2.step / Decimal(10_000)
                        )
                        scaled_pct = True
                in_map = {"a": eval_f1, "b": eval_f2}
                try:
                    val = evaluate(expr, {"a": val_a, "b": val_b})
                except BadFormula:
                    continue
                if _equals(target, val, in_map, expr, [r1.quote, r2.quote], percent_inputs_scaled=scaled_pct):
                    proved = {
                        "figure": target.raw,
                        "expression": expr,
                        "inputs": [
                            {"name": "a", "value": f1.raw[:60], "evidence": r1.model_dump(exclude_none=True)},
                            {"name": "b", "value": f2.raw[:60], "evidence": r2.model_dump(exclude_none=True)},
                        ],
                        "result": _show(val),
                    }
                    if matched_ident is not None:
                        proved["calculator"] = matched_ident.calc_id
                        if matched_ident.calc_db_id:
                            proved["calculator_id"] = matched_ident.calc_db_id
                        used_calc_labels.update(matched_ident.label_ids)
                    break

        if (
            proved is None
            and not _has_forecast_annualize_or_bound(subj)
            and not _has_level_cue_before_target(subj, target)
            and not _measured_against_other(text, t_start, t_end)
        ):
            raw_clean = target.raw.lstrip()
            has_leading_plus = raw_clean.startswith("+") or (t_start > 0 and text[t_start - 1] == "+")
            explicit_sign = 1 if has_leading_plus else (-1 if raw_clean.startswith(("-", "−", "(")) else 0)
            want_up = bool(subj.close_mine & _INLINE_UP) and not bool(subj.close_mine & _INLINE_DOWN)
            want_down = bool(subj.close_mine & _INLINE_DOWN) and not bool(subj.close_mine & _INLINE_UP)
            has_change_cue = explicit_sign != 0 or want_up or want_down
            if has_change_cue and not (
                bool(subj.close_mine & _INLINE_UP) and bool(subj.close_mine & _INLINE_DOWN)
            ):
                groups: dict[
                    tuple[frozenset[str], frozenset[str], str, str, str],
                    list[tuple[tuple[int, int, int], int, int, Figure, _ClaimSubject, EvidenceRef, _HitMeta]],
                ] = {}
                for s_i, e_i, fig_i, subj_i, ref_i, meta_i in matched_pos:
                    if len(subj_i.own_dates) != 1 or _has_forecast_annualize_or_bound(subj_i):
                        continue
                    d_i = subj_i.own_dates[0]
                    if not _source_date_matches_claim(meta_i, d_i):
                        continue
                    gran_i = _date_granularity(d_i)
                    iv_i = _date_interval(d_i)
                    if gran_i is None or iv_i is None:
                        continue
                    sig_i = _metric_signature(subj_i, fig_i, is_target=False)
                    if not sig_i:
                        continue
                    ent_i = frozenset(names_in(subj_i.near, sure=True) | owners_in(subj_i.near))
                    groups.setdefault((sig_i, ent_i, fig_i.kind, fig_i.currency or "", gran_i), []).append(
                        (iv_i[0], s_i, e_i, fig_i, subj_i, ref_i, meta_i)
                    )

                for (sig_g, ent_g, kind_g, _cur_g, _gran_g), items in groups.items():
                    if len(items) < 2:
                        continue
                    if target_names:
                        if ent_g and target_names != ent_g:
                            continue
                        if not ent_g and claim.about and not target_names <= claim.about:
                            continue
                    sigt = _metric_signature(
                        subj, target, is_target=True, allow_pp_words=(kind_g == "percent")
                    )
                    if sigt:
                        if sigt != sig_g:
                            continue
                    else:
                        last_e = max(it[2] for it in items)
                        if t_start >= 0 and ";" in text[min(last_e, t_start) : max(last_e, t_start)]:
                            continue
                    items.sort(key=lambda it: it[0])
                    pair_items: (
                        tuple[
                            tuple[
                                tuple[int, int, int], int, int, Figure, _ClaimSubject, EvidenceRef, _HitMeta
                            ],
                            tuple[
                                tuple[int, int, int], int, int, Figure, _ClaimSubject, EvidenceRef, _HitMeta
                            ],
                        ]
                        | None
                    ) = None
                    if subj.own_dates:
                        if len(subj.own_dates) != 1:
                            continue
                        t_date = subj.own_dates[0]
                        if _target_date_is_base_ref(subj, t_date):
                            continue
                        later_idx = next(
                            (k for k, it in enumerate(items) if _same_date(it[4].own_dates[0], t_date)),
                            None,
                        )
                        if later_idx is None or later_idx == 0:
                            continue
                        e_it, l_it = items[later_idx - 1], items[later_idx]
                        if not _are_consecutive_periods(e_it[4].own_dates[0], l_it[4].own_dates[0]):
                            continue
                        pair_items = (e_it, l_it)
                    else:
                        if len(items) != 2:
                            continue
                        e_it, l_it = items[0], items[1]
                        if _chronological_order(e_it[4], l_it[4]) != -1:
                            continue
                        pair_items = (e_it, l_it)

                    if not _source_hits_compatible(
                        pair_items[0][6],
                        pair_items[1][6],
                        same_metric=True,
                        claim_allow1=sig_g,
                        claim_allow2=sig_g,
                    ):
                        continue
                    if not sigt:
                        if prev_matched is None or prev_matched[0] not in (
                            pair_items[0][1],
                            pair_items[1][1],
                        ):
                            continue
                        pair_last_end = max(pair_items[0][2], pair_items[1][2])
                        if t_start < 0 or not _gap_clean_for_trailing_delta(
                            text,
                            pair_last_end,
                            t_start,
                            sig_g,
                            allow_pp_words=(kind_g == "percent"),
                        ):
                            continue
                    fa, earlier_subj, ra = pair_items[0][3], pair_items[0][4], pair_items[0][5]
                    fb, later_subj, rb = pair_items[1][3], pair_items[1][4], pair_items[1][5]
                    if not _cadence_matches(subj, earlier_subj.own_dates[0], later_subj.own_dates[0]):
                        continue
                    candidates: list[str] = []
                    if fa.kind == "percent":
                        if target.kind == "percent" and _INLINE_PP_RE.search(subj.near):
                            candidates.append("b - a")
                        elif target.kind == "bps":
                            candidates.append("(b - a) * 10000")
                    else:
                        if target.kind == "bps" or _INLINE_PP_RE.search(subj.near):
                            continue
                        if target.kind == fa.kind and (target.currency or "") == (fa.currency or ""):
                            candidates.append("b - a")
                        if target.kind == "percent" and not target.currency and fa.value > 0:
                            candidates.append("(b - a) / a")
                    for expr in candidates:
                        try:
                            val = evaluate(expr, {"a": fa.value, "b": fb.value})
                        except BadFormula:
                            continue
                        if want_up:
                            if val <= 0 or explicit_sign < 0:
                                continue
                            ok = _equals(target, val, {"a": fa, "b": fb}, expr, [ra.quote, rb.quote])
                        elif want_down:
                            if val >= 0 or explicit_sign > 0:
                                continue
                            if explicit_sign == 0:
                                if target.value <= 0:
                                    continue
                                ok = _equals(target, -val, {"a": fa, "b": fb}, expr, [ra.quote, rb.quote])
                            else:
                                ok = _equals(target, val, {"a": fa, "b": fb}, expr, [ra.quote, rb.quote])
                        else:
                            if (
                                explicit_sign == 0
                                or (explicit_sign > 0 and val <= 0)
                                or (explicit_sign < 0 and val >= 0)
                            ):
                                continue
                            ok = _equals(target, val, {"a": fa, "b": fb}, expr, [ra.quote, rb.quote])
                        if ok:
                            proved = {
                                "figure": target.raw,
                                "expression": expr,
                                "inputs": [
                                    {
                                        "name": "a",
                                        "value": fa.raw[:60],
                                        "evidence": ra.model_dump(exclude_none=True),
                                    },
                                    {
                                        "name": "b",
                                        "value": fb.raw[:60],
                                        "evidence": rb.model_dump(exclude_none=True),
                                    },
                                ],
                                "result": _show(val),
                            }
                            break
                    if proved is not None:
                        break

        if proved is None:
            return None
        calcs.append(proved)
    return calcs, tuple(sorted(used_calc_labels))


def _names(s: Source, cited: str) -> bool:
    return (
        cited in (s.object_ref, s.artifact_id)
        or s.object_ref.startswith(f"{cited}#")
        or s.doc.endswith(f":{cited}")
    )


_HEADING_BOLD_RE = re.compile(
    r"^(?:\*{1,3}([^*\n]{1,120})\*{1,3}|__{1,2}([^_\n]{1,120})__{1,2})(?:[ \t]+(\([^)\n]{1,40}\)))?:?$"
)
_HEADING_NUM_RE = re.compile(r"^(?:\d+(?:\.\d+)*[.)][ \t]+)([^\n|]{1,120})$")
_HEADING_SETEXT_RE = re.compile(r"^(?:=+|-+)$")
_PLAIN_TITLE_LINE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 &/'’().,:#–—-]{0,120}$")
_TABLE_RULE_ROW_RE = re.compile(r"^\|?[ \t]*:?-{2,}:?[ \t]*(?:\|[ \t]*:?-{2,}:?[ \t]*)*\|?$")


def _parse_atx_heading(raw: str) -> tuple[int, str] | None:
    """H1: Strictly O(N) ATX heading parser (no regex backtracking on spaces or `#` runs)."""
    s = raw.lstrip(" \t")
    if not s.startswith("#"):
        return None
    hashes = 0
    while hashes < len(s) and hashes < 7 and s[hashes] == "#":
        hashes += 1
    if hashes > 6 or hashes >= len(s) or s[hashes] not in (" ", "\t"):
        return None
    title = s[hashes:].strip(" \t")
    if title.endswith("#"):
        trimmed = title.rstrip("#")
        if not trimmed or trimmed[-1] in (" ", "\t"):
            title = trimmed.strip(" \t")
    return (hashes, title) if title else None


def _build_heading_index(text: str) -> tuple[list[int], list[tuple[str, ...]], list[int]]:
    """H1 + H2 + Medium 5: Strictly O(N) once-per-passage heading index for O(log H) lookup.

    Recognizes ATX `#`, setext (`===`/`---`), bold/italic/underscore headings (`**Store 1042**`, `*Retail*`,
    `***Retail***`, `__Retail__`), numbered section headers (`1. Fund 1`, `Tranche 2.1`), and standalone plain
    titles — NEVER dropping numbered/decimal/percentage section titles (only rejecting sentence-like lines ending
    with `.`/`!`/`?` or currency amounts).
    """
    ends: list[int] = []
    paths: list[tuple[str, ...]] = []
    starts: list[int] = []
    stack: list[tuple[int, str]] = []
    raw_lines = text.splitlines(keepends=True)
    line_starts: list[int] = []
    pos = 0
    for rl in raw_lines:
        line_starts.append(pos)
        pos += len(rl)
    n = len(raw_lines)
    for i, rl in enumerate(raw_lines):
        raw = rl.rstrip("\r\n")
        ln = raw.strip()
        if not ln or "|" in ln:
            continue
        ln_start = line_starts[i]
        ln_end = ln_start + len(rl)
        atx = _parse_atx_heading(raw)
        if atx is not None:
            lvl, title = atx
            while stack and stack[-1][0] >= lvl:
                stack.pop()
            stack.append((lvl, title))
            ends.append(ln_end)
            paths.append(tuple(t for _, t in stack))
            starts.append(ln_start)
            continue
        if i + 1 < n:
            nxt_ln_s = raw_lines[i + 1].strip()
            if (
                nxt_ln_s
                and len(nxt_ln_s) <= 200
                and _HEADING_SETEXT_RE.match(nxt_ln_s)
                and not _HEADING_SETEXT_RE.match(ln)
            ):
                lvl = 1 if nxt_ln_s.startswith("=") else 2
                while stack and stack[-1][0] >= lvl:
                    stack.pop()
                stack.append((lvl, ln))
                ends.append(line_starts[i + 1] + len(raw_lines[i + 1]))
                paths.append(tuple(t for _, t in stack))
                starts.append(ln_start)
                continue
        if len(ln) > 200 or _HEADING_SETEXT_RE.match(ln):
            continue
        prev_s = raw_lines[i - 1].strip() if i > 0 else ""
        prev_blank = i == 0 or not prev_s
        prev_incomplete = (
            (not prev_blank)
            and not prev_s.endswith((".", "!", "?"))
            and "|" not in prev_s
            and not prev_s.startswith("#")
        )
        has_following_content = any(raw_lines[j].strip() for j in range(i + 1, n))
        m_bold = _HEADING_BOLD_RE.match(ln)
        if m_bold and has_following_content and not prev_incomplete:
            base = (m_bold.group(1) or m_bold.group(2) or "").strip()
            suffix = f" {m_bold.group(3).strip()}" if m_bold.group(3) else ""
            title = f"{base}{suffix}".strip()
            if title and not title.endswith((".", "!", "?")) and not _PURE_UNIT_CAPTION_RE.match(title):
                while stack and stack[-1][0] >= 7:
                    stack.pop()
                stack.append((7, title))
                ends.append(ln_end)
                paths.append(tuple(t for _, t in stack))
                starts.append(ln_start)
                continue
        m_num = _HEADING_NUM_RE.match(ln)
        if m_num and has_following_content and not prev_incomplete and not ln.endswith((".", "!", "?")):
            title = m_num.group(1).strip().rstrip(":")
            if title and any(c.isalpha() for c in title) and not _PURE_UNIT_CAPTION_RE.match(title):
                while stack and stack[-1][0] >= 7:
                    stack.pop()
                stack.append((7, title))
                ends.append(ln_end)
                paths.append(tuple(t for _, t in stack))
                starts.append(ln_start)
                continue
        if (
            prev_blank
            and len(ln) <= 120
            and any(c.isalpha() for c in ln)
            and not ln.endswith((".", "!", "?"))
            and not _PURE_UNIT_CAPTION_RE.match(ln)
            and _PLAIN_TITLE_LINE_RE.match(ln)
            and not any(f.has_currency for f in figures_in(ln))
        ):
            nxt_idx = i + 1
            while nxt_idx < n and not raw_lines[nxt_idx].strip():
                nxt_idx += 1
            if nxt_idx < n:
                nxt_ln = raw_lines[nxt_idx].strip()
                if (
                    "|" in nxt_ln
                    or nxt_idx > i + 1
                    or nxt_ln.endswith(".")
                    or nxt_ln.startswith(("#", "**", "__", "-", "*"))
                ):
                    while stack and stack[-1][0] >= 8:
                        stack.pop()
                    stack.append((8, ln.rstrip(":")))
                    ends.append(ln_end)
                    paths.append(tuple(t for _, t in stack))
                    starts.append(ln_start)
    return ends, paths, starts


def _heading_path_at(text: str, pos: int) -> tuple[str, ...]:
    ends, paths, _ = _build_heading_index(text)
    idx = bisect_right(ends, pos) - 1
    return paths[idx] if idx >= 0 else ()


@dataclass(frozen=True)
class _TableBlock:
    table_start: int
    captions: tuple[str, ...]
    non_data_prefix: tuple[int, ...]
    top_col_subheaders: tuple[tuple[str, ...], ...]
    row_sec_rows: tuple[tuple[tuple[str, ...], ...], ...]
    col_is_hdr_val: tuple[bool, ...]
    label_counts: dict[str, int]
    footnotes: tuple[str, ...] = ()


@dataclass(frozen=True)
class _TableBlockIndex:
    blocks: tuple[_TableBlock, ...]
    row_lookup: dict[int, tuple[int, int]]


_PURE_NUMERIC_CELL_RE = re.compile(
    r"^(?:[-—–]+|n/?a|n\.a\.|nil|nm|n\.m\.|"
    r"\(?\s*(?:(?:US|CA|AU|HK|NZ|SG|USD|EUR|GBP|CHF|JPY|CAD|AUD)?[$€£¥]|[+\-−])?\s*"
    r"\d[\d,]*(?:\.\d+)?\s*(?:%|bps|bp|x|times|turns?|[kmbt]n?|mm)?\s*\)?)$",
    re.IGNORECASE,
)
_EXPLICIT_VALUE_CELL_RE = re.compile(
    r"^(?:[-—–]+|n/?a|n\.a\.|nil|nm|n\.m\.|"
    r"\(?\s*(?:(?:US|CA|AU|HK|NZ|SG|USD|EUR|GBP|CHF|JPY|CAD|AUD)?[$€£¥])\s*[+\-−]?\s*\d[\d,]*(?:\.\d+)?\s*(?:[kmbt]n?|mm)?\s*\)?|"
    r"\(?\s*[+\-−]?\s*\d[\d,]*(?:\.\d+)?\s*(?:%|bps|bp|x|times|turns?|[kmbt]n?|mm)\s*\)?)$",
    re.IGNORECASE,
)
_BARE_YEAR_CELL_RE = re.compile(r"^(?:19|20)\d\d$")


def _is_pure_metric_value_cell(cell: str) -> bool:
    s = cell.strip()
    if not s:
        return True
    return bool(_PURE_NUMERIC_CELL_RE.fullmatch(s))


def _is_explicit_metric_value_cell(cell: str) -> bool:
    s = cell.strip()
    if not s:
        return True
    return bool(_EXPLICIT_VALUE_CELL_RE.fullmatch(s))


def _is_table_cells_data_row(cells: tuple[str, ...]) -> bool:
    """Fast O(cols) check: True only for ordinary metric data rows (at least one non-date numeric value in
    `cells[1:]`, and not a merged-cell banner where every cell repeats column 0)."""
    if len(cells) < 2:
        return False
    c0 = cells[0].strip()
    rest = [c.strip() for c in cells[1:]]
    if c0 and all(c.casefold() == c0.casefold() for c in rest):
        return False
    for c in rest:
        if not c or not any(ch.isdigit() for ch in c):
            continue
        if _PURE_NUMERIC_CELL_RE.fullmatch(c) and not _BARE_YEAR_CELL_RE.fullmatch(c) and not c.strip("-—–"):
            continue
        if _PURE_NUMERIC_CELL_RE.fullmatch(c) and not _BARE_YEAR_CELL_RE.fullmatch(c):
            return True
        if figures_in(_DURATION_PHRASE_RE.sub(" ", _strip_dates_only(c))):
            return True
    return False


def _table_captions_above(text: str, table_start: int) -> tuple[str, ...]:
    """O(1) per table: collect up to 3 non-empty non-heading caption lines directly above `table_start`."""
    if table_start <= 0:
        return ()
    lo = max(0, table_start - 1024)
    prev_chunk = text[lo:table_start]
    prev_lines = prev_chunk.splitlines()
    caps: list[str] = []
    blanks = 0
    for raw_ln in reversed(prev_lines):
        cln = raw_ln.strip()
        if not cln:
            blanks += 1
            if blanks >= 2:
                break
        elif cln.startswith("#") or "|" in cln or "\t" in raw_ln:
            break
        elif cln.endswith("."):
            blanks = 0
        else:
            caps.append(cln)
            blanks = 0
            if len(caps) >= 3:
                break
    caps.reverse()
    return tuple(caps)


def _extract_col_subheaders_from_chunk(chunk_text: str) -> list[tuple[str, ...]]:
    """H-1: Extract non-data column sub-header rows (including standalone 1-line `| US | EU |` chunks created when
    real spreadsheet uploads split around blank rows) while ignoring pure date-header rows (`Metric | 2023 | 2024`)."""
    out: list[tuple[str, ...]] = []
    eh_tables = parse_tables(chunk_text)
    if eh_tables.rows:
        last_col_sub: tuple[str, ...] | None = None
        seen_data = False
        for eh_pr in eh_tables.rows:
            cells = eh_pr.ctx.cells
            if _is_table_cells_data_row(cells):
                seen_data = True
                continue
            if any(c.strip() for c in cells[1:]) and any(_norm_scope_tokens(c) for c in cells[1:]):
                if not seen_data and len(out) < 4:
                    out.append(cells)
                last_col_sub = cells
        if last_col_sub is not None and last_col_sub not in out:
            out.append(last_col_sub)
    else:
        for raw_ln in chunk_text.splitlines():
            ln = raw_ln.strip()
            if not ln or _TABLE_RULE_ROW_RE.match(ln):
                continue
            cs = split_table_cells(raw_ln)
            if not cs or len(cs) < 2:
                continue
            cells = tuple(cs)
            if _is_table_cells_data_row(cells):
                continue
            if (
                any(c.strip() for c in cells[1:])
                and any(_norm_scope_tokens(c) for c in cells[1:])
                and cells not in out
                and len(out) < 4
            ):
                out.append(cells)
    return out


def _table_footnotes_below(text: str, table_end: int) -> tuple[str, ...]:
    """M-3: Collect non-heading, non-table footnote/note lines sitting directly underneath a table (up to the next
    table or heading)."""
    if table_end < 0 or table_end >= len(text):
        return ()
    tail = text[table_end : min(len(text), table_end + 4_096)]
    out: list[str] = []
    for raw_ln in tail.splitlines():
        ln = raw_ln.strip()
        if not ln:
            continue
        if ln.startswith("#") or "|" in ln or "\t" in ln:
            break
        out.append(ln)
        if len(out) >= 8:
            break
    return tuple(out)


def _is_pure_unit_subrow(cells: tuple[str, ...]) -> bool:
    """L-1: True when `cells[1:]` holds only unit markers (`$M`, `%`, `$000s`) so it never overwrites `| | US | EU |`."""
    non_empty = [c.strip() for c in cells[1:] if c.strip()]
    return bool(non_empty) and all(_PURE_UNIT_CAPTION_RE.match(c) for c in non_empty)


def _build_table_block_index(
    text: str,
    tables: TableIndex | None,
    *,
    extra_header: str = "",
    preceding_col_subs: Sequence[tuple[str, ...]] = (),
    preceding_sheet_texts: Sequence[str] = (),
    deadline: float | None = None,
) -> _TableBlockIndex:
    """H-1 + H-2 + M-1 + M-3 + L-1 + L-3: Build table-block index directly from `TableIndex.rows` in O(R) time &
    O(R) memory, inheriting order-independent uncapped `preceding_col_subs`, updating `row_lookup` atomically after
    `blocks.append` (M-1), keeping scope sub-headers across unit rows & >3 section rows (L-1), and collecting table
    footnotes underneath (M-3)."""
    if tables is None or not tables.rows:
        return _TableBlockIndex((), {})

    eh_top_subs: list[tuple[str, ...]] = list(preceding_col_subs)
    if not eh_top_subs:
        prev_chunks: list[str] = (
            list(preceding_sheet_texts) if preceding_sheet_texts else ([extra_header] if extra_header else [])
        )
        for ch_txt in prev_chunks:
            if not ch_txt:
                continue
            for sub_r in _extract_col_subheaders_from_chunk(ch_txt):
                if sub_r not in eh_top_subs:
                    eh_top_subs.append(sub_r)

    grouped: dict[int, list[Any]] = {}
    order: list[int] = []
    for pr in tables.rows:
        if pr.table_idx not in grouped:
            grouped[pr.table_idx] = []
            order.append(pr.table_idx)
        grouped[pr.table_idx].append(pr)

    blocks: list[_TableBlock] = []
    row_lookup: dict[int, tuple[int, int]] = {}
    for orig_tidx in order:
        if deadline is not None and time.monotonic() >= deadline:
            break
        t_rows = grouped[orig_tidx]
        t_idx = len(blocks)
        t_start = t_rows[0].table_start
        t_end = t_rows[-1].line_end
        caps = _table_captions_above(text, t_start)
        fnotes = _table_footnotes_below(text, t_end)
        cols = t_rows[0].ctx.columns
        col_hdrs = t_rows[0].ctx.col_headers
        col_is_hdr_val = tuple(
            ci > 0 and (bool(dates_in(c)) or (ci < len(col_hdrs) and bool(col_hdrs[ci])))
            for ci, c in enumerate(cols)
        )

        prefix: list[int] = [0]
        top_col_subs: list[tuple[str, ...]] = list(eh_top_subs) if (t_idx == 0 and eh_top_subs) else []
        top_col_subs_seen: set[tuple[str, ...]] = set(top_col_subs)
        seen_data = False
        cur_nd_run: list[tuple[str, ...]] = []
        active_col_sub_rows: list[tuple[str, ...]] = []
        active_col_sub_seen: set[tuple[str, ...]] = set()
        frozen_sec: tuple[tuple[str, ...], ...] = ()
        row_sec_rows: list[tuple[tuple[str, ...], ...]] = []
        label_counts: dict[str, int] = {}
        blk_lookup: dict[int, tuple[int, int]] = {}
        timed_out = False

        for r_idx, pr in enumerate(t_rows):
            if (r_idx & 255) == 0 and deadline is not None and time.monotonic() >= deadline:
                timed_out = True
                break
            blk_lookup[pr.line_start] = (t_idx, r_idx)
            cells = pr.ctx.cells
            is_data = _is_table_cells_data_row(cells)
            prefix.append(prefix[-1] + (0 if is_data else 1))
            if not is_data:
                if any(c.strip() for c in cells[1:]):
                    if not seen_data and cells not in top_col_subs_seen and len(top_col_subs) < 64:
                        top_col_subs_seen.add(cells)
                        top_col_subs.append(cells)
                    if (
                        not _is_pure_unit_subrow(cells)
                        and cells not in active_col_sub_seen
                        and len(active_col_sub_rows) < 64
                    ):
                        active_col_sub_seen.add(cells)
                        active_col_sub_rows.append(cells)
                cur_nd_run.append(cells)
                if len(cur_nd_run) > 3:
                    cur_nd_run = cur_nd_run[-3:]
                row_sec_rows.append(())
            else:
                if cur_nd_run:
                    merged_sec = [r for r in active_col_sub_rows if r not in cur_nd_run] + list(cur_nd_run)
                    frozen_sec = tuple(merged_sec)
                    cur_nd_run = []
                seen_data = True
                row_sec_rows.append(frozen_sec)
                lbl_key = " ".join(pr.ctx.row_label.split()).casefold() if pr.ctx.row_label else ""
                if lbl_key:
                    label_counts[lbl_key] = label_counts.get(lbl_key, 0) + 1

        if timed_out:
            return _TableBlockIndex(tuple(blocks), row_lookup)

        blocks.append(
            _TableBlock(
                table_start=t_start,
                captions=caps,
                non_data_prefix=tuple(prefix),
                top_col_subheaders=tuple(top_col_subs),
                row_sec_rows=tuple(row_sec_rows),
                col_is_hdr_val=col_is_hdr_val,
                label_counts=label_counts,
                footnotes=fnotes,
            )
        )
        row_lookup.update(blk_lookup)
    return _TableBlockIndex(tuple(blocks), row_lookup)


def _hit_sentence_bounds(
    text: str, start: int, end: int, *, sec_lo: int, sec_hi: int
) -> tuple[str, str, tuple[int, int]]:
    """M-1 + M-3: Return `(lead_in_prefix, full_sentence, (sent_lo, sent_hi))`, expanding across single-newline
    prose line wraps (`Cash was $100M\\nAt the wholesale arm, up 5%.`, `$250M in FY2024\\nPro forma for the $30M Acme
    deal.`, numbered continuations `1. at the wholesale arm`, tab-indented `- at the...`, and bold `**Wholesale arm only**`)."""
    line_lo = text.rfind("\n", sec_lo, start) + 1
    line_lo = max(line_lo, sec_lo)
    line_hi = text.find("\n", end, sec_hi)
    line_hi = sec_hi if line_hi < 0 else line_hi
    if "|" in text[line_lo:line_hi] or "\t" in text[line_lo:line_hi].strip():
        return "", "", (line_lo, line_hi)

    para_lo = line_lo
    while para_lo > sec_lo:
        prev_end = para_lo - 1
        prev_lo = text.rfind("\n", sec_lo, prev_end) + 1
        prev_lo = max(prev_lo, sec_lo)
        prev_ln = text[prev_lo:prev_end].strip()
        if not prev_ln or "|" in prev_ln or "\t" in prev_ln or prev_ln.startswith("#"):
            break
        if prev_ln.endswith((".", "!", "?")):
            break
        para_lo = prev_lo

    starts_as_bullet = text[line_lo:line_hi].lstrip().startswith(("- ", "* ", "• "))
    para_hi = line_hi
    while para_hi < sec_hi:
        cur_ln = text[para_lo:para_hi].rstrip()
        if cur_ln.endswith((".", "!", "?")):
            break
        nxt_start = para_hi + 1
        if nxt_start >= sec_hi:
            break
        nxt_end = text.find("\n", nxt_start, sec_hi)
        nxt_end = sec_hi if nxt_end < 0 else nxt_end
        nxt_ln = text[nxt_start:nxt_end].strip()
        if not nxt_ln or "|" in nxt_ln or "\t" in nxt_ln or nxt_ln.startswith("#"):
            break
        is_bullet_nxt = nxt_ln.startswith(("- ", "* ", "• "))
        if is_bullet_nxt:
            bullet_body = nxt_ln[2:].strip()
            if starts_as_bullet or (
                bullet_body and _CLEAN_METRIC_CLAUSE_RE.fullmatch(bullet_body.rstrip(".!?").strip())
            ):
                break
        elif _CLEAN_METRIC_CLAUSE_RE.fullmatch(nxt_ln.rstrip(".!?").strip()) or re.match(
            r"^[A-Za-z][A-Za-z0-9 &/'’()-]{0,35}\s*:\s*[$€£¥+\-−]?\d", nxt_ln
        ):
            break
        para_hi = nxt_end

    sent_lo = max((m.end() for m in _SENT_BREAK_RE.finditer(text, para_lo, start)), default=para_lo)
    stop = _SENT_STOP_RE.search(text, end, para_hi)
    sent_hi = stop.end() if stop else para_hi
    full_sent = text[sent_lo:sent_hi].strip()
    first_fig = next(
        (
            f
            for f in figures_in(full_sent)
            if f.has_unit or f.has_currency or f.kind != "amount" or f.step < 1 or abs(f.value) >= 1000
        ),
        None,
    )
    hit_sent = (full_sent[: first_fig.start] if first_fig is not None else full_sent).strip()
    return hit_sent, full_sent, (sent_lo, sent_hi)


def _materialize_hit_meta(href: _HitRef, *, deadline: float | None = None) -> _HitMeta:
    """H-1 + H-2 + M-1 + M-2 + M-3 + M-5: Lazily materialize `_HitMeta` using cached O(1)/O(log H) indices."""
    if href.passage is None or href.hit is None or href.hit_info is None:
        return _HitMeta()
    p = href.passage
    s = p.source
    hit = href.hit
    hit_info = href.hit_info
    cell_ctx = href.cell_ctx
    col_name = (
        cell_ctx.columns[cell_ctx.col_index]
        if (
            cell_ctx is not None
            and cell_ctx.col_index is not None
            and cell_ctx.col_index < len(cell_ctx.columns)
        )
        else ""
    )
    row_label = cell_ctx.row_label if cell_ctx is not None else ""
    if cell_ctx is not None:
        (
            tbl_start,
            tbl_idx,
            row_idx,
            tbl_caps,
            non_data_pref,
            top_col_subs,
            sec_rows,
            col_is_hdr_val,
            lbl_dup,
            tbl_footnotes,
        ) = p.table_block_info(hit.start, row_label, deadline=deadline)
    else:
        tbl_start, tbl_idx, row_idx, tbl_caps, non_data_pref = -1, -1, -1, (), ()
        top_col_subs, sec_rows, col_is_hdr_val, lbl_dup, tbl_footnotes = (), (), (), False, ()

    non_metric_cells: list[tuple[int, str]] = []
    if cell_ctx is not None and cell_ctx.cells:
        for ci, cval in enumerate(cell_ctx.cells):
            if ci == 0 or ci == cell_ctx.col_index:
                continue
            cv = cval.strip()
            if not cv:
                continue
            hdr_val = ci < len(col_is_hdr_val) and col_is_hdr_val[ci]
            if hdr_val and _is_pure_metric_value_cell(cv):
                continue
            if _is_explicit_metric_value_cell(cv):
                continue
            non_metric_cells.append((ci, cv))

    col_subs: list[str] = []
    sec_banners: list[str] = []
    if cell_ctx is not None:
        seen_sub_rows: set[tuple[str, ...]] = set()
        for sub_r in (*top_col_subs, *sec_rows):
            if sub_r in seen_sub_rows:
                continue
            seen_sub_rows.add(sub_r)
            if cell_ctx.col_index is not None and cell_ctx.col_index < len(sub_r):
                sc = sub_r[cell_ctx.col_index].strip()
                if sc:
                    col_subs.append(sc)
        for sub_r in sec_rows:
            if sub_r and sub_r[0].strip():
                sec_banners.append(sub_r[0].strip())

    hpath, sec_lo, sec_hi = p.heading_context_at(hit.start)
    loc_frag = s.object_ref.split("#", 1)[1] if "#" in s.object_ref else ""
    sheet_or_loc = "|".join(
        x
        for x in (
            f"sheet={s.sheet}" if s.sheet else "",
            f"page={s.page}" if s.page is not None else "",
            loc_frag,
        )
        if x
    )
    hit_sent, full_sent, sent_bounds = _hit_sentence_bounds(
        s.text, hit.start, hit.end, sec_lo=sec_lo, sec_hi=sec_hi
    )
    raw_col_name = col_name
    raw_row_label = row_label
    value_marker = ""
    if cell_ctx is not None:
        raw_line_lo = s.text.rfind("\n", 0, hit.start) + 1
        raw_line_hi = s.text.find("\n", hit.end)
        raw_line = s.text[raw_line_lo : (len(s.text) if raw_line_hi < 0 else raw_line_hi)]
        raw_row_cells = split_table_cells(raw_line)
        if raw_row_cells:
            if raw_row_cells[0].strip() and " ".join(fold_width(raw_row_cells[0]).split()) == " ".join(
                fold_width(row_label).split()
            ):
                raw_row_label = raw_row_cells[0].strip()
            if (
                cell_ctx.col_index is not None
                and cell_ctx.col_index < len(raw_row_cells)
                and cell_ctx.col_index < len(cell_ctx.cells)
                and " ".join(fold_width(raw_row_cells[cell_ctx.col_index]).split())
                == " ".join(fold_width(cell_ctx.cells[cell_ctx.col_index]).split())
            ):
                c_strip = raw_row_cells[cell_ctx.col_index].strip()
                vm = _FOOTNOTE_MARKER_RE.search(c_strip)
                if vm is not None and vm.start() > 0:
                    value_marker = vm.group(0).strip()
        if not value_marker and cell_ctx.col_index is not None and cell_ctx.col_index < len(cell_ctx.cells):
            c_strip = cell_ctx.cells[cell_ctx.col_index].strip()
            vm = _FOOTNOTE_MARKER_RE.search(c_strip)
            if vm is not None and vm.start() > 0:
                value_marker = vm.group(0).strip()
        if cell_ctx.col_index is not None:
            want_cols = tuple(" ".join(fold_width(c).split()) for c in cell_ctx.columns)
            cand_lines: list[str] = []
            if tbl_start >= 0:
                win_lo = s.text.rfind("\n", 0, max(0, tbl_start - 1)) + 1
                win_hi = s.text.find("\n", min(len(s.text), tbl_start + 512))
                cand_lines.extend(s.text[win_lo : (len(s.text) if win_hi < 0 else win_hi)].splitlines())
            if p.extra_header:
                cand_lines.extend(p.extra_header.splitlines())
            for cand_ln in cand_lines:
                if "|" not in cand_ln and "\t" not in cand_ln.strip():
                    continue
                rcells = split_table_cells(cand_ln)
                if (
                    rcells
                    and len(rcells) == len(want_cols)
                    and cell_ctx.col_index < len(rcells)
                    and tuple(" ".join(fold_width(c).split()) for c in rcells) == want_cols
                ):
                    raw_col_name = rcells[cell_ctx.col_index].strip()
                    break
    else:
        vm = _PROSE_VALUE_MARKER_RE.match(s.text[hit.end : hit.end + 12])
        if vm is not None:
            value_marker = vm.group(0).strip()
    if not value_marker and hit.start > 0:
        pre_win = s.text[max(0, hit.start - 18) : hit.start]
        pm = _PRE_VALUE_APPROX_RE.search(pre_win)
        if pm is not None:
            value_marker = pm.group(0).strip()
    return _HitMeta(
        src_dates=href.src_dates,
        near=hit_info.near,
        near_raw_fig=hit.raw,
        hit_start=hit.start,
        hit_end=hit.end,
        source_text=s.text,
        hit_sentence=hit_sent,
        hit_full_sentence=full_sent,
        hit_sent_bounds=sent_bounds,
        sec_bounds=(sec_lo, sec_hi),
        passage_has_subannual=p.has_subannual_cue(deadline=deadline),
        passage_scope_fp=p.passage_scope_fp(),
        passage_dates=p.passage_dates_fp(),
        passage_note_dates=p.passage_note_dates_fp(),
        doc_all_texts=tuple(t for _, _, t in p.doc_all_entries) if p.doc_all_entries else (s.text,),
        doc_all_entries=p.doc_all_entries
        if p.doc_all_entries
        else ((s.title, _base_sheet_name(s.sheet), s.text),),
        table_footnotes=tbl_footnotes,
        value_marker=value_marker,
        heading=hpath[-1] if hpath else "",
        heading_path=hpath,
        in_table=cell_ctx is not None,
        col_name=raw_col_name,
        row_label=raw_row_label,
        non_metric_cells=tuple(non_metric_cells),
        table_col_subheaders=tuple(col_subs),
        table_sec_banners=tuple(sec_banners),
        table_row_label_dup=lbl_dup,
        doc=s.doc or f"{s.server}:{s.object_ref.split('#', 1)[0]}",
        title=s.title,
        sheet=s.sheet or "",
        source_idx=href.src_idx,
        sheet_or_loc=sheet_or_loc,
        table_start=tbl_start,
        table_idx=tbl_idx,
        row_idx=row_idx,
        table_non_data_prefix=non_data_pref,
        table_captions=tbl_caps,
        table_corner=cell_ctx.columns[0] if (cell_ctx is not None and cell_ctx.columns) else "",
        table_cols=tuple(cell_ctx.columns) if cell_ctx is not None else (),
        passage_entities=p.passage_entities(),
    )


def _find_figure(
    part: Figure,
    subj: _ClaimSubject,
    passages: Sequence[ReadySource],
    *,
    about: frozenset[str] = frozenset(),
    deadline: float | None = None,
) -> tuple[EvidenceRef | None, tuple[DateMention, ...], _HitRef]:
    if "about" not in subj.bounds:
        part = replace(part, step=min(part.step, abs(part.value) / 10))
    for src_idx, p in enumerate(passages):
        if deadline is not None and time.monotonic() >= deadline:
            return None, (), _HitRef()
        s = p.source
        cands = p.candidate_figures(part)
        if not cands:
            continue
        hits = matching_figures(part, cands)
        if not hits:
            continue
        if s.server == "sandbox" and not _sandbox_code_provenance_ok(s.code, part, deadline=deadline):
            continue
        for hit in hits:
            hit_info = p.hit_subject(hit, is_figure=True)
            if (
                _subjects_match(subj, hit_info)
                and _same_period(subj, p, hit, hit_info)
                and _same_looseness(subj, p, hit)
                and _stands_for_itself(subj, p, hit)
                and _same_thing(subj, about, p, hit, hit_info)
                and not _part_of_the_year(subj, p, hit, hit_info, deadline=deadline)
            ):
                cell_ctx = p.tables.cell_context(hit.start, hit.end) if p.tables is not None else None
                dates = hit_info.col_dates
                if cell_ctx is not None:
                    dates += hit_info.hit_dates
                elif subj.mine_dates and hit_info.hit_dates:
                    dates += tuple(
                        hd
                        for hd in hit_info.hit_dates
                        if any(matching_dates(md, [hd]) for md in subj.mine_dates)
                    )
                seen_keys: set[tuple[Any, ...]] = set()
                src_dates: list[DateMention] = []
                for sd in (*hit_info.col_dates, *hit_info.hit_dates):
                    dk = (_date_interval(sd), _date_granularity(sd))
                    if dk not in seen_keys:
                        seen_keys.add(dk)
                        src_dates.append(sd)
                return (
                    ref_for(s, snippet(s.text, hit.start, hit.end)),
                    dates,
                    _HitRef(src_idx, p, hit, hit_info, cell_ctx, tuple(src_dates)),
                )
    return None, (), _HitRef()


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
        if s.server == "sandbox" and not _sandbox_code_provenance_ok(s.code, None, deadline=deadline):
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


_Taint = Literal["none", "data", "ratio", "factor", "factor_pow", "rate", "expr", "zero"]
_USABLE_TAINT = frozenset({"data", "ratio", "rate"})
_PY_BUILTINS = frozenset(dir(builtins))
_SANDBOX_FORBIDDEN = frozenset(
    {
        "eval",
        "exec",
        "compile",
        "__import__",
        "import_module",
        "reload",
        "getattr",
        "setattr",
        "delattr",
        "globals",
        "locals",
        "vars",
        "SimpleNamespace",
        "Mock",
        "MagicMock",
        "patch",
        "mock",
        "pprint",
        "pformat",
        "writelines",
        "input",
        "system",
        "popen",
        "Popen",
        "check_output",
        "check_call",
        "warn",
        "warn_explicit",
        "showwarning",
        "exit",
        "_exit",
        "quit",
        "set_printoptions",
        "printoptions",
        "print_help",
        "print_usage",
        "partial",
        "displayhook",
        "excepthook",
        "unraisablehook",
        "timeit",
        "repeat",
        "Timer",
        "methodcaller",
        "attrgetter",
        "itemgetter",
        "breakpoint",
        "help",
        "settrace",
        "setprofile",
        "addaudithook",
        "get_option",
        "reset_option",
        "describe_option",
        "interact",
        "InteractiveConsole",
        "run_path",
        "run_module",
        "getoutput",
        "getstatusoutput",
        "spawn",
        "fork",
        "execve",
        "execl",
        "executescript",
        "create_function",
        "create_aggregate",
        "create_window_function",
        "create_collation",
        "set_authorizer",
        "enable_load_extension",
        "load_extension",
        "backup",
        "iterdump",
        "row_factory",
        "text_factory",
    }
)
_SANDBOX_FORBIDDEN_ATTRS = frozenset(
    {
        "__dict__",
        "__globals__",
        "__builtins__",
        "__code__",
        "__class__",
        "__subclasses__",
        "modules",
        "stdout",
        "stderr",
        "set_option",
        "option_context",
        "set_printoptions",
        "printoptions",
        "warn",
        "exit",
        "_exit",
        "print_help",
        "print_usage",
        "displayhook",
        "excepthook",
        "unraisablehook",
        "timeit",
        "repeat",
        "Timer",
        "methodcaller",
        "attrgetter",
        "itemgetter",
        "breakpoint",
        "help",
        "settrace",
        "setprofile",
        "addaudithook",
        "get_option",
        "reset_option",
        "describe_option",
        "executescript",
        "create_function",
        "create_aggregate",
        "create_window_function",
        "create_collation",
        "set_authorizer",
        "enable_load_extension",
        "load_extension",
        "backup",
        "iterdump",
        "row_factory",
        "text_factory",
    }
)
_SANDBOX_SAFE_CALL_MODULES = frozenset(
    {
        "pandas",
        "numpy",
        "polars",
        "pyarrow",
        "math",
        "cmath",
        "statistics",
        "decimal",
        "fractions",
        "datetime",
        "calendar",
        "collections",
        "itertools",
        "functools",
        "re",
        "json",
        "csv",
        "sqlite3",
        "duckdb",
        "psycopg",
        "psycopg2",
        "openpyxl",
        "xlsxwriter",
        "scipy",
        "statsmodels",
        "sklearn",
        "tabulate",
        "pathlib",
        "contextlib",
        "io",
        "conclave_helpers",
        "pypdf",
        "pypdf2",
        "pdfplumber",
        "fitz",
        "docx",
        "pptx",
        "tabula",
        "camelot",
        "bisect",
        "heapq",
        "copy",
        "string",
        "textwrap",
        "unicodedata",
        "glob",
        "fnmatch",
    }
)
_SANDBOX_PLOT_MODULES = frozenset(
    {
        "matplotlib",
        "matplotlib.pyplot",
        "matplotlib.ticker",
        "matplotlib.dates",
        "seaborn",
    }
)
_SANDBOX_SAFE_PLOT_CALLS = frozenset(
    {
        "figure",
        "subplots",
        "subplot",
        "bar",
        "barh",
        "plot",
        "scatter",
        "hist",
        "pie",
        "boxplot",
        "violinplot",
        "fill_between",
        "axhline",
        "axvline",
        "title",
        "suptitle",
        "xlabel",
        "ylabel",
        "xlim",
        "ylim",
        "xticks",
        "yticks",
        "legend",
        "grid",
        "tight_layout",
        "savefig",
        "close",
        "clf",
        "cla",
        "show",
        "set_title",
        "set_xlabel",
        "set_ylabel",
        "set_xlim",
        "set_ylim",
        "set_xticks",
        "set_yticks",
        "set_xticklabels",
        "set_yticklabels",
        "tick_params",
        "annotate",
        "text",
        "twinx",
        "twiny",
        "bar_label",
        "invert_yaxis",
        "invert_xaxis",
        "set_major_formatter",
        "set_minor_formatter",
        "FormatStrFormatter",
        "FuncFormatter",
        "ScalarFormatter",
        "PercentFormatter",
        "MaxNLocator",
        "lineplot",
        "barplot",
        "scatterplot",
        "histplot",
        "heatmap",
        "set_theme",
        "set_style",
        "add_subplot",
        "subplots_adjust",
        "margins",
        "autoscale",
        "axis",
        "gca",
        "gcf",
        "use",
    }
)
_SANDBOX_VOID_PLOT_CALLS = frozenset(
    {
        "savefig",
        "close",
        "clf",
        "cla",
        "tight_layout",
        "grid",
        "show",
        "subplots_adjust",
        "invert_yaxis",
        "invert_xaxis",
        "use",
    }
)
_SANDBOX_SAFE_OS_FUNCS = frozenset({"makedirs", "mkdir", "listdir", "scandir", "getcwd", "fspath"})
_SANDBOX_SAFE_OS_PATH_FUNCS = frozenset(
    {
        "join",
        "exists",
        "isfile",
        "isdir",
        "basename",
        "dirname",
        "splitext",
        "split",
        "abspath",
        "normpath",
        "relpath",
        "getsize",
    }
)
_SANDBOX_SAFE_WARNINGS_FUNCS = frozenset({"filterwarnings", "simplefilter"})
_SANDBOX_SAFE_BUILTINS = frozenset(
    {
        "int",
        "float",
        "str",
        "bool",
        "bytes",
        "list",
        "dict",
        "set",
        "frozenset",
        "tuple",
        "len",
        "sum",
        "min",
        "max",
        "abs",
        "round",
        "sorted",
        "reversed",
        "enumerate",
        "zip",
        "range",
        "map",
        "filter",
        "any",
        "all",
        "iter",
        "next",
        "slice",
        "format",
        "repr",
        "chr",
        "ord",
        "divmod",
        "pow",
        "isinstance",
        "issubclass",
        "type",
        "hasattr",
        "id",
        "hash",
        "bin",
        "hex",
        "oct",
        "complex",
        "object",
        "open",
        "load",
    }
)
_SANDBOX_SAFE_UNT_METHODS = frozenset(
    {
        "append",
        "appendleft",
        "extend",
        "extendleft",
        "insert",
        "update",
        "setdefault",
        "add",
        "sort",
        "reverse",
        "format",
        "join",
        "get",
        "pop",
        "keys",
        "values",
        "items",
        "copy",
        "clear",
        "strip",
        "lstrip",
        "rstrip",
        "lower",
        "upper",
        "title",
        "split",
        "rsplit",
        "splitlines",
        "replace",
        "startswith",
        "endswith",
        "find",
        "count",
        "index",
        "encode",
        "decode",
        "close",
        "seek",
        "mkdir",
        "resolve",
        "with_suffix",
        "with_name",
        "exists",
        "is_file",
        "is_dir",
        "strftime",
        "isoformat",
        "date",
        "time",
        "total_seconds",
        "group",
        "groups",
        "groupdict",
        "match",
        "search",
        "findall",
        "finditer",
        "sub",
        "fullmatch",
    }
)
_SAFE_PANDAS_DISPLAY_ATTRS = frozenset(
    {
        "max_rows",
        "max_columns",
        "width",
        "max_colwidth",
        "precision",
        "min_rows",
        "max_seq_items",
        "expand_frame_repr",
    }
)
_SAFE_PANDAS_OPTION_KEYS = frozenset(
    {f"display.{a}" for a in _SAFE_PANDAS_DISPLAY_ATTRS} | {"display.float_format"}
)
_SANDBOX_SAFE_MAP_BUILTINS = frozenset({"int", "float", "str", "abs", "round", "bool", "len"})
_SANDBOX_SAFE_WITH_CALLS = frozenset(
    {"open", "suppress", "nullcontext", "closing", "ExcelFile", "ExcelWriter", "connect", "option_context"}
)
_SANDBOX_SAFE_KWARGS = frozenset(
    {
        "axis",
        "skipna",
        "ddof",
        "errors",
        "ascending",
        "header",
        "encoding",
        "sheet_name",
        "usecols",
        "dtype",
        "na_values",
        "parse_dates",
        "how",
        "on",
        "left_on",
        "right_on",
        "keep",
        "subset",
        "drop",
        "numeric_only",
        "level",
        "sort",
        "observed",
        "dropna",
        "as_index",
        "decimals",
        "ndigits",
        "reverse",
        "min_periods",
        "window",
        "periods",
        "freq",
        "closed",
        "label",
        "normalize",
        "bins",
        "q",
        "include_lowest",
        "right",
        "duplicates",
        "method",
        "limit",
        "pct",
        "na_option",
        "ignore_index",
        "verify_integrity",
        "copy",
        "data_only",
        "read_only",
        "newline",
        "quotechar",
        "quoting",
        "skiprows",
        "nrows",
        "thousands",
        "decimal",
        "comment",
        "index_col",
        "squeeze",
        "engine",
        "orient",
        "lines",
        "sort_index",
        "row",
        "column",
        "min_row",
        "max_row",
        "min_col",
        "max_col",
        "values_only",
        "max_rows",
        "max_cols",
        "line_width",
        "show_dimensions",
        "index_names",
        "justify",
        "col_space",
        "sparsify",
        "buf",
        "id_vars",
        "value_vars",
        "var_name",
        "value_name",
        "col_level",
        "case",
        "na",
        "regex",
        "flags",
        "inclusive",
        "pat",
        "n",
        "expand",
        "kind",
        "x",
        "y",
        "figsize",
        "title",
        "xlabel",
        "ylabel",
        "legend",
        "grid",
        "color",
        "alpha",
        "ax",
        "rot",
        "stacked",
        "margins",
        "margins_name",
        "aggfunc",
        "indent",
        "ensure_ascii",
        "sort_keys",
        "allow_nan",
        "start",
    }
)
_SANDBOX_LOADERS = frozenset(
    {
        "open",
        "load",
        "load_table",
        "load_workbook",
        "ExcelFile",
        "read_csv",
        "read_excel",
        "read_parquet",
        "read_json",
        "read_table",
        "read_fwf",
        "read_sql",
        "read_sql_query",
        "read_html",
        "read_feather",
        "read_text",
        "read_bytes",
        "loadtxt",
        "genfromtxt",
        "connect",
        "PdfReader",
        "Document",
        "Presentation",
    }
)
_TRUSTED_LOADER_MODULES: dict[str, frozenset[str]] = {
    "conclave_helpers": frozenset({"load_table"}),
    "pandas": frozenset(
        {
            "read_csv",
            "read_excel",
            "read_parquet",
            "read_json",
            "read_table",
            "read_fwf",
            "read_sql",
            "read_sql_query",
            "read_html",
            "read_feather",
            "ExcelFile",
        }
    ),
    "polars": frozenset(
        {
            "read_csv",
            "read_excel",
            "read_parquet",
            "read_json",
            "read_ndjson",
            "scan_csv",
            "scan_parquet",
        }
    ),
    "pyarrow": frozenset({"read_table", "read_csv", "parquet", "csv"}),
    "pyarrow.parquet": frozenset({"read_table"}),
    "pyarrow.csv": frozenset({"read_csv"}),
    "numpy": frozenset({"load", "loadtxt", "genfromtxt"}),
    "openpyxl": frozenset({"load_workbook"}),
    "sqlite3": frozenset({"connect"}),
    "duckdb": frozenset({"connect", "read_csv", "read_parquet", "read_json"}),
    "psycopg": frozenset({"connect"}),
    "psycopg2": frozenset({"connect"}),
    "pypdf": frozenset({"PdfReader"}),
    "pypdf2": frozenset({"PdfReader"}),
    "pdfplumber": frozenset({"open"}),
    "fitz": frozenset({"open"}),
    "docx": frozenset({"Document"}),
    "pptx": frozenset({"Presentation"}),
    "tabula": frozenset({"read_pdf"}),
    "camelot": frozenset({"read_pdf"}),
}
_SANDBOX_STRINGIO = frozenset({"StringIO", "BytesIO"})
_SANDBOX_SCALES = frozenset(
    Decimal(str(n))
    for n in (
        1,
        2,
        3,
        4,
        5,
        6,
        7,
        10,
        12,
        24,
        52,
        100,
        252,
        360,
        365,
        1_000,
        10_000,
        1_000_000,
        1_000_000_000,
        "0.01",
        "0.001",
        "0.0001",
        "0.000001",
        "0.000000001",
    )
)
_SANDBOX_RATE_SCALES = frozenset(Decimal(str(n)) for n in (1, 2, 3, 4, 12, 100, 360, 365, 10_000))
_SANDBOX_MUTATING_METHODS = frozenset(
    {
        "add",
        "sub",
        "subtract",
        "mul",
        "multiply",
        "div",
        "divide",
        "truediv",
        "floordiv",
        "mod",
        "pow",
        "radd",
        "rsub",
        "rmul",
        "rdiv",
        "rtruediv",
        "rfloordiv",
        "rmod",
        "rpow",
        "fillna",
        "fill",
        "put",
        "isetitem",
        "clip",
        "replace",
        "assign",
        "where",
        "mask",
        "insert",
        "appendleft",
        "extendleft",
        "apply",
        "applymap",
        "map",
        "map_elements",
        "agg",
        "aggregate",
        "transform",
        "pipe",
        "eval",
        "query",
        "merge",
        "join",
        "reindex",
        "shift",
        "combine",
        "combine_first",
    }
)
_SANDBOX_FILTER_PREDICATE_METHODS = frozenset(
    {
        "isin",
        "between",
        "gt",
        "ge",
        "lt",
        "le",
        "eq",
        "ne",
        "contains",
        "match",
        "fullmatch",
    }
)
_SANDBOX_SAFE_READ_METHODS = frozenset(
    {
        "sum",
        "mean",
        "median",
        "min",
        "max",
        "std",
        "var",
        "count",
        "nunique",
        "prod",
        "cumsum",
        "cumprod",
        "cummax",
        "cummin",
        "pct_change",
        "diff",
        "quantile",
        "describe",
        "value_counts",
        "idxmax",
        "idxmin",
        "first",
        "last",
        "any",
        "all",
        "item",
        "tolist",
        "to_list",
        "to_dict",
        "to_numpy",
        "to_frame",
        "to_series",
        "to_records",
        "to_string",
        "to_markdown",
        "to_csv",
        "to_json",
        "to_html",
        "round",
        "abs",
        "astype",
        "copy",
        "squeeze",
        "transpose",
        "sort_values",
        "sort_index",
        "sort",
        "nlargest",
        "nsmallest",
        "head",
        "tail",
        "xs",
        "filter",
        "select_dtypes",
        "dropna",
        "notna",
        "notnull",
        "isna",
        "isnull",
        "drop",
        "drop_duplicates",
        "duplicated",
        "rename",
        "reset_index",
        "set_index",
        "groupby",
        "rolling",
        "expanding",
        "ewm",
        "resample",
        "pivot",
        "pivot_table",
        "melt",
        "stack",
        "unstack",
        "explode",
        "iterrows",
        "itertuples",
        "items",
        "keys",
        "values",
        "unique",
        "mode",
        "rank",
        "corr",
        "cov",
        "skew",
        "kurt",
        "kurtosis",
        "sem",
        "size",
        "ngroups",
        "get_group",
        "extract",
        "slice",
        "len",
        "cat",
        "pad",
        "isalnum",
        "isalpha",
        "isdigit",
        "isnumeric",
        "isspace",
        "islower",
        "isupper",
        "ffill",
        "bfill",
        "to_period",
        "to_timestamp",
        "strftime",
        "month_name",
        "day_name",
        "asfreq",
        "plot",
        "hist",
        "boxplot",
        "barh",
        "bar",
        "line",
        "scatter",
        "pie",
        "area",
        "kde",
        "density",
        "hexbin",
        "fetchone",
        "fetchall",
        "fetchmany",
        "fetchdf",
        "cursor",
        "df",
        "pl",
        "arrow",
        "read",
        "readline",
        "readlines",
        "parse",
        "extract_text",
        "extract_tables",
        "strip",
        "lstrip",
        "rstrip",
        "lower",
        "upper",
        "title",
        "split",
        "rsplit",
        "splitlines",
        "startswith",
        "endswith",
        "find",
        "index",
        "encode",
        "decode",
        "iter_rows",
        "iter_cols",
        "cell",
        "select",
        "with_columns",
        "group_by",
        "collect",
        "to_pandas",
        "get_sheet_by_name",
        "close",
        "seek",
        "commit",
        "rollback",
        "info",
        "most_common",
        "alias",
        "cast",
        "fill_null",
        "is_in",
        "is_not_null",
        "is_null",
        "over",
    }
)
_SANDBOX_INPLACE_ARG0_FUNCS = frozenset(
    {
        "put",
        "copyto",
        "putmask",
        "place",
        "heappush",
        "heappushpop",
        "heapreplace",
        "setitem",
        "delitem",
        "iadd",
        "isub",
        "imul",
        "itruediv",
        "ifloordiv",
        "imod",
        "ipow",
        "ior",
        "iand",
        "ixor",
        "iconcat",
        "ilshift",
        "irshift",
        "insort",
        "insort_left",
        "insort_right",
        "append",
        "appendleft",
        "extend",
        "extendleft",
        "insert",
        "update",
        "setdefault",
        "add",
        "fill",
        "isetitem",
    }
)
_SANDBOX_STRICT_MUTATOR_ATTRS = frozenset(
    {
        "append",
        "appendleft",
        "extend",
        "extendleft",
        "insert",
        "update",
        "setdefault",
        "fill",
        "put",
        "isetitem",
        "setitem",
        "delitem",
        "iadd",
        "isub",
        "imul",
        "itruediv",
        "ifloordiv",
        "imod",
        "ipow",
        "ior",
        "iand",
        "ixor",
        "iconcat",
        "ilshift",
        "irshift",
        "insort",
        "insort_left",
        "insort_right",
        "copyto",
        "putmask",
        "place",
        "heappush",
        "heappushpop",
        "heapreplace",
    }
)
_SAFE_PRINT_DATE_RE = re.compile(
    r"(?<![$€£¥%\d.])\b(?:"
    r"(?:FY|CY)\s*\d{2,4}(?:[-/]\d{2,4})?|Q[1-4](?:\s*(?:19|20)\d{2})?|H[12](?:\s*(?:19|20)\d{2})?|(?:19|20)\d{2}"
    r"|(?:12|twelve)\s*months?"
    r"|\d{1,2}\s+(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sept?(?:ember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\.?\s+(?:19|20)\d{2}"
    r"|(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sept?(?:ember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\.?\s+\d{1,2},?\s+(?:19|20)\d{2}"
    r"|(?:IFRS|IAS|ASC|FASB|ISO|SOC|Rule)\s+\d{1,4}"
    r"|(?:top|bottom|first|last|tier|phase|step|stage|level|rank|tranche|class|part|section|table|sheet|page)\s+\d{1,3}"
    r"|(?:past|last|next|trailing|rolling|prior)\s+\d{1,3}[\s-]+(?:days?|weeks?|months?|quarters?|years?)"
    r"|\d{1,3}[\s-]+(?:day|week|month|quarter|year)"
    r")\b(?![$€£¥%\d.]|\s*[kmb]\b)",
    re.IGNORECASE,
)


_SAFE_PRINT_LIST_NUM_RE = re.compile(
    r"^\s*[1-9]\d?[.)](?=\s+(?!(?:million|billion|thousand|trillion|percent|pct|bps|m|mm|mn|b|bn|k|x)\b)[A-Z][a-z])"
)


def _str_has_suspicious_digits(text: str) -> bool:
    """True if string literal contains digits other than standalone calendar/fiscal tags (`2024`, `FY2025`, `Q1`)
    or a leading section/list prefix (`1. Revenue`, `2) EBITDA`)."""
    if not re.search(r"\d", text):
        return False
    stripped = _SAFE_PRINT_LIST_NUM_RE.sub(" ", text)
    stripped = _SAFE_PRINT_DATE_RE.sub(" ", stripped)
    return bool(re.search(r"\d", stripped))


_SANDBOX_MAX_STEPS = 10_000
_SQL_COMMENT_RE = re.compile(r"--[^\n]*|/\*.*?\*/", re.DOTALL)
_FMT_SPEC_MOD_RE = re.compile(
    r"%(?:\([^)]{1,64}\))?[#0\- +]{0,5}(?:\d{1,4}|\*)?(?:\.\d{1,4}|\.\*)?[hlL]?[diouxXeEfFgGcrsa%]"
)
_FMT_SPEC_BRACE_RE = re.compile(r"\{[^{}]{0,64}\}")
_SAFE_FSTR_SPEC_RE = re.compile(
    r"^(?:[ \t0]?[<>=^])?[+\- ]?#?0?(?:[1-9]\d?)?(?:[_,])?(?:\.\d{1,2})?[deEfFgGns%]?$"
)
_SAFE_COL_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SANDBOX_COL_SELECTOR_METHODS = frozenset(
    {
        "sort_values",
        "groupby",
        "group_by",
        "set_index",
        "drop",
        "drop_duplicates",
        "duplicated",
        "xs",
        "select",
        "select_dtypes",
        "filter",
        "pivot",
        "pivot_table",
        "melt",
        "merge",
        "join",
        "nlargest",
        "nsmallest",
        "dropna",
        "get_sheet_by_name",
        "value_counts",
        "stack",
        "unstack",
        "explode",
    }
)
_SANDBOX_SCALE_FUNCS = frozenset({"mul", "multiply", "div", "divide", "truediv", "true_divide"})


def _str_is_forged_label(text: str) -> bool:
    """M-2 / M-3: Allow clean column identifiers (`rev_2024`, `level_1`) and calendar tags (`FY2025`, `Q1`),
    while rejecting forged numeric labels (`$344.2M`, `344.2`, `1,234`, `344`)."""
    s = text.strip()
    if not s or not re.search(r"\d", s):
        return False
    if _SAFE_COL_IDENT_RE.match(s):
        return False
    return _str_has_suspicious_digits(s)


def _fmt_str_has_bad_digits(text: str, *, adj_left: bool = False, adj_right: bool = False) -> bool:
    """Block string-assembly digit stitching (`f'${n}44.2M'`, `'$%d44.2M' % n`, `'${}44.2M'.format(n)`)."""
    if adj_left and re.match(r"^(?:\d|\.\d)", text):
        return True
    if adj_right and re.search(r"(?:\d|\d\.)$", text):
        return True
    return _str_has_suspicious_digits(text)


def _is_pure_non_numeric_bucket_cb(cb_node: ast.AST) -> bool:
    """True when a groupby lambda returns only digit-free string bucket labels (e.g. ``lambda x: 'High' if x > 0 else 'Low'``)."""
    if not isinstance(cb_node, ast.Lambda):
        return False

    def _leaves_ok(expr: ast.AST) -> bool:
        if isinstance(expr, ast.Constant):
            return isinstance(expr.value, str) and not _str_has_suspicious_digits(expr.value)
        if isinstance(expr, ast.IfExp):
            return _leaves_ok(expr.body) and _leaves_ok(expr.orelse)
        return False

    return _leaves_ok(cb_node.body)


_SQL_SAFE_FILE_FUNCS = frozenset(
    {
        "read_csv",
        "read_csv_auto",
        "read_parquet",
        "read_json",
        "read_json_auto",
        "read_ndjson",
        "read_ndjson_auto",
        "read_xlsx",
    }
)
_SQL_FILE_PATH_RE = re.compile(
    r"\.(?:csv|tsv|parquet|pq|json|jsonl|ndjson|xlsx|xls|db|sqlite|duckdb)$", re.IGNORECASE
)
_SQL_FORBIDDEN_KEYWORDS = frozenset(
    {
        "values",
        "insert",
        "update",
        "delete",
        "create",
        "drop",
        "alter",
        "attach",
        "detach",
        "copy",
        "pragma",
        "load",
        "install",
        "call",
        "set",
        "export",
        "import",
        "prepare",
        "execute",
        "pivot",
        "unpivot",
        "generate_series",
        "range",
        "unnest",
        "json_each",
        "json_tree",
    }
)
_SQL_CLAUSE_STOPS = frozenset(
    {
        "where",
        "group",
        "having",
        "order",
        "limit",
        "offset",
        "window",
        "qualify",
        "fetch",
        "union",
        "intersect",
        "except",
    }
)
_SQL_JOIN_MODIFIERS = frozenset(
    {
        "inner",
        "left",
        "right",
        "full",
        "outer",
        "cross",
        "natural",
        "anti",
        "semi",
        "positional",
        "lateral",
        "as",
    }
)
_SQL_SCALE_NUMS = frozenset(
    {
        "1",
        "1.0",
        "100",
        "100.0",
        "1000",
        "1000.0",
        "10000",
        "10000.0",
        "1000000",
        "1000000.0",
        "1000000000",
        "1000000000.0",
        "1e3",
        "1e6",
        "1e9",
        "1e-2",
        "1e-3",
        "1e-6",
        "0.01",
        "0.001",
    }
)
_SQL_TYPE_PREC_NAMES = frozenset(
    {
        "decimal",
        "numeric",
        "dec",
        "fixed",
        "varchar",
        "char",
        "character",
        "nvarchar",
        "nchar",
        "varbinary",
    }
)
_SQL_WINDOW_STR_INT_FUNCS = frozenset(
    {
        "lag",
        "lead",
        "substr",
        "substring",
        "left",
        "right",
        "nth_value",
        "ntile",
        "split_part",
        "trunc",
    }
)


def _extract_const_sql_str(node: ast.AST, flow: _SandboxFlow | None = None) -> str | None:
    """Resolve a SQL query from a string constant, literal `+` concat, or `flow.sql_str_vars` variable (M-2)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name) and flow is not None:
        return flow.sql_str_vars.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        ls = _extract_const_sql_str(node.left, flow)
        rs = _extract_const_sql_str(node.right, flow)
        if ls is not None and rs is not None and len(ls) + len(rs) <= 8_192:
            return ls + rs
    return None


def _tokenize_sql(raw_sql: str) -> list[tuple[str, str]] | None:
    """H-1 (real quote-aware SQL lexer): strips `--` / `/*...*/` comments ONLY outside string/identifier quotes,
    keeping `'...'` as opaque `STR` tokens so comments or fake CTE names can NEVER hide inside string literals."""
    toks: list[tuple[str, str]] = []
    i = 0
    n = len(raw_sql)
    while i < n:
        ch = raw_sql[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "-" and i + 1 < n and raw_sql[i + 1] == "-":
            nl = raw_sql.find("\n", i + 2)
            i = n if nl < 0 else nl + 1
            continue
        if ch == "/" and i + 1 < n and raw_sql[i + 1] == "*":
            end_c = raw_sql.find("*/", i + 2)
            if end_c < 0 or "/*" in raw_sql[i + 2 : end_c]:
                return None
            i = end_c + 2
            continue
        if ch == "'":
            if i > 0 and (raw_sql[i - 1].isalpha() or raw_sql[i - 1] in "_&"):
                return None
            j = i + 1
            buf: list[str] = []
            closed = False
            while j < n:
                if raw_sql[j] == "'":
                    if j + 1 < n and raw_sql[j + 1] == "'":
                        buf.append("'")
                        j += 2
                        continue
                    closed = True
                    j += 1
                    break
                buf.append(raw_sql[j])
                j += 1
            if not closed:
                return None
            toks.append(("STR", "".join(buf)))
            i = j
            continue
        if ch in ('"', "`"):
            qch = ch
            j = i + 1
            buf = []
            closed = False
            while j < n:
                if raw_sql[j] == qch:
                    if j + 1 < n and raw_sql[j + 1] == qch:
                        buf.append(qch)
                        j += 2
                        continue
                    closed = True
                    j += 1
                    break
                buf.append(raw_sql[j])
                j += 1
            if not closed:
                return None
            toks.append(("QIDENT", "".join(buf)))
            i = j
            continue
        if (
            ch == "$"
            and i + 1 < n
            and (
                raw_sql[i + 1] == "$"
                or (
                    raw_sql[i + 1].isalpha() and re.match(r"^\$[A-Za-z_][A-Za-z0-9_]*\$", raw_sql[i : i + 36])
                )
            )
        ):
            return None
        if ch.isdigit() or (ch == "." and i + 1 < n and raw_sql[i + 1].isdigit()):
            m = re.match(r"(?:\d[\d_]*(?:\.[\d_]*)?|\.\d[\d_]*)(?:[eE][+-]?[\d_]+)?", raw_sql[i:])
            if not m:
                return None
            num_tok = m.group(0)
            end_i = i + len(num_tok)
            if end_i < n and (raw_sql[end_i].isalpha() or raw_sql[end_i] == "_"):
                return None
            toks.append(("NUM", num_tok.replace("_", "")))
            i = end_i
            continue
        if ch.isalpha() or ch == "_":
            m = re.match(r"[A-Za-z_][A-Za-z0-9_]*", raw_sql[i:])
            if not m:
                return None
            toks.append(("IDENT", m.group(0)))
            i += len(m.group(0))
            continue
        if ch in "(),;.?:+-*/%=<>![]|$@":
            toks.append(("PUNCT", ch))
            i += 1
            continue
        return None
    return toks


def _sql_matching_paren(toks: Sequence[tuple[str, str]], open_idx: int) -> int:
    depth = 0
    for j in range(open_idx, len(toks)):
        if toks[j] == ("PUNCT", "("):
            depth += 1
        elif toks[j] == ("PUNCT", ")"):
            depth -= 1
            if depth == 0:
                return j
    return -1


def _validate_sql_from_tokens(
    toks: Sequence[tuple[str, str]],
    *,
    cte_names: frozenset[str],
    flow: _SandboxFlow | None,
    is_duckdb: bool,
    is_mod_duckdb: bool,
) -> bool:
    """H-1: Walk EVERY top-level table source in a `FROM` clause using balanced parenthesis tracking (never truncating
    at the first `)` and never eating comma-separated sources after `ON ...`)!"""
    n = len(toks)
    if n == 0:
        return False
    items: list[list[tuple[str, str]]] = []
    cur: list[tuple[str, str]] = []
    i = 0
    depth = 0
    while i < n:
        tk, tv = toks[i]
        tv_low = tv.lower() if tk == "IDENT" else ""
        if tk == "PUNCT" and tv == "(":
            depth += 1
            cur.append(toks[i])
            i += 1
            continue
        if tk == "PUNCT" and tv == ")":
            depth -= 1
            if depth < 0:
                return False
            cur.append(toks[i])
            i += 1
            continue
        if depth == 0 and tk == "PUNCT" and tv == ",":
            items.append(cur)
            cur = []
            i += 1
            continue
        if depth == 0 and tk == "IDENT" and tv_low == "join":
            items.append(cur)
            cur = []
            i += 1
            continue
        if depth == 0 and tk == "IDENT" and tv_low == "on":
            i += 1
            on_d = 0
            while i < n:
                ok, ov = toks[i]
                if ok == "PUNCT" and ov == "(":
                    on_d += 1
                elif ok == "PUNCT" and ov == ")":
                    on_d -= 1
                    if on_d < 0:
                        return False
                elif on_d == 0 and (
                    (ok == "PUNCT" and ov == ",") or (ok == "IDENT" and ov.lower() == "join")
                ):
                    break
                i += 1
            continue
        if depth == 0 and tk == "IDENT" and tv_low == "using" and i + 1 < n and toks[i + 1] == ("PUNCT", "("):
            close_u = _sql_matching_paren(toks, i + 1)
            if close_u < 0:
                return False
            i = close_u + 1
            continue
        cur.append(toks[i])
        i += 1
    if depth != 0:
        return False
    items.append(cur)

    saw_item = False
    for raw_item in items:
        item = list(raw_item)
        while item and item[0][0] == "IDENT" and item[0][1].lower() in _SQL_JOIN_MODIFIERS:
            item.pop(0)
        while item and item[-1][0] == "IDENT" and item[-1][1].lower() in _SQL_JOIN_MODIFIERS:
            item.pop()
        if not item:
            continue
        saw_item = True
        k0, v0 = item[0]
        if k0 == "PUNCT" and v0 == "(":
            close_p = _sql_matching_paren(item, 0)
            if close_p < 0 or close_p <= 1:
                return False
            inner_k, inner_v = item[1]
            if not (inner_k == "IDENT" and inner_v.lower() in ("select", "with")):
                return False
            tail = item[close_p + 1 :]
            if tail and tail[0][0] == "IDENT" and tail[0][1].lower() == "as":
                tail = tail[1:]
            if tail:
                if tail[0][0] not in ("IDENT", "QIDENT"):
                    return False
                tail = tail[1:]
                if tail and (tail[0] != ("PUNCT", "(") or _sql_matching_paren(tail, 0) != len(tail) - 1):
                    return False
            continue
        if k0 == "STR":
            fpath = v0.strip()
            if not fpath or fpath.startswith(("{", "[", "<")) or not _SQL_FILE_PATH_RE.search(fpath):
                return False
            if flow is not None and flow.has_exported_file:
                return False
            tail = item[1:]
            if tail and tail[0][0] == "IDENT" and tail[0][1].lower() == "as":
                tail = tail[1:]
            if len(tail) > 1 or (tail and tail[0][0] not in ("IDENT", "QIDENT")):
                return False
            continue
        if k0 in ("IDENT", "QIDENT") and len(item) >= 2 and item[1] == ("PUNCT", "("):
            close_f = _sql_matching_paren(item, 1)
            if close_f < 0:
                return False
            if v0.lower() not in _SQL_SAFE_FILE_FUNCS:
                return False
            fargs = item[2:close_f]
            if not fargs or fargs[0][0] != "STR":
                return False
            fpath = fargs[0][1].strip()
            if not fpath or fpath.startswith(("{", "[", "<")) or not _SQL_FILE_PATH_RE.search(fpath):
                return False
            fi = 1
            while fi < len(fargs):
                if (
                    fi + 3 >= len(fargs)
                    or fargs[fi] != ("PUNCT", ",")
                    or fargs[fi + 1][0] != "IDENT"
                    or fargs[fi + 2] != ("PUNCT", "=")
                ):
                    return False
                vk, vv = fargs[fi + 3]
                if vk == "STR":
                    if _str_has_suspicious_digits(vv):
                        return False
                elif not (vk == "IDENT" and vv.lower() in ("true", "false")):
                    return False
                fi += 4
            if flow is not None and flow.has_exported_file:
                return False
            tail = item[close_f + 1 :]
            if tail and tail[0][0] == "IDENT" and tail[0][1].lower() == "as":
                tail = tail[1:]
            if len(tail) > 1 or (tail and tail[0][0] not in ("IDENT", "QIDENT")):
                return False
            continue
        if k0 not in ("IDENT", "QIDENT"):
            return False
        tbl_parts = [v0]
        ti = 1
        while ti + 1 < len(item) and item[ti] == ("PUNCT", ".") and item[ti + 1][0] in ("IDENT", "QIDENT"):
            tbl_parts.append(item[ti + 1][1])
            ti += 2
        tail = item[ti:]
        if tail and tail[0][0] == "IDENT" and tail[0][1].lower() == "as":
            tail = tail[1:]
        if len(tail) > 1 or (tail and tail[0][0] not in ("IDENT", "QIDENT")):
            return False
        tbl_name = ".".join(tbl_parts)
        if len(tbl_parts) == 1 and tbl_name.lower() in cte_names:
            continue
        if is_mod_duckdb:
            if flow is None or "." in tbl_name or flow.taint.get(tbl_name) not in _USABLE_TAINT:
                return False
        elif is_duckdb and flow is not None:
            last_part = tbl_parts[-1]
            if (tbl_name in flow.assigned and flow.taint.get(tbl_name) not in _USABLE_TAINT) or (
                last_part in flow.assigned and flow.taint.get(last_part) not in _USABLE_TAINT
            ):
                return False
    return saw_item


_SQL_NUMERIC_QIDENT_RE = re.compile(r"^[+\-]?(?:\d[\d_,]*(?:\.[\d_]*)?|\.\d[\d_]*)(?:[eE][+-]?[\d_]+)?$")
_SQL_YEAR_QIDENT_RE = re.compile(r"^(?:19|20)\d{2}$")
_SQL_QUANTILE_DATA_FUNCS = frozenset({"quantile", "quantile_cont", "quantile_disc"})
_SQL_PERCENTILE_ORDERED_FUNCS = frozenset({"percentile_cont", "percentile_disc"})
_SQL_STR_TO_INT_FUNCS = frozenset(
    {
        "unicode",
        "ascii",
        "ord",
        "codepoint",
        "length",
        "len",
        "strlen",
        "char_length",
        "character_length",
        "octet_length",
        "bit_length",
        "instr",
        "strpos",
        "position",
    }
)
_SQL_ZERO_ARG_CONST_FUNCS = frozenset({"pi", "e", "random", "rand"})


def _validate_sql_projection_tokens(
    proj: Sequence[tuple[str, str]],
    *,
    is_exists_subq: bool = False,
) -> tuple[bool, bool]:
    """H-1 + H-2 + H-4 + M-3 + Low 2 + Low 4: Validate a `SELECT` projection token slice.
    Blocks `QIDENT` numbers/forged aliases (`"1.27"`, `"Revenue $999.9M"`), `lag(rev, 1, 344)`, `unicode('d')`,
    named placeholders (`:fx`, `$fx`, `%(fx)s`, `@fx`), while allowing `SELECT *`, `EXISTS (SELECT 1 ...)`,
    `::decimal(10, 2)`, `filter (where yr = 2024)`, `quantile_cont(rev, 0.5)`, `rows between 2 preceding`."""
    if not proj:
        return False, False
    if is_exists_subq and (proj == [("NUM", "1")] or proj == [("PUNCT", "*")]):
        return True, False
    has_placeholder = False
    has_ident = False
    paren_fns: list[list[Any]] = []
    case_states: list[str] = []
    n = len(proj)
    item_has_div: list[bool] = [False] * n
    cur_start = 0
    cur_div = False
    d_pre = 0
    for idx_d, (tk_d, tv_d) in enumerate(proj):
        if tk_d == "PUNCT" and tv_d == "(":
            d_pre += 1
        elif tk_d == "PUNCT" and tv_d == ")":
            d_pre -= 1
        elif tk_d == "PUNCT" and tv_d == "/":
            cur_div = True
        elif d_pre == 0 and tk_d == "PUNCT" and tv_d == ",":
            for k_d in range(cur_start, idx_d):
                item_has_div[k_d] = cur_div
            cur_start = idx_d + 1
            cur_div = False
    for k_d in range(cur_start, n):
        item_has_div[k_d] = cur_div

    for i, (tk, tv) in enumerate(proj):
        tv_low = tv.lower() if tk == "IDENT" else ""
        if (
            (tk == "PUNCT" and tv == "?")
            or (tk == "PUNCT" and tv == "%" and i + 1 < n and proj[i + 1] == ("IDENT", "s"))
            or (
                tk == "PUNCT"
                and tv == "%"
                and i + 4 < n
                and proj[i + 1] == ("PUNCT", "(")
                and proj[i + 2][0] == "IDENT"
                and proj[i + 3] == ("PUNCT", ")")
                and proj[i + 4] == ("IDENT", "s")
            )
            or (
                tk == "PUNCT"
                and tv == ":"
                and (i == 0 or proj[i - 1] != ("PUNCT", ":"))
                and (i + 1 >= n or proj[i + 1] != ("PUNCT", ":"))
                and i + 1 < n
                and proj[i + 1][0] in ("IDENT", "NUM")
            )
            or (tk == "PUNCT" and tv == "$" and i + 1 < n and proj[i + 1][0] in ("IDENT", "NUM"))
            or (tk == "PUNCT" and tv == "@" and i + 1 < n and proj[i + 1][0] == "IDENT")
        ):
            if (
                tk == "PUNCT"
                and tv == ":"
                and (i == 0 or proj[i - 1] != ("PUNCT", ":"))
                and (i + 1 >= n or proj[i + 1] != ("PUNCT", ":"))
                and i > 0
                and proj[i - 1][0] in ("IDENT", "QIDENT", "STR")
            ):
                return False, has_placeholder
            has_placeholder = True
        if tk == "PUNCT" and tv == ",":
            if paren_fns:
                paren_fns[-1][2] += 1
            continue
        if tk == "PUNCT" and tv == "*":
            if (
                i == 0
                or proj[i - 1] in (("PUNCT", ","), ("PUNCT", "("), ("PUNCT", "."))
                or (proj[i - 1][0] == "IDENT" and proj[i - 1][1].lower() == "distinct")
            ):
                has_ident = True
            continue
        if tk == "STR":
            if any(fn in _SQL_STR_TO_INT_FUNCS for fn, _, _ in paren_fns):
                return False, has_placeholder
            if _str_is_forged_label(tv):
                return False, has_placeholder
            continue
        if tk == "IDENT":
            if tv_low in _SQL_ZERO_ARG_CONST_FUNCS and i + 1 < n and proj[i + 1] == ("PUNCT", "("):
                return False, has_placeholder
            if (
                tv_low in ("true", "false")
                and i + 2 < n
                and proj[i + 1] == ("PUNCT", ":")
                and proj[i + 2] == ("PUNCT", ":")
            ):
                return False, has_placeholder
            if tv_low == "case":
                case_states.append("case")
                continue
            if tv_low == "when" and case_states:
                case_states[-1] = "when"
                continue
            if tv_low == "then" and case_states:
                case_states[-1] = "then"
                continue
            if tv_low == "else" and case_states:
                case_states[-1] = "else"
                continue
            if tv_low == "end" and case_states:
                case_states.pop()
                continue
            if tv_low not in (
                "distinct",
                "all",
                "as",
                "and",
                "or",
                "not",
                "is",
                "null",
                "true",
                "false",
                "cast",
                "in",
                "between",
                "like",
                "ilike",
                "over",
                "partition",
                "by",
                "order",
                "asc",
                "desc",
                "filter",
                "within",
                "group",
                "where",
                "rows",
                "range",
                "preceding",
                "following",
                "current",
                "row",
                "unbounded",
            ):
                has_ident = True
            continue
        if tk == "QIDENT":
            tv_s = tv.strip()
            if _SQL_NUMERIC_QIDENT_RE.fullmatch(tv_s):
                prev_op = proj[i - 1] if i > 0 else ("", "")
                next_op = proj[i + 1] if i + 1 < n else ("", "")
                is_safe_year_col = (
                    bool(_SQL_YEAR_QIDENT_RE.fullmatch(tv_s))
                    and prev_op[1] not in ("*", "/", "+", "-")
                    and next_op[1] not in ("*", "/", "+", "-")
                )
                if not is_safe_year_col:
                    return False, has_placeholder
            elif _str_is_forged_label(tv):
                return False, has_placeholder
            has_ident = True
            continue
        if tk == "PUNCT" and tv == "(":
            prev_fn = proj[i - 1][1].lower() if (i > 0 and proj[i - 1][0] == "IDENT") else ""
            paren_fns.append([prev_fn, i, 0])
            continue
        if tk == "PUNCT" and tv == ")":
            if not paren_fns:
                return False, has_placeholder
            paren_fns.pop()
            continue
        if tk == "NUM":
            encl_fn, encl_open, arg_idx = (
                (paren_fns[-1][0], paren_fns[-1][1], paren_fns[-1][2]) if paren_fns else ("", -1, 0)
            )
            if (
                i > 0
                and proj[i - 1] in (("PUNCT", "$"), ("PUNCT", ":"))
                and tv.isdigit()
                and not (i >= 2 and proj[i - 2][0] in ("IDENT", "QIDENT", "STR"))
            ):
                continue
            if case_states and case_states[-1] == "when":
                continue
            if any(
                fn == "filter"
                and op_i + 1 < n
                and proj[op_i + 1][0] == "IDENT"
                and proj[op_i + 1][1].lower() == "where"
                for fn, op_i, _ in paren_fns
            ):
                continue
            if (
                encl_fn == "over"
                and i + 1 < n
                and proj[i + 1][0] == "IDENT"
                and proj[i + 1][1].lower() in ("preceding", "following")
                and tv.isdigit()
                and 0 <= int(tv) <= 1_000
            ):
                continue
            if case_states and case_states[-1] in ("then", "else") and tv in ("0", "0.0", "1", "1.0"):
                prev_is_kw = (
                    i > 0 and proj[i - 1][0] == "IDENT" and proj[i - 1][1].lower() in ("then", "else")
                )
                nxt_is_end = (
                    i + 1 < n
                    and proj[i + 1][0] == "IDENT"
                    and proj[i + 1][1].lower() in ("when", "else", "end")
                )
                if prev_is_kw and nxt_is_end:
                    continue
            if (
                encl_fn == "round"
                and tv in ("0", "1", "2", "3", "4", "5", "6")
                and i > 0
                and proj[i - 1] == ("PUNCT", ",")
                and i + 1 < n
                and proj[i + 1] == ("PUNCT", ")")
            ):
                continue
            if (
                encl_fn in ("coalesce", "ifnull", "nullif")
                and tv in ("0", "0.0")
                and i > 0
                and proj[i - 1] == ("PUNCT", ",")
                and i + 1 < n
                and proj[i + 1] == ("PUNCT", ")")
            ):
                continue
            if (
                encl_fn == "count"
                and tv in ("0", "1")
                and i > 0
                and proj[i - 1] == ("PUNCT", "(")
                and i + 1 < n
                and proj[i + 1] == ("PUNCT", ")")
            ):
                continue
            if (encl_fn in _SQL_QUANTILE_DATA_FUNCS and arg_idx >= 1) or (
                encl_fn in _SQL_PERCENTILE_ORDERED_FUNCS and arg_idx == 0
            ):
                try:
                    if 0.0 <= float(tv) <= 1.0:
                        continue
                except ValueError:
                    pass
            if encl_fn in _SQL_WINDOW_STR_INT_FUNCS and i > 0 and proj[i - 1] == ("PUNCT", ","):
                if encl_fn in ("lag", "lead") and arg_idx >= 2:
                    if tv in ("0", "0.0"):
                        continue
                    return False, has_placeholder
                if tv.isdigit() and 0 <= int(tv) <= 1_000:
                    continue
            if (
                encl_fn in _SQL_TYPE_PREC_NAMES
                and tv.isdigit()
                and 0 <= int(tv) <= 1_000
                and (
                    (
                        encl_open >= 2
                        and proj[encl_open - 2][0] == "IDENT"
                        and proj[encl_open - 2][1].lower() == "as"
                    )
                    or (
                        encl_open >= 3
                        and proj[encl_open - 2] == ("PUNCT", ":")
                        and proj[encl_open - 3] == ("PUNCT", ":")
                    )
                )
            ):
                continue
            if tv in ("1", "1.0") and item_has_div[i]:
                prev_t = proj[i - 1] if i > 0 else ("", "")
                next_t = proj[i + 1] if i + 1 < n else ("", "")
                if prev_t == ("PUNCT", "-") or next_t == ("PUNCT", "-"):
                    continue
            if tv.lower() in _SQL_SCALE_NUMS:
                prev_t = proj[i - 1] if i > 0 else ("", "")
                next_t = proj[i + 1] if i + 1 < n else ("", "")
                prev2_t = proj[i - 2] if i > 1 else ("", "")
                next2_t = proj[i + 2] if i + 2 < n else ("", "")
                ok_left_mul = prev_t[0] == "PUNCT" and prev_t[1] in ("*", "/") and prev2_t[0] != "NUM"
                ok_right_mul = next_t[0] == "PUNCT" and next_t[1] in ("*", "/") and next2_t[0] != "NUM"
                if (
                    (ok_left_mul or ok_right_mul)
                    and prev_t[1] not in ("+", "-")
                    and next_t[1] not in ("+", "-")
                ):
                    continue
            return False, has_placeholder
    if paren_fns or case_states or not has_ident:
        return False, has_placeholder
    return True, has_placeholder


_SQL_INLINE_FROM_FUNCS = frozenset({"extract", "trim", "substring", "overlay", "position"})


def _is_safe_sql_literal(
    node: ast.AST,
    *,
    flow: _SandboxFlow | None = None,
    is_duckdb: bool = False,
    is_mod_duckdb: bool = False,
) -> tuple[bool, str, bool]:
    """H-1 + H-2 + H-3 + H-4 + M-3: Real quote-aware tokenized SQL validator with strict lexical CTE scoping,
    universal DuckDB `FROM`-first & `TABLE <name>` rejection (including after `UNION [ALL]`/`INTERSECT`/`EXCEPT`!),
    named placeholder detection (`:fx`/`$fx`/`%(fx)s`), and safe analyst SQL support."""
    raw_q = _extract_const_sql_str(node, flow)
    if raw_q is None or len(raw_q) > 8_192:
        return False, "", False
    toks = _tokenize_sql(raw_q)
    if not toks:
        return False, "", False
    while toks and toks[-1] == ("PUNCT", ";"):
        toks.pop()
    if not toks or any(t == ("PUNCT", ";") for t in toks):
        return False, "", False
    if toks[0][0] != "IDENT" or toks[0][1].lower() not in ("with", "select"):
        return False, "", False
    all_clause_from_indices: set[int] = set()
    scan_parens: list[str] = []
    for idx_t, (tk, tv) in enumerate(toks):
        if tk == "PUNCT" and tv == "(":
            pfn = toks[idx_t - 1][1].lower() if (idx_t > 0 and toks[idx_t - 1][0] == "IDENT") else ""
            scan_parens.append(pfn)
        elif tk == "PUNCT" and tv == ")":
            if scan_parens:
                scan_parens.pop()
        elif tk == "IDENT":
            tv_l = tv.lower()
            if tv_l in _SQL_FORBIDDEN_KEYWORDS or tv_l == "table":
                return False, "", False
            if tv_l == "from":
                if (
                    idx_t == 0
                    or toks[idx_t - 1] == ("PUNCT", "(")
                    or (
                        toks[idx_t - 1][0] == "IDENT"
                        and toks[idx_t - 1][1].lower() in ("union", "intersect", "except", "all", "distinct")
                    )
                ):
                    return False, "", False
                if not (scan_parens and scan_parens[-1] in _SQL_INLINE_FROM_FUNCS):
                    all_clause_from_indices.add(idx_t)

    cte_defs: list[tuple[str, int, int]] = []
    is_recursive_with = False
    if toks[0][0] == "IDENT" and toks[0][1].lower() == "with":
        ci = 1
        if ci < len(toks) and toks[ci][0] == "IDENT" and toks[ci][1].lower() == "recursive":
            is_recursive_with = True
            ci += 1
        while ci < len(toks):
            if toks[ci][0] not in ("IDENT", "QIDENT"):
                return False, "", False
            cname = toks[ci][1].lower()
            ci += 1
            if ci < len(toks) and toks[ci] == ("PUNCT", "("):
                end_cols = _sql_matching_paren(toks, ci)
                if end_cols < 0:
                    return False, "", False
                ci = end_cols + 1
            if ci >= len(toks) or not (toks[ci][0] == "IDENT" and toks[ci][1].lower() == "as"):
                return False, "", False
            ci += 1
            if ci < len(toks) and toks[ci][0] == "IDENT" and toks[ci][1].lower() in ("not", "materialized"):
                if toks[ci][1].lower() == "not":
                    ci += 1
                if ci < len(toks) and toks[ci][0] == "IDENT" and toks[ci][1].lower() == "materialized":
                    ci += 1
            if ci >= len(toks) or toks[ci] != ("PUNCT", "("):
                return False, "", False
            end_cte = _sql_matching_paren(toks, ci)
            if end_cte < 0:
                return False, "", False
            cte_defs.append((cname, ci, end_cte))
            ci = end_cte + 1
            if ci < len(toks) and toks[ci] == ("PUNCT", ","):
                ci += 1
                continue
            break

    sel_indices = [i for i, (tk, tv) in enumerate(toks) if tk == "IDENT" and tv.lower() == "select"]
    if not sel_indices:
        return False, "", False
    any_proj_ph = False
    matched_from_indices: set[int] = set()
    for s_idx in sel_indices:
        vis_ctes: set[str] = set()
        for cname, c_lo, c_hi in cte_defs:
            if c_hi < s_idx or (
                is_recursive_with
                and c_lo < s_idx < c_hi
                and any(
                    toks[u][0] == "IDENT" and toks[u][1].lower() == "union" for u in range(c_lo + 1, s_idx)
                )
                and not (
                    is_duckdb
                    and flow is not None
                    and any(
                        k.lower() == cname and flow.taint.get(k) not in _USABLE_TAINT for k in flow.assigned
                    )
                )
            ):
                vis_ctes.add(cname)
        depth = 0
        from_idx = -1
        from_end = len(toks)
        j = s_idx + 1
        while j < len(toks):
            tk, tv = toks[j]
            if tk == "PUNCT" and tv == "(":
                depth += 1
            elif tk == "PUNCT" and tv == ")":
                if depth == 0:
                    from_end = j
                    break
                depth -= 1
            elif depth == 0 and tk == "IDENT":
                tv_low = tv.lower()
                if from_idx < 0 and tv_low == "from":
                    from_idx = j
                elif (
                    tv_low == "group"
                    and j > s_idx + 1
                    and toks[j - 1][0] == "IDENT"
                    and toks[j - 1][1].lower() == "within"
                ):
                    pass
                elif from_idx >= 0 and tv_low in _SQL_CLAUSE_STOPS:
                    from_end = j
                    break
                elif from_idx < 0 and tv_low in _SQL_CLAUSE_STOPS:
                    return False, "", False
            j += 1
        if from_idx < 0:
            return False, "", False
        matched_from_indices.add(from_idx)
        proj_toks = toks[s_idx + 1 : from_idx]
        from_toks = toks[from_idx + 1 : from_end]
        if not _validate_sql_from_tokens(
            from_toks,
            cte_names=frozenset(vis_ctes),
            flow=flow,
            is_duckdb=is_duckdb,
            is_mod_duckdb=is_mod_duckdb,
        ):
            return False, "", False
        is_exists_subq = (
            s_idx >= 2
            and toks[s_idx - 1] == ("PUNCT", "(")
            and toks[s_idx - 2][0] == "IDENT"
            and toks[s_idx - 2][1].lower() == "exists"
        )
        proj_ok, proj_ph = _validate_sql_projection_tokens(proj_toks, is_exists_subq=is_exists_subq)
        if not proj_ok:
            return False, "", False
        any_proj_ph = any_proj_ph or proj_ph
    if not all_clause_from_indices.issubset(matched_from_indices):
        return False, "", False
    return True, raw_q, any_proj_ph


def _is_safe_file_path_arg(node: ast.AST, flow: _SandboxFlow) -> bool:
    if flow._is_path_expr(node):
        return True
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        s = node.value.lstrip()
        if not s or s.startswith(("{", "[", "<")) or "\n" in s:
            return False
        return bool(
            re.search(r"\.(?:json|jsonl|ndjson|html|htm|csv|tsv|txt|xml)$", s.rstrip(), re.IGNORECASE)
        )
    return False


_SANDBOX_SAFE_INPLACE_METHODS = frozenset(
    {
        "sort_values",
        "sort_index",
        "dropna",
        "drop",
        "drop_duplicates",
        "rename",
        "reset_index",
        "set_index",
    }
)
_SANDBOX_EXPORT_METHODS = frozenset(
    {
        "to_csv",
        "to_excel",
        "to_parquet",
        "to_json",
        "to_feather",
        "to_html",
        "to_sql",
        "to_pickle",
        "to_xml",
        "to_latex",
        "to_stata",
        "to_hdf",
        "to_orc",
        "to_clipboard",
        "write_csv",
        "write_parquet",
        "write_json",
        "write_ndjson",
        "write_excel",
        "write_ipc",
        "savetxt",
        "save",
        "savez",
        "savez_compressed",
        "dump",
        "tofile",
        "tobytes",
        "savefig",
    }
)
_SANDBOX_STR_OR_EXPORT_METHODS = frozenset(
    {"to_csv", "to_json", "to_html", "to_string", "to_markdown", "to_xml", "to_latex"}
)
_SANDBOX_WRITE_METHODS = frozenset({"write_text", "write_bytes"})
_SANDBOX_SAFE_STANDALONE_METHODS = (
    frozenset(
        {
            "close",
            "seek",
            "commit",
            "rollback",
            "sort",
            "reverse",
            "append",
            "appendleft",
            "extend",
            "extendleft",
            "insert",
            "update",
            "setdefault",
            "mkdir",
            "info",
        }
    )
    | _SANDBOX_EXPORT_METHODS
    | _SANDBOX_SAFE_INPLACE_METHODS
)
_SQL_UNIT_ALIAS_RE = re.compile(
    r"\bas\s+[\"`\[]?(?:unit|units|currency|ccy|curr|suffix|symbol|sym|scale|uom)[\"`\]]?\b",
    re.IGNORECASE,
)
_FORBIDDEN_EXPORT_SEGMENTS = frozenset({"", "..", "dev", "proc", "sys", "fd", "stdout", "stderr", "stdin"})


_ALLOWED_ABS_EXPORT_ROOTS = frozenset({"work", "workspace", "tmp"})


def _is_safe_export_path_str(path: str) -> bool:
    """M-2 + M-4: Allow clean relative workspace paths AND clean absolute paths strictly inside `/work/...`,
    `/workspace/...`, or `/tmp/...` — rejecting `~`, `..`, `-`, `/dev/stdout`, `/proc/self/fd/1`, and special device segments."""
    s = path.strip()
    if not s or "\x00" in s or "\n" in s or s == "-":
        return False
    norm = s.replace("\\", "/")
    if norm.startswith("~") or (len(norm) >= 2 and norm[1] == ":"):
        return False
    low = norm.lower()
    if low.startswith(("file:", "fd:")):
        return False
    if norm.startswith("/"):
        parts = [p for p in low.split("/") if p and p != "."]
        if len(parts) < 2 or parts[0] not in _ALLOWED_ABS_EXPORT_ROOTS:
            return False
        return not any(p in _FORBIDDEN_EXPORT_SEGMENTS for p in parts)
    parts = [p for p in low.split("/") if p != "."]
    return bool(parts) and not any(p in _FORBIDDEN_EXPORT_SEGMENTS for p in parts)


def _extract_export_path_str(node: ast.AST, flow: _SandboxFlow) -> str | None:
    """Resolve a literal / Path / `/` / `os.path.join` export path expression into a single concrete path string."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return flow.safe_path_str_vars.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        lp = _extract_export_path_str(node.left, flow)
        rp = _extract_export_path_str(node.right, flow)
        if lp is None or rp is None:
            return None
        if rp.replace("\\", "/").startswith("/"):
            return rp
        return f"{lp.rstrip('/')}/{rp}"
    if isinstance(node, ast.Call):
        is_path_ctor = (isinstance(node.func, ast.Name) and node.func.id in flow.trusted_path_cls) or (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in flow.trusted_path_mods
            and node.func.attr in ("Path", "PosixPath", "PurePath")
        )
        is_os_join = (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "join"
            and isinstance(node.func.value, ast.Attribute)
            and node.func.value.attr == "path"
            and isinstance(node.func.value.value, ast.Name)
            and flow.imported_modules.get(node.func.value.value.id) == "os"
        )
        if (is_path_ctor or is_os_join) and node.args and not node.keywords:
            segs: list[str] = []
            for a in node.args:
                ap = _extract_export_path_str(a, flow)
                if ap is None:
                    return None
                if ap.replace("\\", "/").startswith("/"):
                    segs = [ap]
                else:
                    segs.append(ap)
            return "/".join(s.rstrip("/") if i < len(segs) - 1 else s for i, s in enumerate(segs))
    return None


def _is_safe_export_target(node: ast.AST, flow: _SandboxFlow) -> bool:
    """M-2 + M-4 + L-3: Validate an export destination (clean relative or `/workspace`/`/work`/`/tmp` path or safe `ExcelWriter`)."""
    if isinstance(node, ast.Name) and node.id in flow.excel_writer_vars:
        return True
    resolved = _extract_export_path_str(node, flow)
    return resolved is not None and _is_safe_export_path_str(resolved)


def _num_literal(node: ast.AST) -> Decimal | None:
    if (
        isinstance(node, ast.Constant)
        and not isinstance(node.value, bool)
        and isinstance(node.value, (int, float))
    ):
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
    if isinstance(node, ast.Call):
        fn = (
            node.func.id
            if isinstance(node.func, ast.Name)
            else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
        )
        if (
            isinstance(node.func, ast.Name)
            and fn in ("list", "dict", "set")
            and not node.args
            and not node.keywords
        ):
            return True
        if fn == "Counter" and not node.args and not node.keywords:
            return True
        if fn == "defaultdict" and not node.keywords and len(node.args) <= 1:
            if not node.args:
                return True
            a0 = node.args[0]
            if isinstance(a0, ast.Name) and a0.id in ("int", "float", "list", "dict", "set", "Decimal"):
                return True
            if isinstance(a0, ast.Constant) and a0.value is None:
                return True
            if (
                isinstance(a0, ast.Lambda)
                and not a0.args.args
                and (_num_literal(a0.body) == 0 or _is_empty_container(a0.body))
            ):
                return True
    return False


def _is_open_write(node: ast.Call, *, path_open: bool = False) -> bool:
    name = (
        node.func.id
        if isinstance(node.func, ast.Name)
        else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
    )
    if name in _SANDBOX_WRITE_METHODS:
        return True
    if name != "open":
        return False
    is_path_call = path_open or (
        isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Call)
        and (
            (
                isinstance(node.func.value.func, ast.Name)
                and node.func.value.func.id in ("Path", "PosixPath", "PurePath")
            )
            or (
                isinstance(node.func.value.func, ast.Attribute)
                and node.func.value.func.attr in ("Path", "PosixPath", "PurePath")
            )
        )
    )
    if is_path_call:
        mode_node = (
            node.args[0] if node.args else next((kw.value for kw in node.keywords if kw.arg == "mode"), None)
        )
    else:
        mode_node = (
            node.args[1]
            if len(node.args) >= 2
            else next((kw.value for kw in node.keywords if kw.arg == "mode"), None)
        )
    if mode_node is None:
        return False
    if not (isinstance(mode_node, ast.Constant) and isinstance(mode_node.value, str)):
        return True
    return not (set(mode_node.value) <= {"r", "b", "t", "U"})


def _root_name(node: ast.AST) -> str | None:
    cur: ast.AST = node
    while True:
        if isinstance(cur, (ast.Subscript, ast.Attribute)):
            cur = cur.value
        elif isinstance(cur, ast.Call) and isinstance(cur.func, ast.Attribute):
            cur = cur.func.value
        elif isinstance(cur, ast.IfExp):
            return _root_name(cur.body) or _root_name(cur.orelse)
        else:
            break
    return cur.id if isinstance(cur, ast.Name) else None


_SAFE_ADJ_UNIT_FIELDS = frozenset(
    {
        "unit",
        "units",
        "currency",
        "ccy",
        "curr",
        "suffix",
        "symbol",
        "sym",
        "scale",
        "uom",
    }
)


def _is_unit_field_fval(fv: ast.FormattedValue, flow: _SandboxFlow) -> bool:
    """M-3 + L-2: True ONLY for a direct unit/currency field lookup (`r['unit']`, `r.currency`) on a plain variable
    row from loaded data where neither that unit field was mutated anywhere (`df['unit'] = ...`, `{'unit': ...}`,
    `df[dyn] = ...`) nor the row/owner came from a constructed container, `Series`/`DataFrame`, or helper return!"""
    if fv.format_spec is not None or "*" in flow.mutated_unit_fields:
        return False
    val = fv.value
    if (
        isinstance(val, ast.Subscript)
        and isinstance(val.slice, ast.Constant)
        and isinstance(val.slice.value, str)
    ):
        fld = val.slice.value.strip().casefold()
        recv = val.value
    elif isinstance(val, ast.Attribute):
        fld = val.attr.strip().casefold()
        recv = val.value
    else:
        return False
    if fld not in _SAFE_ADJ_UNIT_FIELDS or fld in flow.mutated_unit_fields:
        return False
    if not isinstance(recv, ast.Name):
        return False
    if recv.id in flow.constructed_containers:
        return False
    return not (flow.container_owners.get(recv.id, set()) & flow.constructed_containers)


def _flatten_add_chain(node: ast.BinOp) -> list[ast.AST]:
    parts: list[ast.AST] = []
    stack: list[ast.AST] = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, ast.BinOp) and isinstance(cur.op, ast.Add):
            stack.append(cur.right)
            stack.append(cur.left)
        else:
            parts.append(cur)
    return parts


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
        self.imported_modules: dict[str, str] = {}
        self.imported_from_mod: dict[str, tuple[str, str]] = {}
        self.zero_vars: set[str] = set()
        self.one_vars: set[str] = set()
        self.empty_containers: set[str] = set()
        self.stringio_vars: set[str] = set()
        self.stringio_cls: set[str] = set()
        self.aliases: dict[str, str] = {}
        self.container_owners: dict[str, set[str]] = {}
        self.helper_fns: dict[str, ast.FunctionDef] = {}
        self.lambda_fns: dict[str, ast.Lambda] = {}
        self.exc_vars: set[str] = set()
        self.trusted_mod_aliases: dict[str, str] = {}
        self.trusted_loader_fns: set[str] = set()
        self.trusted_path_cls: set[str] = set()
        self.trusted_path_mods: set[str] = set()
        self.path_vars: set[str] = set()
        self.safe_path_str_vars: dict[str, str] = {}
        self.sql_str_vars: dict[str, str] = {}
        self.safe_sqlite_conns: set[str] = set()
        self.inmem_duckdb_conns: set[str] = set()
        self.small_int_vars: dict[str, int] = {}
        self.excel_writer_vars: set[str] = set()
        self.plot_objs: set[str] = set()
        self.ever_untainted: set[str] = set()
        self.non_init_untainted: set[str] = set()
        self.walrus_vars: set[str] = set()
        self.str_vars: set[str] = set()
        self.index_vars: set[str] = set()
        self.display_opt_vars: set[str] = set()
        self.option_setter_fns: set[str] = set()
        self.constructed_containers: set[str] = set()
        self.mutated_unit_fields: set[str] = set()
        self._last_call_is_void: bool = False
        self._last_call_is_nonfinal_ok: bool = False
        self._last_helper_has_non_none_ret: bool = False
        self.call_depth = 0
        self.budget: list[Any] = [0, None]
        self.has_exported_file = False
        self.terminated = False
        self.rejected = False
        self.has_tainted_output = False

    def _tick(self) -> bool:
        """Enforce global AST work + wall-clock budget across all clones/loops/helpers (M5)."""
        self.budget[0] += 1
        if self.budget[0] > _SANDBOX_MAX_STEPS or (
            self.budget[1] is not None and time.monotonic() >= self.budget[1]
        ):
            self.rejected = True
            return False
        return True

    def _clone(self) -> _SandboxFlow:
        c = _SandboxFlow()
        c.taint = dict(self.taint)
        c.assigned = set(self.assigned)
        c.imported = set(self.imported)
        c.imported_modules = dict(self.imported_modules)
        c.imported_from_mod = dict(self.imported_from_mod)
        c.zero_vars = set(self.zero_vars)
        c.one_vars = set(self.one_vars)
        c.empty_containers = set(self.empty_containers)
        c.stringio_vars = set(self.stringio_vars)
        c.stringio_cls = set(self.stringio_cls)
        c.aliases = dict(self.aliases)
        c.container_owners = {k: set(v) for k, v in self.container_owners.items()}
        c.helper_fns = dict(self.helper_fns)
        c.lambda_fns = dict(self.lambda_fns)
        c.exc_vars = set(self.exc_vars)
        c.trusted_mod_aliases = dict(self.trusted_mod_aliases)
        c.trusted_loader_fns = set(self.trusted_loader_fns)
        c.trusted_path_cls = set(self.trusted_path_cls)
        c.trusted_path_mods = set(self.trusted_path_mods)
        c.path_vars = set(self.path_vars)
        c.safe_path_str_vars = dict(self.safe_path_str_vars)
        c.sql_str_vars = dict(self.sql_str_vars)
        c.safe_sqlite_conns = set(self.safe_sqlite_conns)
        c.inmem_duckdb_conns = set(self.inmem_duckdb_conns)
        c.small_int_vars = dict(self.small_int_vars)
        c.excel_writer_vars = set(self.excel_writer_vars)
        c.plot_objs = set(self.plot_objs)
        c.ever_untainted = set(self.ever_untainted)
        c.non_init_untainted = set(self.non_init_untainted)
        c.walrus_vars = set(self.walrus_vars)
        c.str_vars = set(self.str_vars)
        c.index_vars = set(self.index_vars)
        c.display_opt_vars = set(self.display_opt_vars)
        c.option_setter_fns = set(self.option_setter_fns)
        c.constructed_containers = set(self.constructed_containers)
        c.mutated_unit_fields = set(self.mutated_unit_fields)
        c.call_depth = self.call_depth
        c.budget = self.budget
        c.has_exported_file = self.has_exported_file
        return c

    def _clear_binding(self, name: str) -> None:
        self.taint.pop(name, None)
        self.imported_modules.pop(name, None)
        self.imported_from_mod.pop(name, None)
        self.zero_vars.discard(name)
        self.one_vars.discard(name)
        self.empty_containers.discard(name)
        self.stringio_vars.discard(name)
        self.stringio_cls.discard(name)
        self.trusted_mod_aliases.pop(name, None)
        self.trusted_loader_fns.discard(name)
        self.trusted_path_cls.discard(name)
        self.trusted_path_mods.discard(name)
        self.path_vars.discard(name)
        self.safe_path_str_vars.pop(name, None)
        self.sql_str_vars.pop(name, None)
        self.safe_sqlite_conns.discard(name)
        self.inmem_duckdb_conns.discard(name)
        self.small_int_vars.pop(name, None)
        self.excel_writer_vars.discard(name)
        self.plot_objs.discard(name)
        self.helper_fns.pop(name, None)
        self.lambda_fns.pop(name, None)
        self.exc_vars.discard(name)
        self.aliases.pop(name, None)
        self.container_owners.pop(name, None)
        self.str_vars.discard(name)
        self.index_vars.discard(name)
        self.display_opt_vars.discard(name)
        self.option_setter_fns.discard(name)
        self.constructed_containers.discard(name)

    def _merge_branches(self, branches: list[_SandboxFlow]) -> None:
        """Conservatively merge control-flow branches: intersect trusted bindings, union untrusted/StringIO flags."""
        if not branches:
            return
        if any(b.rejected for b in branches):
            self.rejected = True
            return
        live = [b for b in branches if not b.terminated]
        if not live:
            self.terminated = True
            return
        branches = live
        all_assigned = set().union(*(b.assigned for b in branches))
        merged_non_init_untainted = set.union(*(b.non_init_untainted for b in branches))
        for name in all_assigned:
            self.assigned.add(name)
            taints = [b.taint.get(name, "none") for b in branches if name in b.assigned]
            if taints and all(t in _USABLE_TAINT for t in taints):
                self.taint[name] = "data"
            elif (
                name not in merged_non_init_untainted
                and any(b.taint.get(name) in _USABLE_TAINT for b in branches)
                and all(
                    (b.taint.get(name) in _USABLE_TAINT)
                    or (name in (b.zero_vars | b.one_vars | b.empty_containers))
                    for b in branches
                )
            ):
                self.taint[name] = "data"
            else:
                self.taint[name] = "none"
                if not all(name in b.zero_vars for b in branches):
                    self.zero_vars.discard(name)
                if not all(name in b.one_vars for b in branches):
                    self.one_vars.discard(name)
        self.imported = set.union(*(b.imported for b in branches))
        self.imported_modules = {
            k: v
            for k, v in branches[0].imported_modules.items()
            if all(b.imported_modules.get(k) == v for b in branches[1:])
        }
        self.imported_from_mod = {
            k: v
            for k, v in branches[0].imported_from_mod.items()
            if all(b.imported_from_mod.get(k) == v for b in branches[1:])
        }
        self.trusted_mod_aliases = {
            k: v
            for k, v in branches[0].trusted_mod_aliases.items()
            if all(b.trusted_mod_aliases.get(k) == v for b in branches[1:])
        }
        self.trusted_loader_fns = set.intersection(*(b.trusted_loader_fns for b in branches))
        self.trusted_path_cls = set.intersection(*(b.trusted_path_cls for b in branches))
        self.trusted_path_mods = set.intersection(*(b.trusted_path_mods for b in branches))
        self.path_vars = set.intersection(*(b.path_vars for b in branches))
        self.safe_path_str_vars = {
            k: v
            for k, v in branches[0].safe_path_str_vars.items()
            if all(b.safe_path_str_vars.get(k) == v for b in branches[1:])
        }
        self.sql_str_vars = {
            k: v
            for k, v in branches[0].sql_str_vars.items()
            if all(b.sql_str_vars.get(k) == v for b in branches[1:])
        }
        self.safe_sqlite_conns = set.intersection(*(b.safe_sqlite_conns for b in branches))
        self.inmem_duckdb_conns = set.union(*(b.inmem_duckdb_conns for b in branches))
        self.small_int_vars = {
            k: v
            for k, v in branches[0].small_int_vars.items()
            if all(b.small_int_vars.get(k) == v for b in branches[1:])
        }
        self.excel_writer_vars = set.intersection(*(b.excel_writer_vars for b in branches))
        self.plot_objs = set.intersection(*(b.plot_objs for b in branches))
        self.empty_containers = set.intersection(*(b.empty_containers for b in branches))
        self.helper_fns = {
            k: v
            for k, v in branches[0].helper_fns.items()
            if all(b.helper_fns.get(k) is v for b in branches[1:])
        }
        self.lambda_fns = {
            k: v
            for k, v in branches[0].lambda_fns.items()
            if all(b.lambda_fns.get(k) is v for b in branches[1:])
        }
        for b in branches:
            for k, owners in b.container_owners.items():
                self.container_owners.setdefault(k, set()).update(owners)
        self.stringio_vars = set.union(*(b.stringio_vars for b in branches))
        self.stringio_cls = set.union(*(b.stringio_cls for b in branches))
        self.ever_untainted = set.union(*(b.ever_untainted for b in branches))
        self.non_init_untainted = merged_non_init_untainted
        self.str_vars = set.union(*(b.str_vars for b in branches))
        self.index_vars = set.intersection(*(b.index_vars for b in branches))
        self.display_opt_vars = set.union(*(b.display_opt_vars for b in branches))
        self.option_setter_fns = set.union(*(b.option_setter_fns for b in branches))
        self.constructed_containers = set.union(*(b.constructed_containers for b in branches))
        self.mutated_unit_fields = set.union(*(b.mutated_unit_fields for b in branches))
        self.has_exported_file = self.has_exported_file or any(b.has_exported_file for b in branches)
        self.has_tainted_output = self.has_tainted_output or any(b.has_tainted_output for b in branches)

    def _is_plot_expr(self, node: ast.AST) -> bool:
        """M-5 + L-3: True for matplotlib/seaborn figure/axes handles (including `axes[0]`, `axes[0, 1]`,
        `plt.figure()`, `plt.subplots()`, `fig.add_subplot()`)."""
        if isinstance(node, ast.Name):
            return node.id in self.plot_objs
        if isinstance(node, ast.Subscript):
            return self._is_plot_expr(node.value)
        if isinstance(node, ast.Attribute) and _root_name(node.value) in self.plot_objs:
            return True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                mod = self.imported_modules.get(node.func.value.id, "")
                if mod in _SANDBOX_PLOT_MODULES or node.func.value.id in self.plot_objs:
                    return True
            elif self._is_plot_expr(node.func.value):
                return True
        return False

    def _record_unit_fields_in_ast(self, node: ast.AST) -> None:
        """L-2: Record any unit/currency field name created via dict/rename/agg/to_frame/reset_index/SQL."""
        for sub in ast.walk(node):
            if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                low = sub.value.strip().casefold()
                if low in _SAFE_ADJ_UNIT_FIELDS:
                    self.mutated_unit_fields.add(low)

    def _record_dict_unit_keys(self, node: ast.AST) -> None:
        if isinstance(node, ast.Dict):
            for k in node.keys:
                if (
                    isinstance(k, ast.Constant)
                    and isinstance(k.value, str)
                    and k.value.strip().casefold() in _SAFE_ADJ_UNIT_FIELDS
                ):
                    self.mutated_unit_fields.add(k.value.strip().casefold())
        elif isinstance(node, ast.DictComp):
            self.mutated_unit_fields.add("*")

    def _is_path_expr(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return node.id in self.path_vars
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in self.trusted_path_cls:
                return True
            if (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in self.trusted_path_mods
                and node.func.attr in ("Path", "PosixPath", "PurePath")
            ):
                return True
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            return self._is_path_expr(node.left)
        return False

    def _canon_key(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            cur = node.id
            seen: set[str] = set()
            while cur in self.aliases and cur not in seen:
                seen.add(cur)
                cur = self.aliases[cur]
            return f"Name({cur})"
        return ast.dump(node)

    def _is_stringio_cls_ref(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return node.id in _SANDBOX_STRINGIO or node.id in self.stringio_cls
        if isinstance(node, ast.Attribute):
            return node.attr in _SANDBOX_STRINGIO
        return False

    def _is_stringio_expr(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return node.id in self.stringio_vars
        if isinstance(node, ast.Call):
            fn = (
                node.func.id
                if isinstance(node.func, ast.Name)
                else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
            )
            return fn in _SANDBOX_STRINGIO or (isinstance(node.func, ast.Name) and fn in self.stringio_cls)
        return False

    def _collect_all_roots(self, node: ast.AST) -> set[str]:
        """M-1: Recursively gather ALL variable roots referenced anywhere inside an expression (`[[df]]`,
        `[x for x in [df]]`, `dict(a=rows[0])`, `np.asarray(df)`, `helper(df)`), expanded through `container_owners`."""
        found: set[str] = set()
        for sub_n in ast.walk(node):
            if isinstance(sub_n, ast.Name) and isinstance(sub_n.ctx, ast.Load):
                nm = sub_n.id
                if (
                    nm not in self.imported
                    and nm not in _PY_BUILTINS
                    and nm not in self.helper_fns
                    and nm not in self.lambda_fns
                ):
                    found.add(nm)
        expanded = set(found)
        for r in found:
            expanded |= self.container_owners.get(r, set())
            if r in self.aliases:
                expanded.add(self.aliases[r])
        return expanded

    def _is_index_expr(self, node: ast.AST) -> bool:
        """True for a ``range(...)`` / ``enumerate(...)`` loop index variable or simple integer offset (``i + 1``)."""
        if isinstance(node, ast.Name):
            return node.id in self.index_vars
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub)):
            ln, rn = _num_literal(node.left), _num_literal(node.right)
            if (
                self._is_index_expr(node.left)
                and rn is not None
                and rn == int(rn)
                and -1000 <= int(rn) <= 1000
            ):
                return True
            if (
                isinstance(node.op, ast.Add)
                and self._is_index_expr(node.right)
                and ln is not None
                and ln == int(ln)
                and -1000 <= int(ln) <= 1000
            ):
                return True
        return False

    def _is_str_expr(self, node: ast.AST) -> bool:
        """M-2: True when an expression produces a formatted/stringified value (blocks `str(a) + str(b)` stitching)."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return True
        if isinstance(node, ast.JoinedStr):
            return True
        if isinstance(node, ast.Name) and node.id in self.str_vars:
            return True
        if isinstance(node, ast.BinOp):
            if (
                isinstance(node.op, ast.Mod)
                and isinstance(node.left, ast.Constant)
                and isinstance(node.left.value, str)
            ):
                return True
            if isinstance(node.op, ast.Add) and (
                self._is_str_expr(node.left) or self._is_str_expr(node.right)
            ):
                return True
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in ("str", "repr", "format", "chr", "ascii"):
                return True
            if isinstance(node.func, ast.Attribute) and node.func.attr in (
                "format",
                "join",
                "to_string",
                "to_markdown",
                "strip",
                "lstrip",
                "rstrip",
                "lower",
                "upper",
                "title",
            ):
                return True
        return False

    def _set_var(self, name: str, t: _Taint, rhs: ast.AST | None = None) -> None:
        self._clear_binding(name)
        self.assigned.add(name)
        self.taint[name] = t
        is_empty_init = False
        if rhs is not None:
            if isinstance(rhs, ast.Name) and rhs.id in ("print", "display", "open"):
                self.rejected = True
                return
            if isinstance(rhs, ast.Attribute):
                r_root = _root_name(rhs.value)
                if rhs.attr in ("display", "options") and (
                    r_root in self.imported or r_root in self.display_opt_vars
                ):
                    self.display_opt_vars.add(name)
                elif rhs.attr in ("set_option", "option_context") and r_root in self.imported:
                    self.option_setter_fns.add(name)
            elif isinstance(rhs, ast.Name):
                if rhs.id in self.display_opt_vars:
                    self.display_opt_vars.add(name)
                if rhs.id in self.option_setter_fns:
                    self.option_setter_fns.add(name)
            if isinstance(rhs, (ast.Dict, ast.DictComp, ast.List, ast.Tuple, ast.Set)) or (
                isinstance(rhs, ast.Call)
                and (
                    (
                        isinstance(rhs.func, ast.Name)
                        and (
                            rhs.func.id in ("dict", "list", "tuple", "set")
                            or rhs.func.id in self.helper_fns
                            or rhs.func.id in self.lambda_fns
                        )
                    )
                    or (isinstance(rhs.func, ast.Attribute) and rhs.func.attr in ("Series", "DataFrame"))
                )
            ):
                self.constructed_containers.add(name)
            if isinstance(rhs, ast.Name) and rhs.id in self.constructed_containers:
                self.constructed_containers.add(name)
            if isinstance(rhs, ast.Subscript) and (_root_name(rhs) in self.constructed_containers):
                self.constructed_containers.add(name)
            p_str = _extract_export_path_str(rhs, self)
            if p_str is not None and not any(
                seg in _FORBIDDEN_EXPORT_SEGMENTS
                for seg in p_str.replace("\\", "/").lower().split("/")
                if seg and seg != "."
            ):
                self.safe_path_str_vars[name] = p_str
            sql_s = _extract_const_sql_str(rhs, self)
            if sql_s is not None:
                self.sql_str_vars[name] = sql_s
            if self._is_safe_sqlite_conn_expr(rhs):
                self.safe_sqlite_conns.add(name)
            if self._is_inmem_duckdb_expr(rhs):
                self.inmem_duckdb_conns.add(name)
            if (
                isinstance(rhs, ast.Constant)
                and not isinstance(rhs.value, bool)
                and isinstance(rhs.value, int)
                and 0 <= rhs.value <= 1_000
            ):
                self.small_int_vars[name] = rhs.value
            if self._is_plot_expr(rhs):
                self.plot_objs.add(name)
            if self._is_str_expr(rhs):
                self.str_vars.add(name)
            if isinstance(rhs, ast.Lambda):
                self.lambda_fns[name] = rhs
            if self._is_stringio_cls_ref(rhs):
                self.stringio_cls.add(name)
            num = _num_literal(rhs)
            if num == 0:
                self.zero_vars.add(name)
                is_empty_init = True
            elif num == 1:
                self.one_vars.add(name)
                is_empty_init = True
            if _is_empty_container(rhs):
                self.empty_containers.add(name)
                is_empty_init = True
            if self._is_stringio_expr(rhs):
                self.stringio_vars.add(name)
            if self._is_path_expr(rhs):
                self.path_vars.add(name)
            if isinstance(rhs, ast.Name):
                self.aliases[name] = self.aliases.get(rhs.id, rhs.id)
                self.container_owners[name] = set(self.container_owners.get(rhs.id, {rhs.id})) | {rhs.id}
                if rhs.id in self.helper_fns:
                    self.helper_fns[name] = self.helper_fns[rhs.id]
                if rhs.id in self.lambda_fns:
                    self.lambda_fns[name] = self.lambda_fns[rhs.id]
            else:
                expanded = self._collect_all_roots(rhs)
                if expanded:
                    self.container_owners[name] = expanded
        if t == "none":
            self.ever_untainted.add(name)
            if not is_empty_init:
                self.non_init_untainted.add(name)

    def _untaint_with_aliases(self, vname: str) -> None:
        affected: set[str] = {vname}
        affected |= self.container_owners.get(vname, set())
        for alias_k, alias_vs in list(self.container_owners.items()):
            if alias_k in affected or (alias_vs & affected):
                affected.add(alias_k)
                affected |= alias_vs
        for sym in affected:
            self.assigned.add(sym)
            self.taint[sym] = "none"
            self.empty_containers.discard(sym)
            self.zero_vars.discard(sym)
            self.one_vars.discard(sym)
            self.ever_untainted.add(sym)
            self.non_init_untainted.add(sym)

    def _is_safe_float_format_expr(self, node: ast.AST) -> bool:
        """M3 + L-1: Allow benign numeric display formatters (`None`, `'{:,.1f}'.format`, `'%.1f'`,
        `lambda x: f'{x:,.1f}'`) while blocking forged display formatters (`lambda x: '$344.2M'`, `'$344.2M'.format`,
        `'{$344.2M}%.0f'`)."""
        if isinstance(node, ast.Constant) and node.value is None:
            return True
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            s = node.value
            if len(s) > 64:
                return False
            real_specs = [m for m in _FMT_SPEC_MOD_RE.finditer(s) if m.group(0) != "%%"]
            if not real_specs:
                return False
            return not _str_has_suspicious_digits(_FMT_SPEC_MOD_RE.sub("", s))
        if (
            isinstance(node, ast.Attribute)
            and node.attr == "format"
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            s = node.value.value
            if len(s) > 64:
                return False
            fields = list(_FMT_SPEC_BRACE_RE.finditer(s))
            if not fields:
                return False
            for mf in fields:
                inner = mf.group(0)[1:-1]
                fld_name = inner.split(":", 1)[0].split("!", 1)[0]
                if fld_name not in ("", "0"):
                    return False
                if ":" in inner:
                    spec_s = inner.split(":", 1)[1]
                    if spec_s and not _SAFE_FSTR_SPEC_RE.fullmatch(spec_s):
                        return False
            return not _str_has_suspicious_digits(_FMT_SPEC_BRACE_RE.sub("", s))
        if isinstance(node, ast.Lambda) or (
            isinstance(node, ast.Name) and (node.id in self.helper_fns or node.id in self.lambda_fns)
        ):
            return self._inspect_callback(node) in _USABLE_TAINT
        return False

    def _is_safe_subscript_key(self, key: ast.AST) -> bool:
        """M1: Allow clean column names, tainted keys, loop indices, slices, and boolean row masks on subscript
        assignment, while blocking forged dict keys (`d['Revenue: $344.2M'] = n`, `d[3442/10] = n`)."""
        if isinstance(key, ast.Constant):
            if isinstance(key.value, str):
                return not _str_is_forged_label(key.value)
            if key.value is None or isinstance(key.value, bool):
                return True
            return isinstance(key.value, int) and key.value == 0
        if isinstance(key, ast.Slice):
            return all(
                bound is None
                or (isinstance(bound, ast.Constant) and isinstance(bound.value, int))
                or self._is_index_expr(bound)
                or self.eval_expr(bound) in _USABLE_TAINT
                for bound in (key.lower, key.upper, key.step)
            )
        if isinstance(key, ast.Tuple):
            return all(self._is_safe_subscript_key(e) for e in key.elts)
        if isinstance(key, ast.Compare):
            return self.eval_expr(key.left) in _USABLE_TAINT and not any(
                isinstance(c, ast.Constant) and isinstance(c.value, str) and _str_is_forged_label(c.value)
                for c in key.comparators
            )
        if self._is_index_expr(key):
            return True
        return self.eval_expr(key) in _USABLE_TAINT

    def _assign_target(self, target: ast.AST, t: _Taint, rhs: ast.AST | None = None) -> None:
        if isinstance(target, ast.Name):
            self._set_var(target.id, t, rhs)
        elif isinstance(target, (ast.Tuple, ast.List)):
            if isinstance(rhs, (ast.Tuple, ast.List)) and len(rhs.elts) == len(target.elts):
                evaluated = [(elt_r, self.eval_expr(elt_r)) for elt_r in rhs.elts]
                for elt_t, (elt_r, elt_val_t) in zip(target.elts, evaluated, strict=True):
                    self._assign_target(elt_t, elt_val_t, elt_r)
            else:
                rhs_roots = self._collect_all_roots(rhs) if rhs is not None else set()
                is_plot_unpack = rhs is not None and self._is_plot_expr(rhs)
                for elt in target.elts:
                    self._assign_target(elt, t)
                    if rhs_roots:
                        for n in ast.walk(elt):
                            if isinstance(n, ast.Name):
                                self.container_owners.setdefault(n.id, set()).update(rhs_roots)
                    if is_plot_unpack:
                        for n in ast.walk(elt):
                            if isinstance(n, ast.Name):
                                self.plot_objs.add(n.id)
        elif isinstance(target, ast.Starred):
            self._assign_target(target.value, t, rhs)
        elif isinstance(target, (ast.Subscript, ast.Attribute)):
            vname = _root_name(target)
            if isinstance(target, ast.Attribute):
                is_direct_pd_display = (
                    isinstance(target.value, ast.Attribute)
                    and target.value.attr == "display"
                    and isinstance(target.value.value, ast.Attribute)
                    and target.value.value.attr == "options"
                    and isinstance(target.value.value.value, ast.Name)
                    and target.value.value.value.id in self.imported
                )
                if is_direct_pd_display:
                    is_safe_display_opt = (
                        target.attr in _SAFE_PANDAS_DISPLAY_ATTRS
                        and rhs is not None
                        and (
                            (
                                isinstance(rhs, ast.Constant)
                                and (rhs.value is None or isinstance(rhs.value, (int, bool)))
                            )
                            or _num_literal(rhs) is not None
                        )
                    ) or (
                        target.attr == "float_format"
                        and rhs is not None
                        and self._is_safe_float_format_expr(rhs)
                    )
                    if not is_safe_display_opt:
                        self.rejected = True
                    return
                if not (
                    isinstance(target.value, ast.Name) and self.taint.get(target.value.id) in _USABLE_TAINT
                ):
                    self.rejected = True
                    return
            elif vname is not None and (
                vname in self.imported or vname in _PY_BUILTINS or vname in self.display_opt_vars
            ):
                self.rejected = True
                return
            if vname is not None:
                if isinstance(target, ast.Subscript):
                    sl = target.slice
                    if isinstance(sl, ast.Constant) and isinstance(sl.value, str):
                        fld = sl.value.strip().casefold()
                        if fld in _SAFE_ADJ_UNIT_FIELDS:
                            self.mutated_unit_fields.add(fld)
                    elif (
                        not isinstance(sl, (ast.Slice, ast.Compare))
                        and not (isinstance(sl, ast.Constant) and isinstance(sl.value, int))
                        and not self._is_index_expr(sl)
                    ):
                        self.mutated_unit_fields.add("*")
                    if not self._is_safe_subscript_key(target.slice):
                        self._untaint_with_aliases(vname)
                        return
                if t in _USABLE_TAINT and (
                    vname in self.empty_containers or self.taint.get(vname) in _USABLE_TAINT
                ):
                    self.taint[vname] = "data"
                    self.empty_containers.discard(vname)
                    if rhs is not None:
                        self.container_owners.setdefault(vname, set()).update(self._collect_all_roots(rhs))
                else:
                    self._untaint_with_aliases(vname)

    def eval_expr(self, node: ast.AST) -> _Taint:
        if self.rejected or not self._tick():
            return "none"
        if isinstance(node, ast.Constant):
            return "none"
        if isinstance(node, ast.Name):
            if node.id in self.assigned:
                return self.taint.get(node.id, "none")
            if node.id in self.imported or node.id in _PY_BUILTINS or node.id in self.helper_fns:
                return "none"
            return "data"
        if isinstance(node, ast.UnaryOp):
            if isinstance(node.op, (ast.UAdd, ast.USub, ast.Invert)):
                t = self.eval_expr(node.operand)
                if t == "expr":
                    return "expr"
                if isinstance(node.op, (ast.UAdd, ast.USub)) and t in _USABLE_TAINT:
                    return t
            return "none"
        if isinstance(node, ast.Attribute):
            if node.attr in _SANDBOX_FORBIDDEN_ATTRS:
                self.rejected = True
                return "none"
            if node.attr in _SANDBOX_STRICT_MUTATOR_ATTRS:
                r = _root_name(node.value)
                if r in self.imported or r in _PY_BUILTINS:
                    self.rejected = True
                else:
                    for sym in self._collect_all_roots(node.value):
                        self._untaint_with_aliases(sym)
                return "none"
            return "data" if self.eval_expr(node.value) in _USABLE_TAINT else "none"
        if isinstance(node, ast.Subscript):
            self.eval_expr(node.slice)
            return "data" if self.eval_expr(node.value) in _USABLE_TAINT else "none"
        if isinstance(node, ast.IfExp):
            self.eval_expr(node.test)
            bt, ot = self.eval_expr(node.body), self.eval_expr(node.orelse)
            return "data" if (bt in _USABLE_TAINT and ot in _USABLE_TAINT) else "none"
        if isinstance(node, ast.BoolOp):
            vals = [self.eval_expr(v) for v in node.values]
            return "data" if vals and all(v in _USABLE_TAINT for v in vals) else "none"
        if isinstance(node, ast.Compare):
            lt_c = self.eval_expr(node.left)
            comp_ts = [self.eval_expr(comp) for comp in node.comparators]
            if lt_c == "expr" or any(ct == "expr" for ct in comp_ts):
                all_ok_c = True
                for nd, nt in ((node.left, lt_c), *zip(node.comparators, comp_ts, strict=True)):
                    if nt in ("expr", *_USABLE_TAINT):
                        continue
                    if isinstance(nd, ast.Constant) and (
                        nd.value is None or isinstance(nd.value, (bool, str, int, float))
                    ):
                        continue
                    all_ok_c = False
                    break
                if all_ok_c:
                    return "expr"
            return "none"
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            if not node.elts:
                return "none"
            vals = [self.eval_expr(e) for e in node.elts]
            return "data" if all(v in _USABLE_TAINT for v in vals) else "none"
        if isinstance(node, ast.Dict):
            self._record_dict_unit_keys(node)
            if not node.values:
                return "none"
            for k in node.keys:
                if k is not None and self._ast_has_forged_literal(k, allow_ident_str=True):
                    return "none"
            vals = [self.eval_expr(v) for v in node.values]
            return "data" if all(v in _USABLE_TAINT for v in vals) else "none"
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return self._eval_comp(node.elt, node.generators)
        if isinstance(node, ast.DictComp):
            return self._eval_comp(node.value, node.generators, key=node.key)
        if isinstance(node, ast.NamedExpr):
            t = self.eval_expr(node.value)
            self._set_var(node.target.id, t, node.value)
            self.walrus_vars.add(node.target.id)
            return t
        if isinstance(node, ast.JoinedStr):
            fvals = [v for v in node.values if isinstance(v, ast.FormattedValue)]
            if not fvals:
                return "none"
            for idx_v, v in enumerate(node.values):
                if isinstance(v, ast.Constant) and isinstance(v.value, str):
                    adj_l = idx_v > 0 and isinstance(node.values[idx_v - 1], ast.FormattedValue)
                    adj_r = idx_v + 1 < len(node.values) and isinstance(
                        node.values[idx_v + 1], ast.FormattedValue
                    )
                    if adj_l and adj_r and v.value in ("", ".", ","):
                        return "none"
                    if _fmt_str_has_bad_digits(v.value, adj_left=adj_l, adj_right=adj_r):
                        return "none"
                elif (
                    isinstance(v, ast.FormattedValue)
                    and idx_v > 0
                    and isinstance(node.values[idx_v - 1], ast.FormattedValue)
                ):
                    prev_fv = node.values[idx_v - 1]

                    def _is_tabular_col_pad(fv_node: ast.FormattedValue, want_align: str) -> bool:
                        if fv_node.format_spec is None or not (
                            isinstance(fv_node.format_spec, ast.JoinedStr)
                            and all(
                                isinstance(x, ast.Constant) and isinstance(x.value, str)
                                for x in fv_node.format_spec.values
                            )
                        ):
                            return False
                        sp_s = "".join(
                            str(x.value) for x in fv_node.format_spec.values if isinstance(x, ast.Constant)
                        )
                        m_al = re.match(r"^[ \t]?([<>^])([1-9]\d?)", sp_s)
                        return bool(m_al and m_al.group(1) in (want_align, "^") and int(m_al.group(2)) >= 4)

                    if _is_unit_field_fval(prev_fv, self) == _is_unit_field_fval(v, self) and not (
                        _is_tabular_col_pad(prev_fv, "<") or _is_tabular_col_pad(v, ">")
                    ):
                        return "none"
            for fv in fvals:
                if fv.format_spec is not None:
                    if not (
                        isinstance(fv.format_spec, ast.JoinedStr)
                        and all(
                            isinstance(x, ast.Constant) and isinstance(x.value, str)
                            for x in fv.format_spec.values
                        )
                    ):
                        return "none"
                    spec_str = "".join(
                        str(x.value) for x in fv.format_spec.values if isinstance(x, ast.Constant)
                    )
                    if spec_str and not _SAFE_FSTR_SPEC_RE.fullmatch(spec_str):
                        return "none"
                if self.eval_expr(fv.value) not in _USABLE_TAINT:
                    return "none"
            return "data"
        if isinstance(node, ast.BinOp):
            return self._eval_binop(node)
        if isinstance(node, ast.Call):
            return self._eval_call(node)
        return "none"

    def _eval_comp(
        self, elt: ast.AST, generators: list[ast.comprehension], *, key: ast.AST | None = None
    ) -> _Taint:
        sub = self._clone()
        sub.ever_untainted = set()
        sub.walrus_vars = set()
        any_iter_tainted = False
        for gen in generators:
            it = sub.eval_expr(gen.iter)
            if it in _USABLE_TAINT:
                any_iter_tainted = True
            iter_roots = sub._collect_all_roots(gen.iter)
            sub._assign_target(gen.target, "data" if it in _USABLE_TAINT else "none")
            if iter_roots:
                for tn in ast.walk(gen.target):
                    if isinstance(tn, ast.Name):
                        sub.container_owners.setdefault(tn.id, set()).update(iter_roots)
            for cond in gen.ifs:
                sub.eval_expr(cond)
        key_ok = True
        if key is not None:
            key_ok = sub._is_safe_subscript_key(key)
        elt_t = sub.eval_expr(elt)
        if sub.rejected:
            self.rejected = True
        if sub.has_exported_file:
            self.has_exported_file = True
        self.mutated_unit_fields |= sub.mutated_unit_fields
        for bad_v in sub.ever_untainted:
            self._untaint_with_aliases(bad_v)
        for wv in sub.walrus_vars:
            self._set_var(wv, sub.taint.get(wv, "none"))
        if not key_ok:
            return "none"
        if elt_t in _USABLE_TAINT:
            return "data"
        if any_iter_tainted and _num_literal(elt) == 1:
            return "data"
        return "none"

    def _eval_binop(self, node: ast.BinOp) -> _Taint:
        if isinstance(node.op, (ast.Sub, ast.Div, ast.FloorDiv)) and self._canon_key(
            node.left
        ) == self._canon_key(node.right):
            return "none"
        if isinstance(node.op, ast.Add) and (self._is_str_expr(node.left) or self._is_str_expr(node.right)):
            parts = _flatten_add_chain(node)
            has_tainted_part = False
            for idx_p, part in enumerate(parts):
                is_lit = _is_plain_str_decoration(part)
                if is_lit:
                    adj_l = idx_p > 0 and not _is_plain_str_decoration(parts[idx_p - 1])
                    adj_r = idx_p + 1 < len(parts) and not _is_plain_str_decoration(parts[idx_p + 1])
                    if isinstance(part, ast.Constant) and isinstance(part.value, str):
                        if adj_l and adj_r and part.value in ("", ".", ","):
                            return "none"
                        if _fmt_str_has_bad_digits(part.value, adj_left=adj_l, adj_right=adj_r):
                            return "none"
                else:
                    if idx_p > 0 and not _is_plain_str_decoration(parts[idx_p - 1]):
                        return "none"
                    if self.eval_expr(part) not in _USABLE_TAINT:
                        return "none"
                    has_tainted_part = True
            return "data" if has_tainted_part else "none"
        lt, rt = self.eval_expr(node.left), self.eval_expr(node.right)
        ln, rn = _num_literal(node.left), _num_literal(node.right)

        if (
            isinstance(node.op, ast.Mod)
            and isinstance(node.left, ast.Constant)
            and isinstance(node.left.value, str)
        ):
            fmt_s = node.left.value
            if len(fmt_s) > 8_192:
                return "none"
            real_specs = [m for m in _FMT_SPEC_MOD_RE.finditer(fmt_s) if m.group(0) != "%%"]
            if not real_specs:
                return "none"
            cur_p = 0
            for idx_s, m_s in enumerate(real_specs):
                seg = fmt_s[cur_p : m_s.start()].replace("%%", "%")
                if idx_s > 0 and seg in ("", ".", ","):
                    return "none"
                if _fmt_str_has_bad_digits(seg, adj_left=idx_s > 0, adj_right=True):
                    return "none"
                cur_p = m_s.end()
            tail_seg = fmt_s[cur_p:].replace("%%", "%")
            if _fmt_str_has_bad_digits(tail_seg, adj_left=True, adj_right=False):
                return "none"
            return "data" if rt in _USABLE_TAINT else "none"

        if isinstance(node.op, (ast.Add, ast.Sub)):
            if lt == "expr" or rt == "expr":
                if (lt in ("expr", *_USABLE_TAINT) and rt in ("expr", *_USABLE_TAINT)) or (
                    (lt == "expr" and rn in (0, 1)) or (rt == "expr" and ln in (0, 1))
                ):
                    return "expr"
                return "none"
            if (lt == "zero" and rt in _USABLE_TAINT) or (rt == "zero" and lt in _USABLE_TAINT):
                return "data"
            if lt in _USABLE_TAINT and rt in _USABLE_TAINT:
                return "data"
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
            if isinstance(node.op, ast.Mult) and (
                self._is_str_expr(node.left) or self._is_str_expr(node.right)
            ):
                return "none"
            if ln == 0 or rn == 0:
                return "none"
            if lt == "expr" or rt == "expr":
                other_t, other_n = (rt, rn) if lt == "expr" else (lt, ln)
                if other_t in ("expr", *_USABLE_TAINT) or (
                    other_n is not None and abs(other_n) in _SANDBOX_SCALES
                ):
                    return "expr"
                return "none"
            if lt != "none" and rt != "none":
                if isinstance(node.op, ast.Mult):
                    return "data"
                return "ratio" if (lt in _USABLE_TAINT and rt in _USABLE_TAINT) else "data"
            tainted, num = (lt, rn) if lt != "none" else (rt, ln)
            if tainted in ("none", "factor", "factor_pow", "zero") or num is None:
                return "none"
            if tainted == "rate":
                return "rate" if abs(num) in _SANDBOX_RATE_SCALES else "none"
            return "data" if abs(num) in _SANDBOX_SCALES else "none"

        if isinstance(node.op, (ast.BitAnd, ast.BitOr, ast.BitXor)):
            if (
                (lt == "expr" or rt == "expr")
                and lt in ("expr", *_USABLE_TAINT)
                and rt in ("expr", *_USABLE_TAINT)
            ):
                return "expr"
            return "none"

        if isinstance(node.op, ast.Pow):
            if lt == "none" or rn == 0:
                return "none"
            if lt == "factor":
                return "factor_pow"
            if lt == "ratio":
                return "factor_pow"
            return "data" if lt in _USABLE_TAINT else "none"

        return "none"

    @staticmethod
    def _ast_has_mutation(node: ast.AST) -> bool:
        """M-2a: True if a callback body performs any in-place mutation (`update`, `append`, `pop`, `clear`,
        `sort`, `reverse`, subscript/attr assignment, `del`, or walrus)."""
        for sub in ast.walk(node):
            if isinstance(sub, (ast.Delete, ast.NamedExpr)):
                return True
            if isinstance(sub, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
                tgts = sub.targets if isinstance(sub, ast.Assign) else [sub.target]
                if any(isinstance(t, (ast.Subscript, ast.Attribute)) for t in tgts):
                    return True
            if isinstance(sub, ast.Call):
                fn = (
                    sub.func.attr
                    if isinstance(sub.func, ast.Attribute)
                    else (sub.func.id if isinstance(sub.func, ast.Name) else "")
                )
                if (
                    fn in _SANDBOX_STRICT_MUTATOR_ATTRS
                    or fn in _SANDBOX_INPLACE_ARG0_FUNCS
                    or fn in ("pop", "clear", "sort", "reverse", "remove", "discard")
                ):
                    return True
        return False

    def _eval_lambda_on_tainted(
        self,
        lam: ast.Lambda,
        *,
        receiver_root: str | None = None,
        forbid_mutation: bool = False,
    ) -> _Taint:
        if self.call_depth >= 8 or not self._tick():
            self.rejected = True
            return "none"
        if forbid_mutation and self._ast_has_mutation(lam.body):
            self.rejected = True
            return "none"
        sub = self._clone()
        sub.call_depth = self.call_depth + 1
        sub.ever_untainted = set()
        sub.non_init_untainted = set()
        pos_params = [a.arg for a in (*lam.args.posonlyargs, *lam.args.args)]
        param_names: set[str] = set()
        for idx_p, a in enumerate([*lam.args.posonlyargs, *lam.args.args, *lam.args.kwonlyargs]):
            sub._set_var(a.arg, "data")
            param_names.add(a.arg)
            if idx_p == 0 and receiver_root is not None and a.arg in pos_params[:1]:
                sub.container_owners[a.arg] = set(
                    self.container_owners.get(receiver_root, {receiver_root})
                ) | {receiver_root}
        if lam.args.vararg:
            sub._set_var(lam.args.vararg.arg, "data")
            param_names.add(lam.args.vararg.arg)
        if lam.args.kwarg:
            sub._set_var(lam.args.kwarg.arg, "data")
            param_names.add(lam.args.kwarg.arg)
        res = sub.eval_expr(lam.body)
        if sub.rejected or (forbid_mutation and sub.ever_untainted):
            self.rejected = True
        if sub.has_exported_file:
            self.has_exported_file = True
        self.mutated_unit_fields |= sub.mutated_unit_fields
        if (
            receiver_root is not None
            and pos_params
            and (pos_params[0] in sub.ever_untainted or sub.taint.get(pos_params[0]) == "none")
        ):
            self._untaint_with_aliases(receiver_root)
        for bad_v in sub.ever_untainted:
            if bad_v not in param_names:
                self._untaint_with_aliases(bad_v)
        return res

    def _inspect_callback(
        self,
        cb_node: ast.AST,
        *,
        receiver_root: str | None = None,
        forbid_mutation: bool = False,
    ) -> _Taint:
        """Evaluate any callback (`lambda`, lambda var, or helper `def`) on tainted input and propagate mutations (M-1, M-2a, M5)."""
        if isinstance(cb_node, ast.Lambda):
            return self._eval_lambda_on_tainted(
                cb_node, receiver_root=receiver_root, forbid_mutation=forbid_mutation
            )
        if isinstance(cb_node, ast.Name) and cb_node.id in self.lambda_fns:
            return self._eval_lambda_on_tainted(
                self.lambda_fns[cb_node.id], receiver_root=receiver_root, forbid_mutation=forbid_mutation
            )
        if isinstance(cb_node, ast.Name) and cb_node.id in self.helper_fns:
            fn_def = self.helper_fns[cb_node.id]
            if self.call_depth >= 8 or not self._tick():
                self.rejected = True
                return "none"
            if forbid_mutation and any(self._ast_has_mutation(st) for st in fn_def.body):
                self.rejected = True
                return "none"
            sub = self._clone()
            sub.call_depth = self.call_depth + 1
            sub.ever_untainted = set()
            sub.non_init_untainted = set()
            pos_params = [a.arg for a in (*fn_def.args.posonlyargs, *fn_def.args.args)]
            param_names: set[str] = set()
            for idx_p, a in enumerate([*fn_def.args.posonlyargs, *fn_def.args.args, *fn_def.args.kwonlyargs]):
                sub._set_var(a.arg, "data")
                param_names.add(a.arg)
                if idx_p == 0 and receiver_root is not None and a.arg in pos_params[:1]:
                    sub.container_owners[a.arg] = set(
                        self.container_owners.get(receiver_root, {receiver_root})
                    ) | {receiver_root}
            if fn_def.args.vararg:
                sub._set_var(fn_def.args.vararg.arg, "data")
                param_names.add(fn_def.args.vararg.arg)
            if fn_def.args.kwarg:
                sub._set_var(fn_def.args.kwarg.arg, "data")
                param_names.add(fn_def.args.kwarg.arg)
            helper_returns: list[tuple[_Taint, bool]] = []
            for st in fn_def.body:
                sub._exec_stmt(
                    st, is_last=False, in_helper=True, in_branch=True, helper_returns=helper_returns
                )
            if sub.rejected or (forbid_mutation and (sub.non_init_untainted or sub.ever_untainted)):
                self.rejected = True
            if sub.has_exported_file:
                self.has_exported_file = True
            self.mutated_unit_fields |= sub.mutated_unit_fields
            if (
                receiver_root is not None
                and pos_params
                and (
                    pos_params[0] in (sub.non_init_untainted | sub.ever_untainted)
                    or sub.taint.get(pos_params[0]) == "none"
                )
            ):
                self._untaint_with_aliases(receiver_root)
            for bad_v in sub.non_init_untainted | sub.ever_untainted:
                if bad_v not in param_names:
                    self._untaint_with_aliases(bad_v)
            non_none = [t for t, is_none in helper_returns if not is_none]
            return non_none[0] if non_none and all(t in _USABLE_TAINT for t in non_none) else "none"
        return "none"

    def _ast_has_forged_literal(self, node: ast.AST, *, allow_ident_str: bool = False) -> bool:
        """True if an argument AST carries a callback, forged-digit string, or untainted non-zero numeric literal."""
        if isinstance(node, ast.Lambda):
            self._inspect_callback(node)
            return True
        if isinstance(node, ast.Name) and (node.id in self.helper_fns or node.id in self.lambda_fns):
            self._inspect_callback(node)
            return True
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str):
                return (
                    _str_is_forged_label(node.value)
                    if allow_ident_str
                    else _str_has_suspicious_digits(node.value)
                )
            if isinstance(node.value, bool) or node.value is None:
                return False
            if isinstance(node.value, (int, float)):
                return node.value != 0
            return True
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return any(self._ast_has_forged_literal(e, allow_ident_str=allow_ident_str) for e in node.elts)
        if isinstance(node, ast.Dict):
            return any(
                (k is not None and self._ast_has_forged_literal(k, allow_ident_str=allow_ident_str))
                or (v is not None and self._ast_has_forged_literal(v, allow_ident_str=allow_ident_str))
                for k, v in zip(node.keys, node.values, strict=True)
            )
        return self.eval_expr(node) not in _USABLE_TAINT

    def _is_safe_sqlite_conn_expr(self, node: ast.AST) -> bool:
        """H-1(a) + M-3 (fail-closed): True ONLY when `node` is provably a disk `sqlite3.connect(<file>)` connection,
        cursor, or `closing(sqlite3.connect(<file>))` — every other connection defaults to DuckDB-safe validation!"""
        if isinstance(node, ast.Name):
            return node.id in self.safe_sqlite_conns
        if isinstance(node, ast.Call):
            if (
                len(node.args) == 1
                and not node.keywords
                and (
                    (isinstance(node.func, ast.Name) and node.func.id == "closing")
                    or (isinstance(node.func, ast.Attribute) and node.func.attr == "closing")
                )
            ):
                return self._is_safe_sqlite_conn_expr(node.args[0])
            if isinstance(node.func, ast.Attribute) and node.func.attr == "cursor":
                return self._is_safe_sqlite_conn_expr(node.func.value)
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "connect"
                and isinstance(node.func.value, ast.Name)
                and self.imported_modules.get(node.func.value.id) == "sqlite3"
            ):
                return not self._is_memory_connect(node)
            if isinstance(node.func, ast.Name) and self.imported_from_mod.get(node.func.id) == (
                "sqlite3",
                "connect",
            ):
                return not self._is_memory_connect(node)
        return False

    def _is_duckdb_connect_call(self, node: ast.AST) -> bool:
        if not isinstance(node, ast.Call):
            return False
        if isinstance(node.func, ast.Attribute) and node.func.attr == "connect":
            return (
                isinstance(node.func.value, ast.Name)
                and self.imported_modules.get(node.func.value.id) == "duckdb"
            )
        if isinstance(node.func, ast.Name):
            return self.imported_from_mod.get(node.func.id) == ("duckdb", "connect")
        return False

    def _is_inmem_duckdb_expr(self, node: ast.AST) -> bool:
        """M-2b: True for `duckdb.connect()` / `duckdb.connect(':memory:')` (or its cursor/`closing(...)`), which may
        ONLY query quoted file paths (`read_csv_auto('a.csv')`) or currently tainted Python DataFrames!"""
        if isinstance(node, ast.Name):
            return node.id in self.inmem_duckdb_conns
        if isinstance(node, ast.Call):
            if (
                len(node.args) == 1
                and not node.keywords
                and (
                    (isinstance(node.func, ast.Name) and node.func.id == "closing")
                    or (isinstance(node.func, ast.Attribute) and node.func.attr == "closing")
                )
            ):
                return self._is_inmem_duckdb_expr(node.args[0])
            if isinstance(node.func, ast.Attribute) and node.func.attr == "cursor":
                return self._is_inmem_duckdb_expr(node.func.value)
            if self._is_duckdb_connect_call(node):
                return self._is_memory_connect(node)
        return False

    def _is_safe_sql_filter_params(self, node: ast.AST) -> bool:
        """M-2b: Allow clean parameter tuples/lists/dicts (e.g. `(2024,)`) ONLY when ALL `?`/`%s` placeholders sit
        outside `SELECT` projections (never in `SELECT ?`!)."""
        if isinstance(node, ast.Constant):
            return node.value is None or isinstance(node.value, (bool, str, int, float))
        if isinstance(node, (ast.Tuple, ast.List)):
            return all(self._is_safe_sql_filter_params(e) for e in node.elts)
        if isinstance(node, ast.Dict):
            return all(
                (k is None or self._is_safe_sql_filter_params(k))
                and (v is not None and self._is_safe_sql_filter_params(v))
                for k, v in zip(node.keys, node.values, strict=True)
            )
        return self.eval_expr(node) in _USABLE_TAINT

    def _is_memory_connect(self, node: ast.Call) -> bool:
        if not node.args and not node.keywords:
            return True
        target = (
            node.args[0]
            if node.args
            else next((kw.value for kw in node.keywords if kw.arg == "database"), None)
        )
        if target is None:
            return True
        if self._is_path_expr(target):
            return False
        if isinstance(target, ast.Constant) and isinstance(target.value, str):
            low = target.value.strip().lower()
            return low == "" or low == ":memory:" or "mode=memory" in low
        return True

    def _output_literal_has_bad_digits(self, node: ast.AST) -> bool:
        """Inspect ONLY rendered output literal text (top-level strings, string BinOp(Add), and JoinedStr literal
        segments — NEVER format_spec like `:.1f` or subscript keys like `ws['C6']`)."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return _str_has_suspicious_digits(node.value)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            if (
                isinstance(node.left, ast.Constant)
                and isinstance(node.left.value, str)
                and isinstance(node.right, ast.Constant)
                and isinstance(node.right.value, str)
                and (re.search(r"\d", node.left.value) or re.search(r"\d", node.right.value))
            ):
                return True
            return self._output_literal_has_bad_digits(node.left) or self._output_literal_has_bad_digits(
                node.right
            )
        if isinstance(node, ast.JoinedStr):
            return any(
                isinstance(v, ast.Constant)
                and isinstance(v.value, str)
                and _str_has_suspicious_digits(v.value)
                for v in node.values
            )
        return False

    def _validate_print_call(self, node: ast.Call) -> None:
        sep_stitch = False
        for kw in node.keywords:
            if kw.arg in ("sep", "end"):
                if not (isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str)) or re.search(
                    r"\d", kw.value.value
                ):
                    self.rejected = True
                    return
                if kw.arg == "end" and (
                    not any(ch.isspace() for ch in kw.value.value) or "." in kw.value.value
                ):
                    self.rejected = True
                    return
                if kw.arg == "sep" and (kw.value.value in ("", ".", ",") or "." in kw.value.value):
                    sep_stitch = True
        for arg in node.args:
            if isinstance(arg, ast.Name) and arg.id in self.exc_vars:
                continue
            if not self._check_output_arg(arg):
                self.rejected = True
                return
            if self._output_literal_has_bad_digits(arg):
                self.rejected = True
                return
        if sep_stitch and len(node.args) >= 2:
            self.rejected = True

    def _eval_call(self, node: ast.Call, *, allow_top_print: bool = False) -> _Taint:
        self._last_call_is_void = False
        self._last_call_is_nonfinal_ok = False
        self._last_helper_has_non_none_ret = False
        if not isinstance(node.func, (ast.Name, ast.Attribute)):
            self.rejected = True
            return "none"
        fn_name = (
            node.func.id
            if isinstance(node.func, ast.Name)
            else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
        )
        is_path_open = (
            isinstance(node.func, ast.Attribute) and fn_name == "open" and self._is_path_expr(node.func.value)
        )
        if fn_name in _SANDBOX_FORBIDDEN or _is_open_write(node, path_open=is_path_open):
            self.rejected = True
            return "none"

        if (
            fn_name == "flush"
            and not node.args
            and not node.keywords
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Attribute)
            and node.func.value.attr in ("stdout", "stderr")
            and isinstance(node.func.value.value, ast.Name)
            and self.imported_modules.get(node.func.value.value.id) == "sys"
        ):
            self._last_call_is_void = True
            return "none"

        is_print = isinstance(node.func, ast.Name) and node.func.id in ("print", "display")
        is_attr_print = isinstance(node.func, ast.Attribute) and node.func.attr in (
            "print",
            "pprint",
            "echo",
            "secho",
        )
        is_write = isinstance(node.func, ast.Attribute) and node.func.attr in ("write", "display")
        if is_attr_print:
            self.rejected = True
            return "none"
        if is_print or is_write:
            if not allow_top_print:
                self.rejected = True
                return "none"
            self._validate_print_call(node)
            self._last_call_is_void = True
            return "none"

        is_warnings_cfg = (
            isinstance(node.func, ast.Name)
            and self.imported_from_mod.get(fn_name)
            in (("warnings", "filterwarnings"), ("warnings", "simplefilter"))
        ) or (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and self.imported_modules.get(node.func.value.id) == "warnings"
            and fn_name in _SANDBOX_SAFE_WARNINGS_FUNCS
        )
        if is_warnings_cfg:
            for a in (*node.args, *(kw.value for kw in node.keywords)):
                if (
                    isinstance(a, ast.Constant)
                    and isinstance(a.value, str)
                    and _str_has_suspicious_digits(a.value)
                ):
                    self.rejected = True
                    return "none"
                if not isinstance(a, (ast.Constant, ast.Name, ast.Attribute)):
                    self.rejected = True
                    return "none"
            self._last_call_is_void = True
            return "none"

        is_os_mkdir = (
            isinstance(node.func, ast.Name)
            and self.imported_from_mod.get(fn_name) in (("os", "makedirs"), ("os", "mkdir"))
        ) or (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and self.imported_modules.get(node.func.value.id) == "os"
            and fn_name in ("makedirs", "mkdir")
        )
        is_path_mkdir = (
            isinstance(node.func, ast.Attribute)
            and fn_name == "mkdir"
            and self._is_path_expr(node.func.value)
        )
        if is_os_mkdir or is_path_mkdir:
            if is_os_mkdir:
                p_arg = (
                    node.args[0]
                    if node.args
                    else next((kw.value for kw in node.keywords if kw.arg in ("name", "path")), None)
                )
                if p_arg is None or not _is_safe_export_target(p_arg, self):
                    self.rejected = True
                    return "none"
            for a in (*node.args, *(kw.value for kw in node.keywords)):
                if (
                    isinstance(a, ast.Constant)
                    and isinstance(a.value, str)
                    and _str_has_suspicious_digits(a.value)
                ):
                    self.rejected = True
                    return "none"
            self._last_call_is_void = True
            return "none"

        is_plot_call = isinstance(node.func, ast.Attribute) and (
            (
                isinstance(node.func.value, ast.Name)
                and self.imported_modules.get(node.func.value.id, "") in _SANDBOX_PLOT_MODULES
            )
            or self._is_plot_expr(node.func.value)
        )
        if is_plot_call:
            if fn_name not in _SANDBOX_SAFE_PLOT_CALLS:
                self.rejected = True
                return "none"
            for a in (*node.args, *(kw.value for kw in node.keywords)):
                self.eval_expr(a)
                if (
                    isinstance(a, ast.Constant)
                    and isinstance(a.value, str)
                    and _str_has_suspicious_digits(a.value)
                ):
                    self.rejected = True
                    return "none"
            if fn_name == "savefig":
                t_arg = (
                    node.args[0]
                    if node.args
                    else next((kw.value for kw in node.keywords if kw.arg == "fname"), None)
                )
                if t_arg is None or not _is_safe_export_target(t_arg, self):
                    self.rejected = True
                    return "none"
                self.has_exported_file = True
            if fn_name in _SANDBOX_VOID_PLOT_CALLS:
                self._last_call_is_void = True
            else:
                self._last_call_is_nonfinal_ok = True
            return "none"

        export_target = (
            node.args[0]
            if node.args
            else next(
                (
                    kw.value
                    for kw in node.keywords
                    if kw.arg in ("path_or_buf", "buf", "excel_writer", "path", "fname", "file", "fp")
                ),
                None,
            )
        )
        if fn_name in _SANDBOX_EXPORT_METHODS or (fn_name == "to_string" and export_target is not None):
            if fn_name in _SANDBOX_STR_OR_EXPORT_METHODS and export_target is None:
                pass
            elif fn_name == "to_sql":
                for kw in node.keywords:
                    if kw.arg == "buf":
                        self.rejected = True
                        return "none"
                self.has_exported_file = True
                self._last_call_is_void = True
                return "none"
            else:
                if export_target is None or not _is_safe_export_target(export_target, self):
                    self.rejected = True
                    return "none"
                self.has_exported_file = True
                self._last_call_is_void = True
                return "none"

        if fn_name in ("set_option", "option_context") or (
            isinstance(node.func, ast.Name) and fn_name in self.option_setter_fns
        ):
            if any(isinstance(a, ast.Starred) for a in node.args) or node.keywords:
                self.rejected = True
                return "none"
            if not node.args or len(node.args) % 2 != 0:
                self.rejected = True
                return "none"
            for k_node, v_node in zip(node.args[0::2], node.args[1::2], strict=True):
                if not (isinstance(k_node, ast.Constant) and isinstance(k_node.value, str)):
                    self.rejected = True
                    return "none"
                k_exact = k_node.value.strip().casefold()
                if k_exact not in _SAFE_PANDAS_OPTION_KEYS:
                    self.rejected = True
                    return "none"
                if k_exact == "display.float_format":
                    if not self._is_safe_float_format_expr(v_node):
                        self.rejected = True
                        return "none"
                elif not (
                    (
                        isinstance(v_node, ast.Constant)
                        and (v_node.value is None or isinstance(v_node.value, (int, bool)))
                    )
                    or _num_literal(v_node) is not None
                ):
                    self.rejected = True
                    return "none"
            self._last_call_is_void = True
            return "none"

        if (
            fn_name in _SANDBOX_INPLACE_ARG0_FUNCS
            and node.args
            and (
                isinstance(node.func, ast.Name)
                or (
                    isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                    and (node.func.value.id in self.imported or node.func.value.id in _PY_BUILTINS)
                )
            )
        ):
            target_roots = self._collect_all_roots(node.args[0])
            val_args = [*node.args[1:], *(kw.value for kw in node.keywords)]
            if target_roots and (
                not val_args or any(self.eval_expr(a) not in _USABLE_TAINT for a in val_args)
            ):
                for tr in target_roots:
                    self._untaint_with_aliases(tr)
            return "none"

        if isinstance(node.func, ast.Name) and fn_name in self.helper_fns:
            return self._eval_helper_call(self.helper_fns[fn_name], node, allow_top_print=allow_top_print)
        if isinstance(node.func, ast.Name) and fn_name in self.lambda_fns:
            lam = self.lambda_fns[fn_name]
            return self._eval_lambda_call(lam, node)
        if isinstance(node.func, ast.Name):
            if fn_name in self.imported_from_mod:
                src_mod, orig_nm = self.imported_from_mod[fn_name]
                top_mod = src_mod.split(".")[0]
                is_allowed_from = (
                    src_mod in _SANDBOX_SAFE_CALL_MODULES
                    or top_mod in _SANDBOX_SAFE_CALL_MODULES
                    or (src_mod in _SANDBOX_PLOT_MODULES and orig_nm in _SANDBOX_SAFE_PLOT_CALLS)
                    or (src_mod == "os" and orig_nm in _SANDBOX_SAFE_OS_FUNCS)
                    or (src_mod == "os.path" and orig_nm in _SANDBOX_SAFE_OS_PATH_FUNCS)
                    or (src_mod == "warnings" and orig_nm in _SANDBOX_SAFE_WARNINGS_FUNCS)
                )
                if not is_allowed_from:
                    self.rejected = True
                    return "none"
            elif (
                fn_name not in self.trusted_loader_fns
                and fn_name not in self.option_setter_fns
                and fn_name not in self.trusted_path_cls
                and fn_name not in _SANDBOX_SAFE_BUILTINS
            ) or (
                fn_name in self.assigned
                and fn_name not in self.trusted_loader_fns
                and fn_name not in self.option_setter_fns
            ):
                self.rejected = True
                return "none"
        if isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id in self.imported_modules:
                full_mod = self.imported_modules[node.func.value.id]
                top_mod = full_mod.split(".")[0]
                is_allowed_mod_call = (
                    full_mod in _SANDBOX_SAFE_CALL_MODULES
                    or top_mod in _SANDBOX_SAFE_CALL_MODULES
                    or (full_mod == "os" and fn_name in _SANDBOX_SAFE_OS_FUNCS)
                    or (full_mod == "os.path" and fn_name in _SANDBOX_SAFE_OS_PATH_FUNCS)
                )
                if not is_allowed_mod_call:
                    self.rejected = True
                    return "none"
            elif (
                isinstance(node.func.value, ast.Attribute)
                and node.func.value.attr == "path"
                and isinstance(node.func.value.value, ast.Name)
                and self.imported_modules.get(node.func.value.value.id) == "os"
            ):
                if fn_name not in _SANDBOX_SAFE_OS_PATH_FUNCS:
                    self.rejected = True
                    return "none"
                return "none"
            elif (
                isinstance(node.func.value, ast.Attribute)
                and isinstance(node.func.value.value, ast.Name)
                and node.func.value.value.id in self.imported_modules
            ):
                full_mod = self.imported_modules[node.func.value.value.id]
                top_mod = full_mod.split(".")[0]
                if full_mod not in _SANDBOX_SAFE_CALL_MODULES and top_mod not in _SANDBOX_SAFE_CALL_MODULES:
                    self.rejected = True
                    return "none"

        all_call_args = [*node.args, *(kw.value for kw in node.keywords)]
        has_stringio_arg = any(self._is_stringio_expr(a) for a in all_call_args)

        def _loader_arg_blocked() -> bool:
            if self.has_exported_file or has_stringio_arg:
                return True
            if (
                fn_name == "connect"
                and self._is_memory_connect(node)
                and not self._is_duckdb_connect_call(node)
            ):
                return True
            for kw in node.keywords:
                if kw.arg in ("converters", "true_values", "false_values", "date_parser", "dialect"):
                    self._ast_has_forged_literal(kw.value)
                    return True
                if kw.arg == "header":
                    hn = _num_literal(kw.value)
                    if isinstance(kw.value, ast.Constant) and (
                        kw.value.value is None or isinstance(kw.value.value, bool)
                    ):
                        continue
                    if hn is not None and hn == int(hn) and 0 <= int(hn) <= 50:
                        continue
                    if isinstance(kw.value, (ast.List, ast.Tuple)) and all(
                        (en := _num_literal(e)) is not None and en == int(en) and 0 <= int(en) <= 20
                        for e in kw.value.elts
                    ):
                        continue
                    return True
                if kw.arg in ("names", "columns"):
                    self._record_unit_fields_in_ast(kw.value)
                    if self._ast_has_forged_literal(kw.value, allow_ident_str=True):
                        return True
                if (
                    kw.arg == "params"
                    and fn_name not in ("read_sql", "read_sql_query")
                    and self._ast_has_forged_literal(kw.value)
                ):
                    return True
                if isinstance(kw.value, ast.Lambda) or (
                    isinstance(kw.value, ast.Name)
                    and (kw.value.id in self.helper_fns or kw.value.id in self.lambda_fns)
                ):
                    self._inspect_callback(kw.value)
                    return True
            for a in node.args[1:]:
                if isinstance(a, ast.Lambda) or (
                    isinstance(a, ast.Name) and (a.id in self.helper_fns or a.id in self.lambda_fns)
                ):
                    self._inspect_callback(a)
                    return True
            if fn_name in ("read_json", "read_html"):
                src_arg = (
                    node.args[0]
                    if node.args
                    else next((kw.value for kw in node.keywords if kw.arg in ("path_or_buf", "io")), None)
                )
                if src_arg is None or not _is_safe_file_path_arg(src_arg, self):
                    return True
            if fn_name in ("read_sql", "read_sql_query", "read_sql_table"):
                q_arg = (
                    node.args[0]
                    if node.args
                    else next((kw.value for kw in node.keywords if kw.arg == "sql"), None)
                )
                con_arg = (
                    node.args[1]
                    if len(node.args) >= 2
                    else next((kw.value for kw in node.keywords if kw.arg == "con"), None)
                )
                is_duck_con = con_arg is None or not self._is_safe_sqlite_conn_expr(con_arg)
                is_inmem_duck = con_arg is not None and self._is_inmem_duckdb_expr(con_arg)
                has_proj_ph = False
                if fn_name != "read_sql_table":
                    if q_arg is None:
                        return True
                    sql_ok, sql_txt, has_proj_ph = _is_safe_sql_literal(
                        q_arg, flow=self, is_duckdb=is_duck_con, is_mod_duckdb=is_inmem_duck
                    )
                    if not sql_ok:
                        return True
                    if _SQL_UNIT_ALIAS_RE.search(sql_txt):
                        self.mutated_unit_fields.add("*")
                if con_arg is None or self.eval_expr(con_arg) not in _USABLE_TAINT:
                    return True
                params_kw = next((kw.value for kw in node.keywords if kw.arg == "params"), None)
                if params_kw is not None:
                    if has_proj_ph and self._ast_has_forged_literal(params_kw):
                        return True
                    if not has_proj_ph and not self._is_safe_sql_filter_params(params_kw):
                        return True
                for extra_a in node.args[2:]:
                    if self._ast_has_forged_literal(extra_a):
                        return True
            return False

        if isinstance(node.func, ast.Name):
            if fn_name in self.trusted_loader_fns or (
                fn_name in ("open", "load") and fn_name not in self.assigned and fn_name not in self.imported
            ):
                return "none" if _loader_arg_blocked() else "data"
        elif isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id in self.trusted_mod_aliases:
                mod = self.trusted_mod_aliases[node.func.value.id]
                if fn_name in _TRUSTED_LOADER_MODULES.get(mod, ()):
                    return "none" if _loader_arg_blocked() else "data"
            if fn_name in ("read_text", "read_bytes", "open") and self._is_path_expr(node.func.value):
                return "none" if self.has_exported_file else "data"

        if isinstance(node.func, ast.Attribute):
            obj_t = self.eval_expr(node.func.value)
            root_var = _root_name(node.func.value)
            if fn_name == "format":
                vals = [self.eval_expr(a) for a in node.args] + [
                    self.eval_expr(kw.value) for kw in node.keywords
                ]
                if not (isinstance(node.func.value, ast.Constant) and isinstance(node.func.value.value, str)):
                    return "none"
                fmt_str = node.func.value.value
                if len(fmt_str) > 8_192:
                    return "none"
                masked = fmt_str.replace("{{", "\x00").replace("}}", "\x01")
                if "{" not in masked:
                    return "none"
                fields = list(_FMT_SPEC_BRACE_RE.finditer(masked))
                if not fields:
                    return "none"
                cur_f = 0
                for idx_f, mf in enumerate(fields):
                    seg = masked[cur_f : mf.start()].replace("\x00", "{").replace("\x01", "}")
                    if "{" in seg or "}" in seg:
                        return "none"
                    if idx_f > 0 and seg in ("", ".", ","):
                        return "none"
                    if _fmt_str_has_bad_digits(seg, adj_left=idx_f > 0, adj_right=True):
                        return "none"
                    inner = mf.group(0)[1:-1]
                    if ":" in inner:
                        spec_s = inner.split(":", 1)[1]
                        if spec_s and not _SAFE_FSTR_SPEC_RE.fullmatch(spec_s):
                            return "none"
                    cur_f = mf.end()
                tail_f = masked[cur_f:].replace("\x00", "{").replace("\x01", "}")
                if (
                    "{" in tail_f
                    or "}" in tail_f
                    or _fmt_str_has_bad_digits(tail_f, adj_left=True, adj_right=False)
                ):
                    return "none"
                return "data" if vals and all(v in _USABLE_TAINT for v in vals) else "none"
            if fn_name == "join" and obj_t not in _USABLE_TAINT:
                vals = [self.eval_expr(a) for a in node.args] + [
                    self.eval_expr(kw.value) for kw in node.keywords
                ]
                if not (isinstance(node.func.value, ast.Constant) and isinstance(node.func.value.value, str)):
                    return "none"
                sep_s = node.func.value.value
                if sep_s == "" or "." in sep_s or re.search(r"\d", sep_s):
                    return "none"
                if sep_s == "," and any(
                    isinstance(sub_n, (ast.JoinedStr, ast.List, ast.Tuple))
                    and any(
                        self._is_str_expr(e)
                        for e in (sub_n.elts if isinstance(sub_n, (ast.List, ast.Tuple)) else [sub_n])
                    )
                    for a in node.args
                    for sub_n in ast.walk(a)
                ):
                    return "none"
                return "data" if vals and all(v in _USABLE_TAINT for v in vals) else "none"
            if (
                fn_name in ("append", "appendleft", "extend", "extendleft", "insert", "update", "setdefault")
                and root_var is not None
            ):
                if (
                    fn_name == "insert"
                    and len(node.args) >= 2
                    and isinstance(node.args[1], ast.Constant)
                    and isinstance(node.args[1].value, str)
                    and node.args[1].value.strip().casefold() in _SAFE_ADJ_UNIT_FIELDS
                ):
                    self.mutated_unit_fields.add(node.args[1].value.strip().casefold())
                if fn_name in ("update", "setdefault"):
                    for a_u in node.args:
                        self._record_dict_unit_keys(a_u)
                    for kw_u in node.keywords:
                        if kw_u.arg and kw_u.arg.strip().casefold() in _SAFE_ADJ_UNIT_FIELDS:
                            self.mutated_unit_fields.add(kw_u.arg.strip().casefold())
                vals = [self.eval_expr(a) for a in node.args] + [
                    self.eval_expr(kw.value) for kw in node.keywords
                ]
                if (
                    vals
                    and all(v in _USABLE_TAINT for v in vals)
                    and (root_var in self.empty_containers or obj_t in _USABLE_TAINT)
                ):
                    self.taint[root_var] = "data"
                    self.empty_containers.discard(root_var)
                    for a_node in (*node.args, *(kw.value for kw in node.keywords)):
                        self.container_owners.setdefault(root_var, set()).update(
                            self._collect_all_roots(a_node)
                        )
                else:
                    self._untaint_with_aliases(root_var)
                if fn_name != "setdefault":
                    self._last_call_is_void = True
                return self.taint.get(root_var, "none") if fn_name == "setdefault" else "none"
            if fn_name in ("fill", "put", "isetitem") and root_var is not None:
                val_args = [*node.args, *(kw.value for kw in node.keywords)]
                if not val_args or any(self.eval_expr(a) not in _USABLE_TAINT for a in val_args):
                    self._untaint_with_aliases(root_var)
                return "none"
            if fn_name == "cell" and root_var is not None:
                val_kw = next(
                    (kw.value for kw in node.keywords if kw.arg == "value"),
                    node.args[2] if len(node.args) >= 3 else None,
                )
                if val_kw is not None and self.eval_expr(val_kw) not in _USABLE_TAINT:
                    self._untaint_with_aliases(root_var)
                    return "none"
            is_sql_mod = isinstance(node.func.value, ast.Name) and self.imported_modules.get(
                node.func.value.id, ""
            ) in ("duckdb", "sqlite3")
            is_mod_duckdb = (
                isinstance(node.func.value, ast.Name)
                and self.imported_modules.get(node.func.value.id, "") == "duckdb"
            )
            is_inmem_duck = self._is_inmem_duckdb_expr(node.func.value)
            is_duck_con_call = (
                is_mod_duckdb or is_inmem_duck or not self._is_safe_sqlite_conn_expr(node.func.value)
            )
            if fn_name in ("execute", "executemany") or (
                fn_name in ("sql", "query")
                and (
                    is_sql_mod
                    or is_inmem_duck
                    or (obj_t in _USABLE_TAINT and self._is_duckdb_connect_call(node.func.value))
                    or (obj_t in _USABLE_TAINT and fn_name == "sql")
                )
            ):
                q_node = (
                    node.args[0]
                    if node.args
                    else next((kw.value for kw in node.keywords if kw.arg in ("sql", "query")), None)
                )
                sql_ok, sql_txt, has_proj_ph = (
                    _is_safe_sql_literal(
                        q_node,
                        flow=self,
                        is_duckdb=is_duck_con_call,
                        is_mod_duckdb=(is_mod_duckdb or is_inmem_duck),
                    )
                    if q_node is not None
                    else (False, "", False)
                )
                if not sql_ok:
                    self.has_exported_file = True
                    self.rejected = True
                    return "none"
                if _SQL_UNIT_ALIAS_RE.search(sql_txt):
                    self.mutated_unit_fields.add("*")
                for extra_a in (
                    *node.args[1:],
                    *(kw.value for kw in node.keywords if kw.arg not in ("sql", "query")),
                ):
                    if has_proj_ph:
                        if self._ast_has_forged_literal(extra_a):
                            return "none"
                    elif not self._is_safe_sql_filter_params(extra_a):
                        return "none"
                if obj_t in _USABLE_TAINT or is_sql_mod:
                    self._last_call_is_nonfinal_ok = True
                    return "data" if not self.has_exported_file else "none"
                return "none"
            if obj_t == "expr":
                if fn_name in _SANDBOX_SAFE_READ_METHODS or fn_name in _SANDBOX_FILTER_PREDICATE_METHODS:
                    is_pred = fn_name in _SANDBOX_FILTER_PREDICATE_METHODS or fn_name in (
                        "is_in",
                        "is_between",
                    )
                    for a in node.args:
                        at_e = self.eval_expr(a)
                        if at_e in ("expr", *_USABLE_TAINT):
                            continue
                        if (
                            is_pred
                            and isinstance(a, (ast.List, ast.Tuple, ast.Set))
                            and all(
                                isinstance(e, ast.Constant)
                                and (e.value is None or isinstance(e.value, (bool, str, int, float)))
                                for e in a.elts
                            )
                        ):
                            continue
                        if (
                            is_pred
                            and isinstance(a, ast.Constant)
                            and (a.value is None or isinstance(a.value, (bool, str, int, float)))
                        ):
                            continue
                        if isinstance(a, ast.Constant) and (
                            a.value is None or isinstance(a.value, (bool, str))
                        ):
                            if isinstance(a.value, str) and _str_is_forged_label(a.value):
                                return "none"
                            continue
                        en = _num_literal(a)
                        if en is not None and (
                            en == 0 or (fn_name == "round" and en == int(en) and 0 <= int(en) <= 6)
                        ):
                            continue
                        return "none"
                    return "expr"
                return "none"
            if obj_t in _USABLE_TAINT:
                if fn_name == "reverse" or (
                    fn_name == "sort"
                    and not node.args
                    and not any(
                        kw.arg in ("by", "descending", "nulls_last", "maintain_order") for kw in node.keywords
                    )
                ):
                    if fn_name == "sort":
                        key_kw = next((kw.value for kw in node.keywords if kw.arg == "key"), None)
                        if key_kw is not None and not self._validate_sort_key_cb(
                            key_kw, receiver_root=root_var
                        ):
                            self.rejected = True
                            return "none"
                    self._last_call_is_void = True
                    return "none"
                if fn_name in _SANDBOX_FILTER_PREDICATE_METHODS:
                    for a in (*node.args, *(kw.value for kw in node.keywords)):
                        if isinstance(a, ast.Lambda) or (
                            isinstance(a, ast.Name) and (a.id in self.helper_fns or a.id in self.lambda_fns)
                        ):
                            self._inspect_callback(a, receiver_root=root_var)
                            return "none"
                        self.eval_expr(a)
                    return "data"
                if fn_name == "info":
                    buf_kw = next(
                        (kw.value for kw in node.keywords if kw.arg == "buf"),
                        node.args[1] if len(node.args) >= 2 else None,
                    )
                    if buf_kw is not None and not (isinstance(buf_kw, ast.Constant) and buf_kw.value is None):
                        self.rejected = True
                        return "none"
                    if not allow_top_print:
                        self.rejected = True
                        return "none"
                    self.has_tainted_output = True
                    self._last_call_is_void = True
                    return "none"
                if fn_name in ("commit", "rollback", "close", "seek"):
                    if fn_name in ("commit", "rollback") and (node.args or node.keywords):
                        self.rejected = True
                        return "none"
                    self._last_call_is_void = True
                    return "none"
                if fn_name in (
                    "assign",
                    "agg",
                    "aggregate",
                    "rename",
                    "to_frame",
                    "reset_index",
                    "set_axis",
                    "add_prefix",
                    "add_suffix",
                ):
                    for a_u in node.args:
                        self._record_unit_fields_in_ast(a_u)
                    for kw_a in node.keywords:
                        if kw_a.arg and kw_a.arg.strip().casefold() in _SAFE_ADJ_UNIT_FIELDS:
                            self.mutated_unit_fields.add(kw_a.arg.strip().casefold())
                        self._record_unit_fields_in_ast(kw_a.value)
                if fn_name in ("get", "pop"):
                    default_node = (
                        node.args[1]
                        if len(node.args) >= 2
                        else next((kw.value for kw in node.keywords if kw.arg == "default"), None)
                    )
                    if default_node is not None:
                        if isinstance(default_node, ast.Constant) and default_node.value is None:
                            return "data"
                        if _num_literal(default_node) == 0:
                            return "data"
                        return "data" if self.eval_expr(default_node) in _USABLE_TAINT else "none"
                    return "data"
                inplace_kw = next((kw.value for kw in node.keywords if kw.arg == "inplace"), None)
                is_inplace = inplace_kw is not None and not (
                    isinstance(inplace_kw, ast.Constant) and inplace_kw.value is False
                )
                if is_inplace and fn_name in _SANDBOX_SAFE_INPLACE_METHODS:
                    self._last_call_is_void = True
                    return "data"
                if fn_name in _SANDBOX_MUTATING_METHODS or is_inplace:
                    val_args = [*node.args, *(kw.value for kw in node.keywords if kw.arg != "inplace")]
                    res_t: _Taint = "none"
                    if fn_name == "fillna" and len(val_args) == 1 and _num_literal(val_args[0]) == 0:
                        res_t = "data"
                    elif fn_name in ("mul", "multiply", "div", "divide", "truediv") and len(val_args) == 1:
                        num = _num_literal(val_args[0])
                        if (num is not None and abs(num) in _SANDBOX_SCALES) or self.eval_expr(
                            val_args[0]
                        ) in _USABLE_TAINT:
                            res_t = "data"
                    elif fn_name == "add" and root_var is not None and len(val_args) == 1:
                        if self.eval_expr(val_args[0]) in _USABLE_TAINT:
                            res_t = "data"
                        else:
                            self._untaint_with_aliases(root_var)
                            res_t = "none"
                    elif fn_name in ("merge", "join"):
                        ok_m = True
                        for a in node.args:
                            if self.eval_expr(a) not in _USABLE_TAINT and not (
                                isinstance(a, ast.Constant) and isinstance(a.value, (str, bool, type(None)))
                            ):
                                ok_m = False
                        for kw in node.keywords:
                            if kw.arg in _SANDBOX_SAFE_KWARGS:
                                continue
                            if self.eval_expr(kw.value) not in _USABLE_TAINT and not (
                                isinstance(kw.value, ast.Constant)
                                and isinstance(kw.value.value, (str, bool, type(None)))
                            ):
                                ok_m = False
                        res_t = "data" if ok_m else "none"
                    elif fn_name in ("reindex", "shift"):
                        fv = next((kw.value for kw in node.keywords if kw.arg == "fill_value"), None)
                        if (
                            fv is None
                            or self.eval_expr(fv) in _USABLE_TAINT
                            or _num_literal(fv) == 0
                            or (isinstance(fv, ast.Constant) and fv.value is None)
                        ):
                            res_t = "data"
                    elif (
                        fn_name
                        in (
                            "agg",
                            "aggregate",
                            "apply",
                            "applymap",
                            "map",
                            "map_elements",
                            "transform",
                            "pipe",
                            "combine",
                            "combine_first",
                        )
                        and val_args
                    ):
                        is_agg_fn = fn_name in ("agg", "aggregate")
                        ok_all = True
                        for a in val_args:
                            if isinstance(a, ast.Lambda) or (
                                isinstance(a, ast.Name)
                                and (a.id in self.lambda_fns or a.id in self.helper_fns)
                            ):
                                if self._inspect_callback(a, receiver_root=root_var) not in _USABLE_TAINT:
                                    ok_all = False
                                    break
                            elif (
                                is_agg_fn
                                and (
                                    (
                                        isinstance(a, ast.Constant)
                                        and isinstance(a.value, str)
                                        and bool(re.fullmatch(r"[A-Za-z_]+", a.value))
                                    )
                                    or (
                                        isinstance(a, (ast.List, ast.Tuple))
                                        and all(
                                            isinstance(e, ast.Constant)
                                            and isinstance(e.value, str)
                                            and bool(re.fullmatch(r"[A-Za-z_]+", e.value))
                                            for e in a.elts
                                        )
                                    )
                                    or (
                                        isinstance(a, ast.Dict)
                                        and all(
                                            (
                                                isinstance(v, ast.Constant)
                                                and isinstance(v.value, str)
                                                and bool(re.fullmatch(r"[A-Za-z_]+", v.value))
                                            )
                                            or (
                                                isinstance(v, (ast.List, ast.Tuple))
                                                and all(
                                                    isinstance(e, ast.Constant)
                                                    and isinstance(e.value, str)
                                                    and bool(re.fullmatch(r"[A-Za-z_]+", e.value))
                                                    for e in v.elts
                                                )
                                            )
                                            for v in a.values
                                            if v is not None
                                        )
                                    )
                                    or (
                                        isinstance(a, ast.Tuple)
                                        and len(a.elts) == 2
                                        and all(
                                            isinstance(e, ast.Constant)
                                            and isinstance(e.value, str)
                                            and not _str_is_forged_label(e.value)
                                            for e in a.elts
                                        )
                                    )
                                )
                            ) or (
                                fn_name == "transform"
                                and isinstance(a, ast.Constant)
                                and isinstance(a.value, str)
                                and bool(re.fullmatch(r"[A-Za-z_]+", a.value))
                            ):
                                continue
                            elif self.eval_expr(a) not in ("expr", *_USABLE_TAINT):
                                ok_all = False
                                break
                        res_t = "data" if ok_all else "none"
                    elif val_args and all(self.eval_expr(a) in _USABLE_TAINT for a in val_args):
                        res_t = "data"
                    if is_inplace and root_var is not None:
                        if res_t not in _USABLE_TAINT:
                            self._untaint_with_aliases(root_var)
                        else:
                            self.taint[root_var] = res_t
                    return res_t
                if fn_name in _SANDBOX_SAFE_READ_METHODS:
                    is_selector = fn_name in _SANDBOX_COL_SELECTOR_METHODS
                    for kw in node.keywords:
                        if kw.arg in ("initial", "fill_value", "default"):
                            if (
                                self.eval_expr(kw.value) not in _USABLE_TAINT
                                and _num_literal(kw.value) != 0
                                and not (isinstance(kw.value, ast.Constant) and kw.value.value is None)
                            ):
                                return "none"
                            continue
                        if kw.arg == "float_format" and fn_name in ("to_string", "to_markdown"):
                            if not self._is_safe_float_format_expr(kw.value):
                                return "none"
                            continue
                        if kw.arg == "floatfmt" and fn_name == "to_markdown":
                            if (
                                isinstance(kw.value, ast.Constant)
                                and isinstance(kw.value.value, str)
                                and (not kw.value.value or _SAFE_FSTR_SPEC_RE.fullmatch(kw.value.value))
                            ):
                                continue
                            if isinstance(kw.value, (ast.List, ast.Tuple)) and all(
                                isinstance(e, ast.Constant)
                                and isinstance(e.value, str)
                                and (not e.value or _SAFE_FSTR_SPEC_RE.fullmatch(e.value))
                                for e in kw.value.elts
                            ):
                                continue
                            return "none"
                        if kw.arg in (
                            "header",
                            "columns",
                            "names",
                            "index",
                            "labels",
                            "mapper",
                            "by",
                            "suffixes",
                            "id_vars",
                            "value_vars",
                            "var_name",
                            "value_name",
                        ):
                            if self._ast_has_forged_literal(kw.value, allow_ident_str=True):
                                return "none"
                            continue
                        if kw.arg in ("na_rep", "sep", "delimiter", "tablefmt"):
                            if self._ast_has_forged_literal(kw.value, allow_ident_str=False):
                                return "none"
                            continue
                        if kw.arg in (
                            "row",
                            "column",
                            "min_row",
                            "max_row",
                            "min_col",
                            "max_col",
                        ) and fn_name in ("cell", "iter_rows", "iter_cols"):
                            cn = _num_literal(kw.value)
                            if (
                                (isinstance(kw.value, ast.Constant) and kw.value.value is None)
                                or (cn is not None and cn == int(cn) and 1 <= int(cn) <= 1_000_000)
                                or self._is_index_expr(kw.value)
                                or self.eval_expr(kw.value) in _USABLE_TAINT
                            ):
                                continue
                            return "none"
                        if isinstance(kw.value, ast.Lambda) or (
                            isinstance(kw.value, ast.Name)
                            and (kw.value.id in self.helper_fns or kw.value.id in self.lambda_fns)
                        ):
                            cb_t = self._inspect_callback(kw.value, receiver_root=root_var)
                            if (
                                fn_name in ("groupby", "group_by")
                                and kw.arg == "by"
                                and (cb_t in _USABLE_TAINT or _is_pure_non_numeric_bucket_cb(kw.value))
                            ):
                                continue
                            return "none"
                        if kw.arg not in _SANDBOX_SAFE_KWARGS:
                            kt = self.eval_expr(kw.value)
                            if (
                                kt not in _USABLE_TAINT
                                and not (
                                    isinstance(kw.value, ast.Constant)
                                    and isinstance(kw.value.value, (bool, type(None)))
                                )
                                and not (
                                    isinstance(kw.value, ast.Constant)
                                    and isinstance(kw.value.value, str)
                                    and not _str_is_forged_label(kw.value.value)
                                )
                            ):
                                num = _num_literal(kw.value)
                                if num != 0:
                                    return "none"
                    for a in node.args:
                        if isinstance(a, ast.Lambda) or (
                            isinstance(a, ast.Name) and (a.id in self.helper_fns or a.id in self.lambda_fns)
                        ):
                            cb_t = self._inspect_callback(a, receiver_root=root_var)
                            if fn_name in ("groupby", "group_by") and (
                                cb_t in _USABLE_TAINT or _is_pure_non_numeric_bucket_cb(a)
                            ):
                                continue
                            return "none"
                        if fn_name in ("rename", "to_string", "to_markdown", "pivot_table"):
                            if self._ast_has_forged_literal(a, allow_ident_str=True):
                                return "none"
                            continue
                        if fn_name == "cell" and self._is_index_expr(a):
                            continue
                        if fn_name == "astype":
                            if isinstance(a, ast.Name) and a.id in ("int", "float", "str", "bool"):
                                continue
                            if (
                                isinstance(a, ast.Attribute)
                                and isinstance(a.value, ast.Name)
                                and a.value.id in self.imported
                                and a.attr
                                in (
                                    "int8",
                                    "int16",
                                    "int32",
                                    "int64",
                                    "uint8",
                                    "uint16",
                                    "uint32",
                                    "uint64",
                                    "float16",
                                    "float32",
                                    "float64",
                                    "str_",
                                    "bool_",
                                )
                            ):
                                continue
                        at = self.eval_expr(a)
                        if at in _USABLE_TAINT:
                            continue
                        if at == "expr" and fn_name in (
                            "select",
                            "filter",
                            "with_columns",
                            "group_by",
                            "sort",
                            "agg",
                        ):
                            continue
                        if (
                            isinstance(a, (ast.List, ast.Tuple))
                            and fn_name in ("select", "filter", "with_columns", "group_by", "sort", "agg")
                            and all(
                                self.eval_expr(e) in ("expr", *_USABLE_TAINT)
                                or (
                                    isinstance(e, ast.Constant)
                                    and isinstance(e.value, str)
                                    and not _str_is_forged_label(e.value)
                                )
                                for e in a.elts
                            )
                        ):
                            continue
                        if isinstance(a, ast.Constant) and (a.value is None or isinstance(a.value, bool)):
                            continue
                        if (
                            isinstance(a, ast.Constant)
                            and isinstance(a.value, str)
                            and not (
                                _str_is_forged_label(a.value)
                                if is_selector
                                else _str_has_suspicious_digits(a.value)
                            )
                        ):
                            continue
                        if isinstance(a, (ast.List, ast.Tuple)) and all(
                            isinstance(e, ast.Constant)
                            and isinstance(e.value, str)
                            and not (
                                _str_is_forged_label(e.value)
                                if is_selector
                                else _str_has_suspicious_digits(e.value)
                            )
                            for e in a.elts
                        ):
                            continue
                        num = _num_literal(a)
                        if num is None and isinstance(a, ast.Name) and a.id in self.small_int_vars:
                            num = Decimal(self.small_int_vars[a.id])
                        if num is not None:
                            if fn_name == "quantile" and Decimal(0) <= num <= Decimal(1):
                                continue
                            if (
                                fn_name
                                in (
                                    "head",
                                    "tail",
                                    "round",
                                    "nlargest",
                                    "nsmallest",
                                    "most_common",
                                    "diff",
                                    "rolling",
                                    "first",
                                    "last",
                                    "fetchmany",
                                    "read",
                                    "cell",
                                    "split",
                                    "rsplit",
                                )
                                and num == int(num)
                                and -10 <= int(num) <= 1_000_000
                            ):
                                continue
                            if num == 0:
                                continue
                        return "none"
                    return "data"
                self.has_exported_file = True
                if root_var is not None:
                    self._untaint_with_aliases(root_var)
                return "none"
            if fn_name == "get" and root_var is not None and root_var in self.empty_containers:
                default_node = (
                    node.args[1]
                    if len(node.args) >= 2
                    else next((kw.value for kw in node.keywords if kw.arg == "default"), None)
                )
                if default_node is not None and _num_literal(default_node) == 0:
                    return "zero"
            if (
                fn_name == "col"
                and isinstance(node.func.value, ast.Name)
                and self.imported_modules.get(node.func.value.id) == "polars"
                and node.args
                and all(
                    isinstance(a, ast.Constant)
                    and isinstance(a.value, str)
                    and not _str_is_forged_label(a.value)
                    for a in node.args
                )
                and not node.keywords
            ):
                return "expr"
            if fn_name == "add" and root_var is not None and root_var not in self.imported:
                val_args = [*node.args, *(kw.value for kw in node.keywords)]
                if (
                    val_args
                    and all(self.eval_expr(a) in _USABLE_TAINT for a in val_args)
                    and root_var in self.empty_containers
                ):
                    self.taint[root_var] = "data"
                    self.empty_containers.discard(root_var)
                else:
                    self._untaint_with_aliases(root_var)
                return "none"
            if fn_name == "info":
                self.rejected = True
                return "none"
            if fn_name in ("close", "seek", "sort", "reverse", "clear"):
                if fn_name == "sort":
                    key_kw = next((kw.value for kw in node.keywords if kw.arg == "key"), None)
                    if key_kw is not None and not self._validate_sort_key_cb(key_kw, receiver_root=root_var):
                        self.rejected = True
                        return "none"
                self._last_call_is_void = True
                return "none"
            if root_var is not None and root_var in self.imported:
                return self._eval_func_args(fn_name, node)
            if (
                fn_name not in _SANDBOX_SAFE_UNT_METHODS
                and fn_name not in _SANDBOX_SAFE_READ_METHODS
                and fn_name not in _SANDBOX_MUTATING_METHODS
                and fn_name not in _SANDBOX_SAFE_INPLACE_METHODS
            ):
                self.rejected = True
            return "none"

        if fn_name in self.helper_fns:
            return self._eval_helper_call(self.helper_fns[fn_name], node, allow_top_print=allow_top_print)

        return self._eval_func_args(fn_name, node)

    def _validate_sort_key_cb(self, cb: ast.AST, *, receiver_root: str | None = None) -> bool:
        """M-4 + M-2a: Allow ONLY mutation-free lambdas, inspected helpers, or pure safe builtins as `key=` callbacks!"""
        if isinstance(cb, ast.Lambda) or (
            isinstance(cb, ast.Name) and (cb.id in self.helper_fns or cb.id in self.lambda_fns)
        ):
            self._inspect_callback(cb, receiver_root=receiver_root, forbid_mutation=True)
            return not self.rejected
        return bool(
            isinstance(cb, ast.Name) and cb.id in _SANDBOX_SAFE_MAP_BUILTINS and cb.id not in self.assigned
        )

    def _eval_func_args(self, fn_name: str, node: ast.Call) -> _Taint:
        out_kw = next((kw.value for kw in node.keywords if kw.arg == "out"), None)
        if fn_name == "dict":
            for kw_d in node.keywords:
                if kw_d.arg and kw_d.arg.strip().casefold() in _SAFE_ADJ_UNIT_FIELDS:
                    self.mutated_unit_fields.add(kw_d.arg.strip().casefold())
        if not node.args:
            if fn_name == "dict" and node.keywords:
                kvals = [self.eval_expr(kw.value) for kw in node.keywords]
                return "data" if all(v in _USABLE_TAINT for v in kvals) else "none"
            return "none"
        if fn_name in ("map", "filter") and len(node.args) >= 2:
            cb = node.args[0]
            iter_root = _root_name(node.args[1])
            if isinstance(cb, ast.Lambda) or (
                isinstance(cb, ast.Name) and (cb.id in self.helper_fns or cb.id in self.lambda_fns)
            ):
                cb_t = self._inspect_callback(cb, receiver_root=iter_root, forbid_mutation=True)
            elif (
                isinstance(cb, ast.Name)
                and cb.id in _SANDBOX_SAFE_MAP_BUILTINS
                and cb.id not in self.assigned
            ):
                cb_t = "data"
            else:
                self.rejected = True
                return "none"
            iter_taints = [self.eval_expr(a) for a in node.args[1:]]
            if fn_name == "filter":
                return "data" if all(t in _USABLE_TAINT for t in iter_taints) else "none"
            return (
                "data" if cb_t in _USABLE_TAINT and all(t in _USABLE_TAINT for t in iter_taints) else "none"
            )
        arg_taints = [self.eval_expr(a) for a in node.args]

        def _finish(res: _Taint) -> _Taint:
            if out_kw is not None and res not in _USABLE_TAINT:
                for rn in self._collect_all_roots(out_kw):
                    self._untaint_with_aliases(rn)
            return res

        if fn_name == "enumerate":
            if arg_taints[0] not in _USABLE_TAINT:
                return _finish("none")
            start_arg = (
                node.args[1]
                if len(node.args) >= 2
                else next((kw.value for kw in node.keywords if kw.arg == "start"), None)
            )
            if start_arg is not None:
                sn = _num_literal(start_arg)
                if sn is None or sn != int(sn) or not (0 <= int(sn) <= 10):
                    return _finish("none")
            return _finish("data")
        if fn_name == "round":
            return _finish(arg_taints[0] if arg_taints[0] in _USABLE_TAINT else "none")
        if fn_name == "format":
            if arg_taints[0] not in _USABLE_TAINT:
                return _finish("none")
            if len(node.args) >= 2:
                spec_a = node.args[1]
                if not (
                    isinstance(spec_a, ast.Constant)
                    and isinstance(spec_a.value, str)
                    and (not spec_a.value or _SAFE_FSTR_SPEC_RE.fullmatch(spec_a.value))
                ):
                    return _finish("none")
            return _finish("data")
        if fn_name == "sum":
            if arg_taints[0] not in _USABLE_TAINT:
                return _finish("none")
            if len(node.args) >= 2 and _num_literal(node.args[1]) != 0 and arg_taints[1] not in _USABLE_TAINT:
                return _finish("none")
            start_kw = next((kw.value for kw in node.keywords if kw.arg == "start"), None)
            if (
                start_kw is not None
                and _num_literal(start_kw) != 0
                and self.eval_expr(start_kw) not in _USABLE_TAINT
            ):
                return _finish("none")
            return _finish("data")
        if fn_name in ("nlargest", "nsmallest") and len(node.args) >= 2:
            kn = _num_literal(node.args[0])
            if kn is None and isinstance(node.args[0], ast.Name) and node.args[0].id in self.small_int_vars:
                kn = Decimal(self.small_int_vars[node.args[0].id])
            key_kw = next((kw.value for kw in node.keywords if kw.arg == "key"), None)
            if key_kw is not None and not self._validate_sort_key_cb(
                key_kw, receiver_root=_root_name(node.args[1])
            ):
                self.rejected = True
                return _finish("none")
            if (
                arg_taints[1] in _USABLE_TAINT
                and kn is not None
                and kn == int(kn)
                and 0 <= int(kn) <= 1_000_000
            ):
                return _finish("data")
            return _finish("none")
        if fn_name == "groupby" and len(node.args) >= 1:
            key_arg = (
                node.args[1]
                if len(node.args) >= 2
                else next((kw.value for kw in node.keywords if kw.arg == "key"), None)
            )
            if key_arg is not None and not self._validate_sort_key_cb(
                key_arg, receiver_root=_root_name(node.args[0])
            ):
                self.rejected = True
                return _finish("none")
            return _finish("data" if arg_taints[0] in _USABLE_TAINT else "none")
        if fn_name in ("min", "max"):
            first_root = _root_name(node.args[0]) if node.args else None
            for kw in node.keywords:
                if kw.arg == "key":
                    if not self._validate_sort_key_cb(kw.value, receiver_root=first_root):
                        self.rejected = True
                        return _finish("none")
                elif kw.arg == "default":
                    if (
                        self.eval_expr(kw.value) not in _USABLE_TAINT
                        and _num_literal(kw.value) != 0
                        and not (isinstance(kw.value, ast.Constant) and kw.value.value is None)
                    ):
                        return _finish("none")
                elif self.eval_expr(kw.value) not in _USABLE_TAINT:
                    return _finish("none")
            return _finish("data" if all(t in _USABLE_TAINT for t in arg_taints) else "none")
        if fn_name in ("average", "weighted_average"):
            kw_w = next((kw.value for kw in node.keywords if kw.arg == "weights"), None)
            if arg_taints[0] not in _USABLE_TAINT:
                return _finish("none")
            if kw_w is not None and self.eval_expr(kw_w) not in _USABLE_TAINT:
                return _finish("none")
            return _finish("data")
        if fn_name == "next":
            if arg_taints[0] not in _USABLE_TAINT:
                return _finish("none")
            if (
                len(node.args) >= 2
                and arg_taints[1] not in _USABLE_TAINT
                and _num_literal(node.args[1]) != 0
                and not (isinstance(node.args[1], ast.Constant) and node.args[1].value is None)
            ):
                return _finish("none")
            return _finish("data")
        if arg_taints[0] not in _USABLE_TAINT:
            return _finish("none")
        for a, t in zip(node.args[1:], arg_taints[1:], strict=True):
            if t in _USABLE_TAINT:
                continue
            if isinstance(a, ast.Constant) and isinstance(a.value, (bool, type(None))):
                continue
            if isinstance(a, ast.Constant) and isinstance(a.value, str) and not _str_is_forged_label(a.value):
                continue
            num = _num_literal(a)
            if num is not None and (
                num == 0 or (fn_name in _SANDBOX_SCALE_FUNCS and abs(num) in _SANDBOX_SCALES)
            ):
                continue
            return _finish("none")
        for kw in node.keywords:
            if kw.arg == "out":
                continue
            if kw.arg in (
                "name",
                "columns",
                "index",
                "names",
                "labels",
                "suffixes",
            ) and self._ast_has_forged_literal(kw.value, allow_ident_str=True):
                return _finish("none")
            if kw.arg in ("na_rep", "sep", "delimiter", "tablefmt") and self._ast_has_forged_literal(
                kw.value, allow_ident_str=False
            ):
                return _finish("none")
            if kw.arg == "key" and fn_name in ("sorted", "min", "max", "nsmallest", "nlargest", "groupby"):
                if not self._validate_sort_key_cb(
                    kw.value, receiver_root=_root_name(node.args[0]) if node.args else None
                ):
                    self.rejected = True
                    return _finish("none")
                continue
            kt = self.eval_expr(kw.value)
            if kt in _USABLE_TAINT:
                continue
            if kw.arg in _SANDBOX_SAFE_KWARGS:
                if isinstance(kw.value, ast.Lambda) or (
                    isinstance(kw.value, ast.Name)
                    and (kw.value.id in self.helper_fns or kw.value.id in self.lambda_fns)
                ):
                    self._inspect_callback(kw.value)
                    return _finish("none")
                continue
            if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, (bool, type(None))):
                continue
            if (
                isinstance(kw.value, ast.Constant)
                and isinstance(kw.value.value, str)
                and not _str_is_forged_label(kw.value.value)
            ):
                continue
            return _finish("none")
        return _finish("data")

    def _bind_call_params(
        self, sig: ast.arguments, call: ast.Call
    ) -> tuple[_SandboxFlow, bool, dict[str, set[str]]]:
        """Bind positional, keyword-only, default, *args, and **kwargs parameters onto a cloned frame."""
        pos_params = [a.arg for a in (*sig.posonlyargs, *sig.args)]
        kw_params = [a.arg for a in sig.kwonlyargs]
        all_named = set(pos_params) | set(kw_params)
        sub = self._clone()
        sub.call_depth = self.call_depth + 1
        for pname in all_named:
            sub._set_var(pname, "none")
        if sig.defaults:
            for pname, d_expr in zip(pos_params[-len(sig.defaults) :], sig.defaults, strict=True):
                sub._set_var(pname, self.eval_expr(d_expr), d_expr)
        for pname, d_expr in zip(kw_params, sig.kw_defaults, strict=True):
            if d_expr is not None:
                sub._set_var(pname, self.eval_expr(d_expr), d_expr)
        any_tainted = False
        param_arg_roots: dict[str, set[str]] = {}
        extra_pos_taints: list[_Taint] = []
        extra_pos_roots: set[str] = set()
        for idx, raw_arg in enumerate(call.args):
            arg = raw_arg.value if isinstance(raw_arg, ast.Starred) else raw_arg
            at = self.eval_expr(arg)
            if at in _USABLE_TAINT:
                any_tainted = True
            arg_roots = self._collect_all_roots(arg)
            if idx < len(pos_params) and not isinstance(raw_arg, ast.Starred):
                pname = pos_params[idx]
                sub._set_var(pname, at, arg)
                if arg_roots:
                    param_arg_roots.setdefault(pname, set()).update(arg_roots)
            else:
                extra_pos_taints.append(at)
                extra_pos_roots.update(arg_roots)
                if isinstance(raw_arg, ast.Starred):
                    for pname in pos_params[idx:]:
                        if arg_roots:
                            param_arg_roots.setdefault(pname, set()).update(arg_roots)
        extra_kw_taints: list[_Taint] = []
        extra_kw_roots: set[str] = set()
        for kw in call.keywords:
            at = self.eval_expr(kw.value)
            if at in _USABLE_TAINT:
                any_tainted = True
            arg_roots = self._collect_all_roots(kw.value)
            if kw.arg and kw.arg in all_named:
                sub._set_var(kw.arg, at, kw.value)
                if arg_roots:
                    param_arg_roots.setdefault(kw.arg, set()).update(arg_roots)
            else:
                extra_kw_taints.append(at)
                extra_kw_roots.update(arg_roots)
                if kw.arg is None:
                    for pname in all_named:
                        if arg_roots:
                            param_arg_roots.setdefault(pname, set()).update(arg_roots)
        if sig.vararg:
            vt: _Taint = (
                "data" if (extra_pos_taints and all(t in _USABLE_TAINT for t in extra_pos_taints)) else "none"
            )
            sub._set_var(sig.vararg.arg, vt)
            if extra_pos_roots:
                param_arg_roots.setdefault(sig.vararg.arg, set()).update(extra_pos_roots)
                sub.container_owners.setdefault(sig.vararg.arg, set()).update(extra_pos_roots)
        if sig.kwarg:
            kt: _Taint = (
                "data" if (extra_kw_taints and all(t in _USABLE_TAINT for t in extra_kw_taints)) else "none"
            )
            sub._set_var(sig.kwarg.arg, kt)
            if extra_kw_roots:
                param_arg_roots.setdefault(sig.kwarg.arg, set()).update(extra_kw_roots)
                sub.container_owners.setdefault(sig.kwarg.arg, set()).update(extra_kw_roots)
        return sub, any_tainted, param_arg_roots

    def _eval_lambda_call(self, lam: ast.Lambda, call: ast.Call) -> _Taint:
        if self.call_depth >= 8:
            self.rejected = True
            return "none"
        sub, any_tainted, param_arg_roots = self._bind_call_params(lam.args, call)
        param_names = {a.arg for a in (*lam.args.posonlyargs, *lam.args.args, *lam.args.kwonlyargs)}
        if lam.args.vararg:
            param_names.add(lam.args.vararg.arg)
        if lam.args.kwarg:
            param_names.add(lam.args.kwarg.arg)
        sub.ever_untainted = set()
        sub.non_init_untainted = set()
        res = sub.eval_expr(lam.body)
        if sub.rejected:
            self.rejected = True
            return "none"
        if sub.has_exported_file:
            self.has_exported_file = True
        self.mutated_unit_fields |= sub.mutated_unit_fields
        for pname, caller_roots in param_arg_roots.items():
            if pname in (sub.ever_untainted | sub.non_init_untainted) or sub.taint.get(pname) == "none":
                for caller_root in caller_roots:
                    self._untaint_with_aliases(caller_root)
        for bad_v in sub.ever_untainted | sub.non_init_untainted:
            if bad_v not in param_names:
                self._untaint_with_aliases(bad_v)
        return res if any_tainted else "none"

    def _eval_helper_call(
        self, fn_def: ast.FunctionDef, call: ast.Call, *, allow_top_print: bool = False
    ) -> _Taint:
        if self.call_depth >= 8:
            self.rejected = True
            return "none"
        sub, any_tainted, param_arg_roots = self._bind_call_params(fn_def.args, call)
        param_names = {a.arg for a in (*fn_def.args.posonlyargs, *fn_def.args.args, *fn_def.args.kwonlyargs)}
        if fn_def.args.vararg:
            param_names.add(fn_def.args.vararg.arg)
        if fn_def.args.kwarg:
            param_names.add(fn_def.args.kwarg.arg)
        sub.ever_untainted = set()
        sub.non_init_untainted = set()
        helper_returns: list[tuple[_Taint, bool]] = []
        for st in fn_def.body:
            sub._exec_stmt(
                st,
                is_last=False,
                in_helper=True,
                allow_helper_print=allow_top_print,
                in_branch=True,
                helper_returns=helper_returns,
            )
        if sub.rejected:
            self.rejected = True
        if sub.has_exported_file:
            self.has_exported_file = True
        if allow_top_print and sub.has_tainted_output:
            self.has_tainted_output = True
        self.mutated_unit_fields |= sub.mutated_unit_fields
        for pname, caller_roots in param_arg_roots.items():
            if pname in sub.non_init_untainted or sub.taint.get(pname) == "none":
                for caller_root in caller_roots:
                    self._untaint_with_aliases(caller_root)
        for bad_v in sub.non_init_untainted:
            if bad_v not in param_names:
                self._untaint_with_aliases(bad_v)
        non_none = [t for t, is_none in helper_returns if not is_none]
        self._last_helper_has_non_none_ret = bool(non_none)
        if not non_none:
            self._last_call_is_void = True
            return "none"
        if sub.rejected or not any_tainted:
            return "none"
        return non_none[0] if all(t in _USABLE_TAINT for t in non_none) else "none"

    def _check_output_arg(self, node: ast.AST) -> bool:
        """Validate one argument printed/written to output; sets ``has_tainted_output`` when tainted."""
        if _is_plain_str_decoration(node):
            return True
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            l_plain = _is_plain_str_decoration(node.left)
            r_plain = _is_plain_str_decoration(node.right)
            if l_plain and r_plain:
                return True
            if l_plain:
                if (
                    isinstance(node.left, ast.Constant)
                    and isinstance(node.left.value, str)
                    and _fmt_str_has_bad_digits(node.left.value, adj_right=True)
                ):
                    return False
                return self._check_output_arg(node.right)
            if r_plain:
                if (
                    isinstance(node.right, ast.Constant)
                    and isinstance(node.right.value, str)
                    and _fmt_str_has_bad_digits(node.right.value, adj_left=True)
                ):
                    return False
                return self._check_output_arg(node.left)
        t = self.eval_expr(node)
        if t in _USABLE_TAINT:
            self.has_tainted_output = True
            return True
        return False

    def _exec_stmt(
        self,
        stmt: ast.AST,
        *,
        is_last: bool,
        in_helper: bool = False,
        allow_helper_print: bool = False,
        in_branch: bool = False,
        in_try: bool = False,
        in_except: bool = False,
        helper_returns: list[tuple[_Taint, bool]] | None = None,
        loop_exits: list[_SandboxFlow] | None = None,
    ) -> None:
        if self.rejected or self.terminated or not self._tick():
            return
        if isinstance(stmt, ast.Return):
            if not in_helper or helper_returns is None:
                self.rejected = True
                return
            if stmt.value is None or (isinstance(stmt.value, ast.Constant) and stmt.value.value is None):
                helper_returns.append(("none", True))
            else:
                helper_returns.append((self.eval_expr(stmt.value), False))
            self.terminated = True
            return
        if isinstance(stmt, ast.Import):
            if in_branch and not in_try:
                self.rejected = True
                return
            for alias in stmt.names:
                local = alias.asname or alias.name.split(".")[0]
                self._clear_binding(local)
                self.imported.add(local)
                self.imported_modules[local] = alias.name
                if alias.name in _TRUSTED_LOADER_MODULES:
                    self.trusted_mod_aliases[local] = alias.name
                elif alias.name == "pathlib":
                    self.trusted_path_mods.add(local)
        elif isinstance(stmt, ast.ImportFrom):
            if in_branch and not in_try:
                self.rejected = True
                return
            mod = stmt.module or ""
            for alias in stmt.names:
                if alias.name == "*":
                    self.rejected = True
                    return
                local = alias.asname or alias.name
                self._clear_binding(local)
                self.imported.add(local)
                full_sub = f"{mod}.{alias.name}" if mod else alias.name
                self.imported_from_mod[local] = (mod, alias.name)
                if full_sub in _SANDBOX_PLOT_MODULES or full_sub in _SANDBOX_SAFE_CALL_MODULES:
                    self.imported_modules[local] = full_sub
                if mod in _TRUSTED_LOADER_MODULES and alias.name in _TRUSTED_LOADER_MODULES[mod]:
                    sub_mod = f"{mod}.{alias.name}"
                    if sub_mod in _TRUSTED_LOADER_MODULES:
                        self.trusted_mod_aliases[local] = sub_mod
                    else:
                        self.trusted_loader_fns.add(local)
                elif mod == "pathlib" and alias.name in ("Path", "PosixPath", "PurePath"):
                    self.trusted_path_cls.add(local)
                elif mod in ("io", "_io") and alias.name in _SANDBOX_STRINGIO:
                    self.stringio_cls.add(local)
                elif alias.name in ("set_option", "option_context"):
                    self.option_setter_fns.add(local)
                elif mod == "pandas" and alias.name == "options":
                    self.display_opt_vars.add(local)
        elif isinstance(stmt, ast.FunctionDef):
            if in_branch or stmt.decorator_list:
                self.rejected = True
                return
            self._clear_binding(stmt.name)
            self.helper_fns[stmt.name] = stmt
        elif isinstance(stmt, ast.Assign):
            t = self.eval_expr(stmt.value)
            for target in stmt.targets:
                self._assign_target(target, t, stmt.value)
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            t = self.eval_expr(stmt.value)
            self._assign_target(stmt.target, t, stmt.value)
        elif isinstance(stmt, ast.AnnAssign):
            pass
        elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name):
            name = stmt.target.id
            rt = self.eval_expr(stmt.value)
            if isinstance(stmt.op, (ast.Add, ast.Sub)):
                if isinstance(stmt.op, ast.Add) and (name in self.str_vars or self._is_str_expr(stmt.value)):
                    self._untaint_with_aliases(name)
                elif rt in _USABLE_TAINT and (
                    self.taint.get(name) in _USABLE_TAINT or name in self.zero_vars
                ):
                    self._set_var(name, "data")
                else:
                    self._untaint_with_aliases(name)
            elif isinstance(stmt.op, (ast.Mult, ast.Div)):
                rn = _num_literal(stmt.value)
                if isinstance(stmt.op, ast.Mult) and (name in self.str_vars or self._is_str_expr(stmt.value)):
                    self._untaint_with_aliases(name)
                elif (
                    rt in _USABLE_TAINT and (self.taint.get(name) in _USABLE_TAINT or name in self.one_vars)
                ) or (
                    self.taint.get(name) in _USABLE_TAINT and rn is not None and abs(rn) in _SANDBOX_SCALES
                ):
                    self._set_var(name, "data")
                else:
                    self._untaint_with_aliases(name)
            else:
                self._untaint_with_aliases(name)
        elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Subscript):
            vname = _root_name(stmt.target)
            if (
                vname is None
                or vname in self.imported
                or vname in _PY_BUILTINS
                or vname in self.display_opt_vars
            ):
                self.rejected = True
                return
            sl = stmt.target.slice
            if isinstance(sl, ast.Constant) and isinstance(sl.value, str):
                fld = sl.value.strip().casefold()
                if fld in _SAFE_ADJ_UNIT_FIELDS:
                    self.mutated_unit_fields.add(fld)
            elif (
                not isinstance(sl, (ast.Slice, ast.Compare))
                and not (isinstance(sl, ast.Constant) and isinstance(sl.value, int))
                and not self._is_index_expr(sl)
            ):
                self.mutated_unit_fields.add("*")
            rt = self.eval_expr(stmt.value)
            key_ok = self._is_safe_subscript_key(sl)
            if not key_ok:
                self._untaint_with_aliases(vname)
                return
            if isinstance(stmt.op, (ast.Add, ast.Sub)):
                if isinstance(stmt.op, ast.Add) and self._is_str_expr(stmt.value):
                    self._untaint_with_aliases(vname)
                elif rt in _USABLE_TAINT and (
                    vname in self.empty_containers or self.taint.get(vname) in _USABLE_TAINT
                ):
                    self.taint[vname] = "data"
                    self.empty_containers.discard(vname)
                else:
                    self._untaint_with_aliases(vname)
            elif isinstance(stmt.op, (ast.Mult, ast.Div)):
                rn = _num_literal(stmt.value)
                if isinstance(stmt.op, ast.Mult) and self._is_str_expr(stmt.value):
                    self._untaint_with_aliases(vname)
                elif (
                    rt in _USABLE_TAINT
                    and (vname in self.empty_containers or self.taint.get(vname) in _USABLE_TAINT)
                ) or (
                    self.taint.get(vname) in _USABLE_TAINT and rn is not None and abs(rn) in _SANDBOX_SCALES
                ):
                    self.taint[vname] = "data"
                    self.empty_containers.discard(vname)
                else:
                    self._untaint_with_aliases(vname)
            else:
                self._untaint_with_aliases(vname)
        elif isinstance(stmt, ast.With):
            is_suppress = any(
                isinstance(item.context_expr, ast.Call)
                and (
                    (isinstance(item.context_expr.func, ast.Name) and item.context_expr.func.id == "suppress")
                    or (
                        isinstance(item.context_expr.func, ast.Attribute)
                        and item.context_expr.func.attr == "suppress"
                    )
                )
                for item in stmt.items
            )
            target_flow = self._clone() if is_suppress else self
            if is_suppress:
                target_flow.non_init_untainted = set()
            for item in stmt.items:
                ce = item.context_expr
                is_safe_excel_writer = False
                if isinstance(ce, ast.Call):
                    ce_fn = (
                        ce.func.id
                        if isinstance(ce.func, ast.Name)
                        else (ce.func.attr if isinstance(ce.func, ast.Attribute) else "")
                    )
                    is_allowed_cm = (
                        ce_fn in _SANDBOX_SAFE_WITH_CALLS
                        or (
                            isinstance(ce.func, ast.Name)
                            and (
                                ce_fn in target_flow.helper_fns
                                or ce_fn in target_flow.option_setter_fns
                                or ce_fn in target_flow.trusted_loader_fns
                            )
                        )
                        or (isinstance(ce.func, ast.Attribute) and ce_fn in _SANDBOX_LOADERS)
                    )
                    if not is_allowed_cm:
                        target_flow.rejected = True
                        break
                    if ce_fn == "ExcelWriter":
                        ew_t = (
                            ce.args[0]
                            if ce.args
                            else next((kw.value for kw in ce.keywords if kw.arg == "path"), None)
                        )
                        if ew_t is None or not _is_safe_export_target(ew_t, target_flow):
                            target_flow.rejected = True
                            break
                        target_flow.has_exported_file = True
                        is_safe_excel_writer = True
                ct = target_flow.eval_expr(ce)
                if item.optional_vars is not None:
                    target_flow._assign_target(item.optional_vars, ct, rhs=ce)
                    if is_safe_excel_writer and isinstance(item.optional_vars, ast.Name):
                        target_flow.excel_writer_vars.add(item.optional_vars.id)
                    ctx_roots = target_flow._collect_all_roots(item.context_expr)
                    if ctx_roots:
                        for n in ast.walk(item.optional_vars):
                            if isinstance(n, ast.Name):
                                target_flow.container_owners.setdefault(n.id, set()).update(ctx_roots)
            for sub in stmt.body:
                target_flow._exec_stmt(
                    sub,
                    is_last=False,
                    in_helper=in_helper,
                    allow_helper_print=allow_helper_print,
                    in_branch=in_branch or is_suppress,
                    helper_returns=helper_returns,
                    loop_exits=loop_exits,
                )
            if is_suppress:
                pre_sup = self._clone()
                for bad_v in target_flow.non_init_untainted:
                    pre_sup._untaint_with_aliases(bad_v)
                self._merge_branches([pre_sup, target_flow])
        elif isinstance(stmt, ast.For):
            it = self.eval_expr(stmt.iter)
            iter_roots = self._collect_all_roots(stmt.iter)
            pre = self._clone()
            b_loop = self._clone()
            b_loop.ever_untainted = set()
            b_loop.non_init_untainted = set()
            b_loop._assign_target(stmt.target, "data" if it in _USABLE_TAINT else "none")
            if isinstance(stmt.iter, ast.Call) and isinstance(stmt.iter.func, ast.Name):
                if stmt.iter.func.id == "range" and isinstance(stmt.target, ast.Name):
                    b_loop.index_vars.add(stmt.target.id)
                elif (
                    stmt.iter.func.id == "enumerate"
                    and isinstance(stmt.target, (ast.Tuple, ast.List))
                    and len(stmt.target.elts) >= 2
                    and isinstance(stmt.target.elts[0], ast.Name)
                ):
                    b_loop.index_vars.add(stmt.target.elts[0].id)
            if iter_roots:
                for n in ast.walk(stmt.target):
                    if isinstance(n, ast.Name):
                        b_loop.container_owners.setdefault(n.id, set()).update(iter_roots)
            inner_exits: list[_SandboxFlow] = []
            for _ in range(2):
                b_loop.terminated = False
                for sub in stmt.body:
                    b_loop._exec_stmt(
                        sub,
                        is_last=False,
                        in_helper=in_helper,
                        allow_helper_print=allow_helper_print,
                        in_branch=True,
                        helper_returns=helper_returns,
                        loop_exits=inner_exits,
                    )
            for sub in stmt.orelse:
                b_loop._exec_stmt(
                    sub,
                    is_last=False,
                    in_helper=in_helper,
                    allow_helper_print=allow_helper_print,
                    in_branch=True,
                    helper_returns=helper_returns,
                    loop_exits=inner_exits,
                )
            for ex in inner_exits:
                ex.terminated = False
            b_loop.terminated = False
            self._merge_branches([pre, b_loop, *inner_exits])
        elif isinstance(stmt, ast.If):
            self.eval_expr(stmt.test)
            b_then = self._clone()
            for sub in stmt.body:
                b_then._exec_stmt(
                    sub,
                    is_last=False,
                    in_helper=in_helper,
                    allow_helper_print=allow_helper_print,
                    in_branch=True,
                    helper_returns=helper_returns,
                    loop_exits=loop_exits,
                )
            if stmt.orelse:
                b_else = self._clone()
                for sub in stmt.orelse:
                    b_else._exec_stmt(
                        sub,
                        is_last=False,
                        in_helper=in_helper,
                        allow_helper_print=allow_helper_print,
                        in_branch=True,
                        helper_returns=helper_returns,
                        loop_exits=loop_exits,
                    )
                self._merge_branches([b_then, b_else])
            else:
                self._merge_branches([b_then, self._clone()])
        elif isinstance(stmt, ast.Try):
            b_try = self._clone()
            b_try.ever_untainted = set()
            b_try.non_init_untainted = set()
            for sub in stmt.body:
                b_try._exec_stmt(
                    sub,
                    is_last=False,
                    in_helper=in_helper,
                    allow_helper_print=allow_helper_print,
                    in_branch=True,
                    in_try=not in_branch,
                    helper_returns=helper_returns,
                    loop_exits=loop_exits,
                )
            untainted_in_try = set(b_try.non_init_untainted)
            for sub in stmt.orelse:
                b_try._exec_stmt(
                    sub,
                    is_last=False,
                    in_helper=in_helper,
                    allow_helper_print=allow_helper_print,
                    in_branch=True,
                    helper_returns=helper_returns,
                    loop_exits=loop_exits,
                )
            try_has_untrusted = any(
                (
                    isinstance(sub_n, ast.Constant)
                    and (
                        (
                            not isinstance(sub_n.value, bool)
                            and isinstance(sub_n.value, (int, float))
                            and sub_n.value != 0
                        )
                        or (isinstance(sub_n.value, str) and _str_has_suspicious_digits(sub_n.value))
                    )
                )
                or (
                    isinstance(sub_n, ast.Name)
                    and isinstance(sub_n.ctx, ast.Load)
                    and sub_n.id not in self.imported
                    and sub_n.id not in _PY_BUILTINS
                    and sub_n.id not in self.helper_fns
                    and (
                        sub_n.id in self.non_init_untainted
                        or (sub_n.id in self.assigned and self.taint.get(sub_n.id) not in _USABLE_TAINT)
                    )
                )
                for st_b in stmt.body
                for sub_n in ast.walk(st_b)
            )
            branches = [b_try]
            for h in stmt.handlers:
                b_h = self._clone()
                for bad_v in untainted_in_try:
                    b_h._untaint_with_aliases(bad_v)
                if h.name:
                    b_h._set_var(h.name, "none")
                    if not try_has_untrusted and not untainted_in_try:
                        b_h.exc_vars.add(h.name)
                for sub in h.body:
                    b_h._exec_stmt(
                        sub,
                        is_last=False,
                        in_helper=in_helper,
                        allow_helper_print=allow_helper_print,
                        in_branch=True,
                        in_except=True,
                        helper_returns=helper_returns,
                        loop_exits=loop_exits,
                    )
                branches.append(b_h)
            self._merge_branches(branches)
            for sub in stmt.finalbody:
                self._exec_stmt(
                    sub,
                    is_last=False,
                    in_helper=in_helper,
                    allow_helper_print=allow_helper_print,
                    in_branch=True,
                    helper_returns=helper_returns,
                    loop_exits=loop_exits,
                )
        elif isinstance(stmt, ast.Delete):
            for tgt in stmt.targets:
                if not isinstance(tgt, ast.Subscript):
                    self.rejected = True
                    return
        elif isinstance(stmt, ast.Assert):
            self.eval_expr(stmt.test)
            if stmt.msg is not None:
                self.eval_expr(stmt.msg)
                if not (
                    isinstance(stmt.msg, ast.Constant)
                    and isinstance(stmt.msg.value, str)
                    and not _str_has_suspicious_digits(stmt.msg.value)
                ):
                    self.rejected = True
        elif isinstance(stmt, ast.Raise):
            if in_except:
                self.terminated = True
            else:
                self.rejected = True
        elif isinstance(stmt, (ast.Break, ast.Continue)):
            if loop_exits is not None:
                loop_exits.append(self._clone())
            self.terminated = True
        elif isinstance(stmt, ast.Pass):
            pass
        elif isinstance(stmt, ast.Expr):
            val = stmt.value
            if isinstance(val, ast.Call):
                fn = (
                    val.func.id
                    if isinstance(val.func, ast.Name)
                    else (val.func.attr if isinstance(val.func, ast.Attribute) else "")
                )
                is_helper_call = isinstance(val.func, ast.Name) and fn in self.helper_fns
                can_print_here = (not in_helper) or allow_helper_print
                t = self._eval_call(val, allow_top_print=can_print_here)
                is_void = self._last_call_is_void
                is_nonfinal_ok = self._last_call_is_nonfinal_ok
                is_tainted_read_stmt = (
                    isinstance(val.func, ast.Attribute)
                    and fn in _SANDBOX_SAFE_READ_METHODS
                    and t in _USABLE_TAINT
                )
                if is_last:
                    if t in _USABLE_TAINT:
                        self.has_tainted_output = True
                    elif is_helper_call:
                        if self._last_helper_has_non_none_ret:
                            self.rejected = True
                    elif not is_void:
                        self.rejected = True
                elif not (is_void or is_nonfinal_ok or is_helper_call or is_tainted_read_stmt):
                    self.rejected = True
                return
            t = self.eval_expr(val)
            if is_last:
                if t in _USABLE_TAINT:
                    self.has_tainted_output = True
                elif not _is_plain_str_decoration(val) or self._output_literal_has_bad_digits(val):
                    self.rejected = True
        else:
            self.rejected = True


def _sandbox_code_provenance_ok(code: str, part: Figure | None, *, deadline: float | None = None) -> bool:
    """True only when sandbox code shows a clean data-flow path from loaded data to every printed figure."""
    if not code or not code.strip():
        return False
    if part is not None and matching_figures(part, figures_in(code)):
        return False
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    if not tree.body:
        return False
    direct_stmt_calls: set[int] = set()
    direct_out_func_ids: set[int] = set()

    def _collect_stmt_calls(stmts: Sequence[ast.stmt]) -> None:
        for st in stmts:
            if isinstance(st, ast.Expr) and isinstance(st.value, ast.Call):
                direct_stmt_calls.add(id(st.value))
                direct_out_func_ids.add(id(st.value.func))
            elif isinstance(st, ast.FunctionDef):
                _collect_stmt_calls(st.body)
            elif isinstance(st, (ast.If, ast.For)):
                _collect_stmt_calls(st.body)
                _collect_stmt_calls(st.orelse)
            elif isinstance(st, ast.With):
                _collect_stmt_calls(st.body)
            elif isinstance(st, ast.Try):
                _collect_stmt_calls(st.body)
                for h in st.handlers:
                    _collect_stmt_calls(h.body)
                _collect_stmt_calls(st.orelse)
                _collect_stmt_calls(st.finalbody)

    _collect_stmt_calls(tree.body)
    allowed_flush_std_ids: set[int] = set()
    allowed_direct_opt_func_ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if (
                node.func.attr == "flush"
                and not node.args
                and not node.keywords
                and isinstance(node.func.value, ast.Attribute)
                and node.func.value.attr in ("stdout", "stderr")
            ):
                allowed_flush_std_ids.add(id(node.func.value))
            elif node.func.attr in ("set_option", "option_context"):
                allowed_direct_opt_func_ids.add(id(node.func))
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Name)
            and node.id in ("print", "display")
            and id(node) not in direct_out_func_ids
        ):
            return False
        if isinstance(node, ast.Call):
            fn = (
                node.func.id
                if isinstance(node.func, ast.Name)
                else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
            )
            if fn in _SANDBOX_FORBIDDEN or _is_open_write(node):
                return False
            is_out_call = (isinstance(node.func, ast.Name) and node.func.id in ("print", "display")) or (
                isinstance(node.func, ast.Attribute) and node.func.attr in ("write", "display")
            )
            if is_out_call and id(node) not in direct_stmt_calls:
                return False
        elif isinstance(node, ast.Attribute):
            if (
                node.attr in _SANDBOX_FORBIDDEN_ATTRS
                and id(node) not in allowed_flush_std_ids
                and id(node) not in allowed_direct_opt_func_ids
            ) or (node.attr.startswith("__") and node.attr.endswith("__")):
                return False
            if isinstance(getattr(node, "ctx", None), (ast.Store, ast.Del)) and node.attr in _SANDBOX_LOADERS:
                return False
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            mod = getattr(node, "module", None) or ""
            blocked_mods = (
                "unittest",
                "types",
                "importlib",
                "builtins",
                "pprint",
                "logging",
                "subprocess",
                "rich",
                "click",
                "typer",
                "ctypes",
                "shutil",
                "timeit",
                "code",
                "runpy",
                "pdb",
                "bdb",
                "doctest",
                "inspect",
                "gc",
                "traceback",
                "faulthandler",
                "webbrowser",
                "http",
                "urllib",
                "socket",
                "ftplib",
                "smtplib",
                "telnetlib",
                "ssl",
                "multiprocessing",
                "threading",
                "concurrent",
                "asyncio",
                "signal",
                "marshal",
                "pty",
                "tty",
                "termios",
                "curses",
                "readline",
                "rlcompleter",
                "codeop",
                "compileall",
                "py_compile",
            )
            if any(mod == bm or mod.startswith(f"{bm}.") for bm in blocked_mods):
                return False
            for alias in node.names:
                aname = alias.name
                if (
                    aname
                    in (
                        "*",
                        "unittest",
                        "mock",
                        "SimpleNamespace",
                        "modules",
                        "builtins",
                        "pprint",
                        "pformat",
                        "stdout",
                        "stderr",
                        "logging",
                        "subprocess",
                        "rich",
                        "click",
                        "typer",
                        "ctypes",
                        "shutil",
                        "input",
                    )
                    or aname.startswith("unittest.")
                    or (
                        mod in ("os", "posix", "sys", "io", "_io")
                        and aname
                        in ("write", "writev", "pwrite", "fdopen", "system", "popen", "execv", "spawnv")
                    )
                ):
                    return False
        elif isinstance(node, (ast.Global, ast.Nonlocal, ast.ClassDef, ast.AsyncFunctionDef)):
            return False
    flow = _SandboxFlow()
    flow.budget = [0, deadline]
    try:
        for idx, stmt in enumerate(tree.body):
            flow._exec_stmt(stmt, is_last=(idx == len(tree.body) - 1))
            if flow.rejected:
                return False
    except (RecursionError, MemoryError):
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


def _strip_cited_refs(text: str, cited: Sequence[str]) -> str:
    """Remove inline citation tokens (and empty surrounding parens/brackets) so doc IDs like `doc-q4#0` never
    pollute subject words, dates, or metric comparisons inside ``_claim_subject``."""
    if not cited:
        return text
    out = text
    for cid in sorted(cited, key=len, reverse=True):
        if dates_in(cid) and not re.search(r"[-_#:/]", cid):
            pat = rf"(?:(?<=`)|(?<=\[)|(?<=\()){re.escape(cid)}(?:#\d+)?(?=[`\]\)])"
        else:
            pat = rf"(?<![\w-]){re.escape(cid)}(?:#\d+)?(?![\w-])"
        out = re.sub(pat, "", out)
    out = re.sub(r"[\(\[]\s*(?:[,;]\s*)*[\)\]]", "", out)
    return re.sub(r"\s{2,}", " ", out).strip()


def _locate_claim_parts(clean_text: str, parts: Sequence[Figure | DateMention]) -> list[tuple[int, int]]:
    """Monotonically locate every figure/date in ``clean_text`` so repeated values get distinct offsets (H3)."""
    spans: list[tuple[int, int]] = []
    cursor = 0
    for part in parts:
        idx = clean_text.find(part.raw, cursor)
        if idx < 0:
            idx = clean_text.find(part.raw)
        if idx >= 0:
            end = idx + len(part.raw)
            spans.append((idx, end))
            cursor = max(cursor, end)
        else:
            spans.append((-1, -1))
    return spans


def _bare_arith_operand_indices(clean_text: str, fig_spans: Sequence[tuple[int, int]]) -> frozenset[int]:
    """Identify indices of bare parenthetical arithmetic operands like `($500M - $100M)` that echo earlier figures."""
    out: set[int] = set()
    for i in range(len(fig_spans) - 1):
        s1, e1 = fig_spans[i]
        s2, e2 = fig_spans[i + 1]
        if s1 < 0 or s2 < 0 or s2 < e1:
            continue
        if not _INLINE_BINOP_RE.match(clean_text[e1:s2]):
            continue
        before_s1 = clean_text[:s1].rstrip()
        after_e2 = clean_text[e2:].lstrip()
        if (
            (before_s1.endswith("(") and after_e2.startswith(")"))
            or before_s1.endswith(("=", "≈"))
            or after_e2.startswith(("=", "≈"))
        ):
            out.add(i)
            out.add(i + 1)
    return frozenset(out)


def _trailing_gap_after_pos(
    text: str,
    end: int,
    other_spans: Sequence[tuple[int, int]],
) -> str:
    """H4: Capture any orphaned trailing qualifier sitting between `end` and the start of the NEXT figure's clause."""
    if end < 0 or end >= len(text):
        return ""
    line_hi = text.find("\n", end)
    line_hi = len(text) if line_hi < 0 else line_hi
    stop = _SENT_STOP_RE.search(text, end, line_hi)
    sent_hi = stop.end() if stop else line_hi
    next_start = min((os_ for os_, _ in other_spans if os_ >= end and os_ < sent_hi), default=-1)
    if next_start < 0:
        return ""
    between = text[end:next_start]
    if _RANGE_GAP_RE.fullmatch(between):
        return ""
    seps = list(_CLAUSE_SEP_RE.finditer(between))
    if len(seps) < 2:
        return ""
    inner = between[seps[0].end() : seps[-1].start()].strip()
    if not inner:
        return ""
    return between[seps[0].start() : seps[-1].start()].strip()


def _claim_subject(
    claim: Claim,
    part: Figure | DateMention,
    *,
    span: tuple[int, int] | None = None,
    all_spans: Sequence[tuple[int, int]] | None = None,
    clean_text: str | None = None,
) -> _ClaimSubject | None:
    """Extract claim-side subject/polarity metadata once per (claim, part); returns ``None`` if it can never pass."""
    is_figure = isinstance(part, Figure)
    claim_span = (-1, -1)
    trailing_gap = ""
    if claim.kind == "cell":
        near_mine = _strip_cited_refs(claim.context, claim.cited)
        own_clause = near_mine
    else:
        ct = clean_text if clean_text is not None else _strip_cited_refs(claim.text, claim.cited)
        if span is not None:
            at, end = span
        else:
            at = ct.find(part.raw)
            end = at + len(part.raw) if at >= 0 else -1
        if at >= 0:
            claim_span = (at, end)
            if all_spans is not None:
                claim_others = [sp for sp in all_spans if sp[0] >= 0]
            else:
                claim_others = _locate_claim_parts(ct, claim.figures if is_figure else claim.dates)
                claim_others = [sp for sp in claim_others if sp[0] >= 0]
            near_mine, _, mine_lead = _clause(ct, at, end, claim_others)
            own_clause = near_mine
            if is_figure:
                trailing_gap = _trailing_gap_after_pos(ct, end, claim_others)
            if mine_lead and not _topic_stems(near_mine, allow_proper_nouns=False):
                near_mine = f"{mine_lead} {near_mine}"
        else:
            near_mine = ct
            own_clause = ct

    if _has_negation(near_mine):
        return None
    topics = frozenset(_topic_stems(near_mine, allow_proper_nouns=claim.kind == "cell"))
    if not topics:
        return None
    close_mine = frozenset(_WORD_ALPHA_RE.findall(near_mine.casefold())) if is_figure else frozenset()
    is_directional_delta = False
    if is_figure:
        for one, other in ((_UP, _DOWN), (_BELOW, _ABOVE), (_GROSS, _NET)):
            if (close_mine & one) and (close_mine & other):
                return None
        own_words = frozenset(_WORD_ALPHA_RE.findall(own_clause.casefold()))
        pos_raw = own_clause.find(part.raw)
        has_leading_plus = part.raw.lstrip().startswith("+") or (
            pos_raw > 0 and own_clause[pos_raw - 1] == "+"
        )
        if has_leading_plus:
            is_directional_delta = True
        elif own_words & _INLINE_TARGET_DIR_WORDS:
            dir_hits = own_words & _INLINE_TARGET_DIR_WORDS
            is_comp_level = (
                dir_hits <= {"higher", "lower", "greater", "smaller", "larger"}
                and pos_raw >= 0
                and bool(
                    re.search(
                        r"\b(?:higher|lower|greater|smaller|larger)\s+\w+(?:\s+\w+){0,3}\s+of\s*$",
                        own_clause[:pos_raw],
                        re.IGNORECASE,
                    )
                )
            )
            if not is_comp_level and (
                pos_raw < 0 or not _INLINE_LEVEL_BEFORE_TARGET_RE.search(own_clause[:pos_raw])
            ):
                is_directional_delta = True
    return _ClaimSubject(
        is_figure=is_figure,
        topics=topics,
        has_exclusion=_has_exclusion(near_mine),
        mine_dates=tuple(dates_in(near_mine)) if is_figure else (),
        close_mine=close_mine,
        hard_limit=bool(close_mine & _HARD_LIMIT_ROLES),
        has_target_or_limit=bool(close_mine & (_TARGET_ROLES | _HARD_LIMIT_ROLES)),
        near=near_mine,
        own_dates=tuple(dates_in(own_clause)) if is_figure else (),
        own_near=own_clause,
        claim_span=claim_span,
        trailing_gap=trailing_gap,
        is_directional_delta=is_directional_delta,
        whole=near_mine if claim.kind == "cell" else ct,
    )


_SOURCE_CHANGE_CUE_WORDS = (
    _UP | _DOWN | frozenset({"change", "changed", "delta", "growth", "yoy", "qoq", "mom"})
)


def _subjects_match(subj: _ClaimSubject, hit: _HitSubject) -> bool:
    if not hit.clear or hit.has_negation or subj.has_exclusion != hit.has_exclusion:
        return False
    if not (subj.topics & hit.theirs):
        return False
    if subj.is_figure:
        if (
            subj.mine_dates
            and hit.hit_dates
            and not any(matching_dates(md, hit.hit_dates) for md in subj.mine_dates)
        ):
            return False
        if subj.hard_limit != bool(hit.close_hit & _HARD_LIMIT_ROLES):
            return False
        if (hit.close_hit & _TARGET_ROLES) and not subj.has_target_or_limit:
            return False
        if (
            subj.is_directional_delta
            and not (hit.close_hit & _SOURCE_CHANGE_CUE_WORDS)
            and not re.search(r"(?<!\w)\+\s*[$€£¥]?\d", hit.near)
        ):
            return False
        for one, other in ((_UP, _DOWN), (_BELOW, _ABOVE), (_GROSS, _NET)):
            if (hit.close_hit & one) and (hit.close_hit & other):
                return False
            for a, b in ((one, other), (other, one)):
                if (
                    subj.close_mine & a
                    and not subj.close_mine & b
                    and hit.close_hit & b
                    and not hit.close_hit & a
                ):
                    return False
    return True


_DATE_SEP_RE = re.compile(rf"{_CLAUSE_SEP_RE.pattern}|\(|\b(?:from|to|up|down)\b", re.IGNORECASE)
_COMPARED_RE = re.compile(
    r"\b(?:from|versus|vs|against|compared|than|prior|previous|previously|earlier|last|ago|year-ago|preceding|respectively)\b",
    re.IGNORECASE,
)
_EVENT_DATE_RE = re.compile(
    r"\b(?:after|following|since|before|until|through|by|ahead\s+of|due|matur\w*|expir\w*|dated|signed|clos\w*|effective)"
    r"(?:\s+(?:in|on|at|of|the|end|mid)){0,3}\s*$",
    re.IGNORECASE,
)


def _bind_dates(
    text: str, fig_spans: Sequence[tuple[int, int]], dates: Sequence[tuple[DateMention, tuple[int, int]]]
) -> list[tuple[DateMention, ...]]:
    """The date each figure of one sentence is given for: the one standing next to it, or else the one the sentence
    opened with. Empty when there is none, or the figure is only there to compare with. Several mean any of them."""
    placed = [(d, sp) for d, sp in dates if not _EVENT_DATE_RE.search(text[max(0, sp[0] - 40) : sp[0]])]
    if not placed:
        return [()] * len(fig_spans)
    marks = sorted(
        [(*sp, i, None) for i, sp in enumerate(fig_spans) if sp[0] >= 0] + [(*sp, -1, d) for d, sp in placed],
        key=lambda m: m[:2],
    )
    runs: list[list[tuple[int, int, int, DateMention | None]]] = []
    for m in marks:
        if runs and (runs[-1][-1][3] is None) == (m[3] is None):
            runs[-1].append(m)
        else:
            runs.append([m])
    out: list[tuple[DateMention, ...]] = [()] * len(fig_spans)
    for r, run in enumerate(runs):
        if run[0][3] is not None:
            continue
        before, after = runs[r - 1] if r else [], runs[r + 1] if r + 1 < len(runs) else []
        for near in (before, after):
            if len(near) == len(run) > 1 and not (before and after):
                for m, d in zip(run, near, strict=True):
                    out[m[2]] = (d[3],)
                break
        else:
            prev, nxt = tuple(d[3] for d in before), tuple(d[3] for d in after)
            for k, m in enumerate(run):
                gap = text[run[k - 1][1] if k else (before[-1][1] if before else 0) : m[0]]
                tail = text[
                    m[1] : run[k + 1][0] if k + 1 < len(run) else (after[0][0] if after else len(text))
                ]
                ends_clean = k == len(run) - 1 and bool(nxt) and not _DATE_SEP_RE.search(tail)
                starts_clean = k == 0 and bool(prev) and not _DATE_SEP_RE.search(gap)
                if ends_clean and not starts_clean:
                    out[m[2]] = nxt
                elif starts_clean and not ends_clean:
                    out[m[2]] = prev
                elif starts_clean:
                    out[m[2]] = prev + nxt
                elif not _COMPARED_RE.search(gap) and not _COMPARED_RE.search(
                    _CLAUSE_SEP_RE.split(tail, maxsplit=1)[0]
                ):
                    out[m[2]] = prev or nxt
    return out


def _may_be_same_period(a: DateMention, b: DateMention) -> bool:
    """Whether two dates can mean one period, as far as both say: "FY2024" and "December 31, 2024", never two years."""

    def quarter(d: DateMention) -> int | None:
        return d.quarter or ((d.month + 2) // 3 if d.month else None)

    def half(d: DateMention) -> int | None:
        q = quarter(d)
        return d.half or ((q + 1) // 2 if q else None)

    if a.either_order or b.either_order:
        return a.year is None or b.year is None or a.year == b.year
    pairs = (
        (a.year, b.year),
        (half(a), half(b)),
        (quarter(a), quarter(b)),
        (a.month, b.month),
        (a.day, b.day),
    )
    return all(x is None or y is None or x == y for x, y in pairs)


def _sentence_dates(p: ReadySource, hit: Figure) -> tuple[tuple[DateMention, ...], int]:
    """The dates the source's own sentence gives ``hit`` for, and where that sentence starts."""
    text = p.source.text
    lo = text.rfind("\n", 0, hit.start) + 1
    hi = text.find("\n", hit.end)
    hi = len(text) if hi < 0 else hi
    lo = max((m.end() for m in _SENT_BREAK_RE.finditer(text, lo, hit.start)), default=lo)
    stop = _SENT_STOP_RE.search(text, hit.end, hi)
    hi = stop.end() if stop else hi
    figs = p.other_figs[bisect_left(p.other_fig_starts, lo) : bisect_left(p.other_fig_starts, hi)]
    dates = p.dates[bisect_left(p.other_date_starts, lo) : bisect_left(p.other_date_starts, hi)]
    if not dates or (hit.start, hit.end) not in figs:
        return (), lo
    spans = [(a - lo, b - lo) for a, b in figs]
    bound = _bind_dates(text[lo:hi], spans, [(d, (d.start - lo, d.end - lo)) for d in dates])
    return bound[figs.index((hit.start, hit.end))], lo


def _in_table(p: ReadySource, hit: Figure) -> TableRowContext | None:
    return p.tables.cell_context(hit.start, hit.end) if p.tables is not None else None


def _same_period(subj: _ClaimSubject, p: ReadySource, hit: Figure, info: _HitSubject) -> bool:
    """Whether the source gives its figure for the period the claim gives its own, when both name one. A date found
    elsewhere in the sentence or the row belongs to another figure."""
    if not subj.bound_dates:
        return True
    theirs = (info.col_dates or info.hit_dates) if _in_table(p, hit) else _sentence_dates(p, hit)[0]
    return not theirs or any(_may_be_same_period(a, b) for a in subj.bound_dates for b in theirs)


def _part_of_the_year(
    subj: _ClaimSubject, p: ReadySource, hit: Figure, info: _HitSubject, *, deadline: float | None = None
) -> bool:
    """Whether the claim gives its figure for a year and the source only for a part of it: a quarter, a half, a month, the
    year so far. "Q2 2027" is in 2027, but the revenue of one is not the revenue of the other."""
    if (
        not subj.bound_dates
        or any(_date_granularity(d) != "year" for d in subj.bound_dates)
        or _text_has_non_annual_period(subj.near)
    ):
        return False
    cell = _in_table(p, hit)
    if cell is not None:
        col = (
            cell.columns[cell.col_index]
            if cell.col_index is not None and cell.col_index < len(cell.columns)
            else ""
        )
        above = (
            ()
            if _FULL_YEAR_POS_RE.search(col)
            else p.table_block_info(hit.start, cell.row_label, deadline=deadline)[3]
        )
        return any(
            _text_has_non_annual_period(x, is_scope_header=True) for x in (col, cell.row_label) if x
        ) or any(
            _INLINE_SUBANNUAL_WORD_RE.search(x)
            or (_DURATION_UNIT_RE.search(x) and _text_has_non_annual_period(x))
            for x in above
        )
    theirs, lo = _sentence_dates(p, hit)
    text = p.source.text
    said = info.near
    if not any(
        e <= hit.start
        for _, e in p.other_figs[
            bisect_left(p.other_fig_starts, lo) : bisect_left(p.other_fig_starts, hit.start)
        ]
    ):
        said = f"{text[lo : hit.start]} {said}"
    whole_year = any(_date_granularity(d) == "year" for d in theirs)
    for d in theirs:
        if d.raw not in said:
            said = f"{said} {text[max(lo, d.start - 30) : d.end]}"
    if whole_year:
        for d in dates_in(said):
            if d.day is not None:
                said = said.replace(d.raw, " ")
    return _text_has_non_annual_period(said)


_MOVE_BEFORE_RE = re.compile(
    r"\b(?:"
    + "|".join(
        sorted(
            _UP
            | _DOWN
            | {"reduced", "reduction", "cut", "raised", "changed", "went", "moved", "improving", "swung"}
        )
    )
    + r")\b",
    re.IGNORECASE,
)
_LOW_END_RE = re.compile(r"\b(?:low|lower|bottom|minimum|at\s+least|starting|from)\b", re.IGNORECASE)
_HIGH_END_RE = re.compile(
    r"\b(?:high|higher|upper|top|maximum|at\s+most|up\s+to|as\s+much\s+as)\b", re.IGNORECASE
)
_BOUND_BEFORE_RE = re.compile(
    r"(?:(?<![-=<>\w/\"'])(?P<over>>=?|≥)|(?P<under><=?|≤|\b(?:up\s+to|as\s+(?:much|many|high)\s+as))|(?P<about>[~≈∼±]))\s*[(\[]?\s*$",
    re.IGNORECASE,
)
_OVER_AFTER_RE = re.compile(r"\+(?!\s?[\d$€£(])")
_BOUND_WORDS = {
    "over": re.compile(
        r"[>≥]|\d\w*%?\+(?!\s?[\d$€£(])|\b(?:over|above|(?:more|greater|higher)\s+than|at\s+least|exceed\w*|or\s+more|minimum|floor)\b",
        re.IGNORECASE,
    ),
    "under": re.compile(
        r"[<≤]|\b(?:up\s+to|as\s+(?:much|many|high)\s+as|under|below|(?:less|lower|(?:no|not)\s+more)\s+than|at\s+most|or\s+less|maximum|cap(?:ped)?)\b",
        re.IGNORECASE,
    ),
    "about": re.compile(
        r"[~≈∼±]|\b(?:about|around|approx\w*|roughly|circa|nearly|almost|some)\b|\bca?\.", re.IGNORECASE
    ),
}


def _bounds_said(text: str) -> frozenset[str]:
    return frozenset(name for name, rx in _BOUND_WORDS.items() if rx.search(text))


def _is_range(text: str, a: tuple[int, int], b: tuple[int, int]) -> bool:
    """Whether two neighbouring figures of one kind are the two ends of a range: "3.5-4.5x", "$340M to $350M". Not
    "fell from 12% to 10%", which says where a figure was and where it is now."""
    gap = text[a[1] : b[0]]
    if not _RANGE_GAP_RE.fullmatch(gap):
        return False
    word = gap.strip().casefold()
    if word not in ("to", "and"):
        return True
    before = text[max(0, a[0] - 80) : a[0]]
    before = before[max((m.end() for m in re.finditer(r"[.;\n]\s", before)), default=0) :]
    if word == "and":
        return before.rstrip().casefold().endswith("between")
    return not _MOVE_BEFORE_RE.search(before)


def _range_ends(text: str, spans: Sequence[tuple[int, int]], kinds: Sequence[str]) -> list[int]:
    out = [0] * len(spans)
    for i in range(len(spans) - 1):
        if (
            0 <= spans[i][1] <= spans[i + 1][0]
            and kinds[i] == kinds[i + 1]
            and _is_range(text, spans[i], spans[i + 1])
        ):
            out[i], out[i + 1] = 1, 2
    return out


def _same_looseness(subj: _ClaimSubject, p: ReadySource, hit: Figure) -> bool:
    """One end of a range, or a limit such as ">4.5x" or "up to $344M", is not the figure itself: the claim has to say
    the same of its own."""
    text = p.source.text
    said = _BOUND_BEFORE_RE.search(text[max(0, hit.start - 14) : hit.start])
    if said and not (
        said.lastgroup == "over" and not text[text.rfind("\n", 0, hit.start) + 1 : hit.start].strip(" >")
    ):
        if said.lastgroup not in subj.bounds:
            return False
    elif _OVER_AFTER_RE.match(text, hit.end) and "over" not in subj.bounds:
        return False
    at = bisect_left(p.figures, hit.start, key=lambda f: f.start)
    around = p.figures[max(0, at - 1) : at + 2]
    mine = next((i for i, f in enumerate(around) if f.start == hit.start), None)
    if mine is None:
        return True
    end = _range_ends(text, [(f.start, f.end) for f in around], [f.kind for f in around])[mine]
    if not end or subj.range_end:
        return end == subj.range_end or not end
    if _LOW_END_RE.search(subj.near) or _HIGH_END_RE.search(subj.near):
        return bool((_LOW_END_RE if end == 1 else _HIGH_END_RE).search(subj.near))
    return bool(subj.close_mine & _TARGET_ROLES)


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


def _sheet_words(text: str) -> str:
    """Lower-case words with single spaces, also from "ProForma", "FY24_Budget" and "pro-forma"."""
    return re.sub(r"(?<=[a-z])(?=[A-Z])|(?<=\d)(?=[A-Z][a-z])|[\W_]+", " ", text).strip().casefold()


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


def _cell_place(p: ReadySource, f: Figure) -> tuple[str, str] | None:
    ctx = p.tables.cell_context(f.start, f.end) if p.tables is not None else None
    if ctx is None or not ctx.col_index or ctx.col_index >= len(ctx.columns):
        return None
    col = ctx.columns[ctx.col_index]
    when = [(d.year, d.half, d.quarter, d.month, d.day) for d in dates_in(col)]
    for d in reversed(dates_in(col)):
        col = col[: d.start] + " " + col[d.end :]
    return _sheet_words(ctx.row_label), f"{when} {_sheet_words(col)}"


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


def _sheet_adds(
    subj: _ClaimSubject, p: ReadySource, hit: Figure | DateMention, info: _HitSubject, about: frozenset[str]
) -> str | None:
    """What the name of the sheet adds to a figure on it, as a column header would: "Budget", "Downside case", "Q4".
    ``None`` when the claim doesn't say so too, names another sheet, or leaves open which of two sheets it means."""
    sheet = _base_sheet_name(p.source.sheet)
    if not sheet:
        return ""
    quals, part_year, sheet_dates, left = _sheet_scope(sheet)
    if _ACTUAL_RE.search(info.near):
        quals -= _NOT_YET_REAL
    if "peers" in quals and names_in(info.near) & set(_sheet_words(subj.near).split()):
        quals -= {"peers"}
    near = _SHEET_COMPARED_RE.sub(" ", _sheet_words(subj.near))
    opening = (
        _SHEET_COMPARED_RE.sub(" ", _sheet_words(subj.whole[: subj.claim_span[0]]))
        if subj.claim_span[0] > 0
        else ""
    )
    if re.search(r"\d", re.sub(r"\b(?:fy|cy|q|h)? ?(?:19|20)?\d\d?\b", "", opening)):
        opening = ""
    if quals and _ACTUAL_RE.search(subj.near):
        return None
    in_near = True
    for name in quals:
        if name == "case" and quals & {"downside", "upside", "stress", "bear", "bull", "base case"}:
            continue
        rxs = (
            [re.compile(rf"\b{re.escape(w)}\b") for w in _sheet_words(sheet).split()]
            if name == "case"
            else [_SHEET_QUALIFIERS[name]]
        )
        if all(rx.search(near) for rx in rxs):
            continue
        if not all(rx.search(opening) for rx in rxs):
            return None
        in_near = False
    own_dates = (*info.hit_dates, *info.col_dates)
    said_dates = dates_in(subj.near) or dates_in(subj.whole)
    if part_year and not any(d.quarter or d.half or d.month for d in own_dates):
        parts = [(d.half, d.quarter, d.month) for d in sheet_dates if d.half or d.quarter or d.month]
        if parts and not any((d.half, d.quarter, d.month) in parts for d in said_dates):
            return None
        if not parts and not _text_has_non_annual_period(subj.near):
            return None
    if (
        sheet_dates
        and not own_dates
        and said_dates
        and not any(matching_dates(d, sheet_dates) for d in said_dates)
    ):
        return None
    named, joined = _named_for(subj, p)
    if joined or (named and named != {sheet.casefold()}):
        return None
    if left and not named and _sheet_scope_unsaid(left, subj, p, info.near, about):
        return None
    if not named and isinstance(hit, Figure) and _other_sheet_differs(p, hit, sheet):
        return None
    if not quals or not in_near:
        return ""
    return f"{_sheet_words(sheet)} {' '.join(quals)}{' pro-forma' if 'pro-forma' in subj.near.casefold() else ''}"


def _mixes_sheets(
    matched: Sequence[tuple[Figure, _ClaimSubject, EvidenceRef, _HitRef]],
    passages: Sequence[ReadySource],
    *,
    about: frozenset[str],
    deadline: float | None,
) -> bool:
    """Whether the figures of one claim come from sheets that don't belong together, such as US and EU, with the claim
    not saying so. Revenue from the P&L and debt from the balance sheet do."""
    by_doc: dict[str, list[tuple[Figure, _ClaimSubject, ReadySource, str, str]]] = {}
    for fig, subj, _, href in matched:
        if href.passage is not None and (sheet := _base_sheet_name(href.passage.source.sheet)):
            row = _sheet_words(href.cell_ctx.row_label) if href.cell_ctx is not None else ""
            by_doc.setdefault(href.passage.source.doc, []).append((fig, subj, href.passage, sheet, row))
    for doc, hits in by_doc.items():
        sheets = {h[3].casefold() for h in hits}
        if len(sheets) < 2 or all(_named_for(subj, p)[0] for _, subj, p, _, _ in hits):
            continue
        rows: dict[str, set[str]] = {}
        for _, _, _, sheet, row in hits:
            rows.setdefault(row, set()).add(sheet.casefold())
        dated = all(_sheet_scope(h[3])[2] for h in hits)
        if not any(_sheet_scope(h[3])[3] for h in hits) and (
            dated or all(len(s) == 1 for s in rows.values())
        ):
            continue
        one_sheet = (
            [p for p in passages if p.source.doc == doc and _base_sheet_name(p.source.sheet).casefold() == s]
            for s in sorted(sheets)
        )
        if not any(
            all(_find_figure(h[0], h[1], ps, about=about, deadline=deadline)[0] for h in hits)
            for ps in one_sheet
        ):
            return True
    return False


def _same_thing(
    subj: _ClaimSubject, about: frozenset[str], p: ReadySource, hit: Figure | DateMention, info: _HitSubject
) -> bool:
    """The same company, metric and standing. Runs only on a hit that passed the cheaper tests."""
    sheet_adds = _sheet_adds(subj, p, hit, info, about)
    if sheet_adds is None:
        return False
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
        spans, starts = (
            (p.other_figs, p.other_fig_starts) if subj.is_figure else (p.other_dates, p.other_date_starts)
        )
        inside = [
            x
            for x in spans[bisect_left(starts, lo) : bisect_left(starts, hi)]
            if x[1] <= hit.start or x[0] >= hit.end
        ]
        other_spans, other_starts = (
            (p.other_dates, p.other_date_starts) if subj.is_figure else (p.other_figs, p.other_fig_starts)
        )
        also = [
            x
            for x in other_spans[bisect_left(other_starts, lo) : bisect_left(other_starts, hi)]
            if x[1] <= hit.start or x[0] >= hit.end
        ]
        more = text[lo : inside[0][0]] if inside and inside[0][0] < hit.start else text[lo : hit.end]
        next_one = min((s for s, _ in (*inside, *also) if s >= hit.end), default=hi)
        if not inside:
            more = text[lo:hi]
        after = text[hit.end : next_one]
        ended = [e for _, e in inside if e <= hit.start]
        own = re.split(
            r"[,;|]|\b(?:against|versus|vs\.?)\b",
            text[max(ended) if ended else lo : hit.start],
            flags=re.IGNORECASE,
        )[-1]
        told = (
            "" if text[hit.start : hit.end].endswith(")") else told_after(after, more_figures=next_one < hi)
        )
    else:
        after = told = ""
        own = info.near
    mine = subj.near
    if not same_name(
        mine,
        info.near,
        about=about,
        source=text,
        title=p.source.title,
        at=lo if in_table else hit.start,
        after=after,
        in_table=in_table,
    ):
        return False
    earlier = text[max(0, lo - 400) : lo].rstrip()
    earlier = earlier[max((m.end() for m in _SENT_BREAK_RE.finditer(earlier)), default=0) :]
    if whom := names_in(mine) | about | owners_in(mine):
        known = whom | (beside(f"{more}\n{info.near}", whom) & words_of(p.source.title))
    else:
        title_words = words_of(p.source.title)
        known = beside(f"{more}\n{info.near}", names_in(f"{more}\n{info.near}", sure=True)) | (
            names_in(f"{more}\n{info.near}") & title_words
        )
    return same_metric(
        mine,
        info.near,
        more=f"{more} {sheet_adds}" if sheet_adds else more,
        earlier="" if in_table else earlier,
        before=text[lo : hit.start],
        after=text[hit.end : hi],
        own=own,
        told=told,
        ignore=names_in(mine),
        known=known,
    )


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
        server=s.server,
        object_ref=s.object_ref[:300],
        task_id=s.task_id,
        artifact_id=s.artifact_id,
        page=s.page,
        sheet=s.sheet,
        quote=quote[:1000],
    )


def dedupe(refs: Iterable[EvidenceRef], limit: int = 8) -> list[EvidenceRef]:
    """Without repeats: a quote inside another one from the same source adds nothing."""
    out: list[EvidenceRef] = []
    for r in refs:
        same = [o for o in out if (o.server, o.object_ref) == (r.server, r.object_ref)]
        if any(r.quote in o.quote for o in same):
            continue
        out = [o for o in out if not (o in same and o.quote in r.quote)]
        out.append(r)
    return out[:limit]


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
    fig_spans = _locate_claim_parts(claim.text, claim.figures)
    valid_spans = [sp for sp in fig_spans if sp[0] >= 0]
    for f, (at, end) in zip(claim.figures, fig_spans, strict=True):
        if at >= 0:
            local_clause, _, _ = _clause(claim.text, at, end, valid_spans)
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
    others += sum(
        not any(match_quote(q, s) in ("exact", "close") for s, _, _ in parsed) for q in claim.quotes
    )
    return missing, others


def recheck(claim: Claim, proposed: dict[str, Any], locate) -> Finding:
    """Turn an agent's answer about one claim into a verdict, trusting only what can be confirmed.

    ``locate(server, object_ref, page, quote)`` returns an ``EvidenceRef`` if a source that was really read contains
    the quote, else ``None``.
    """
    from session_svc.claims.arithmetic import BadFormula, evaluate

    said = proposed.get("verdict")
    reason = " ".join(str(proposed.get("reason") or "").split())[:300]
    ctx_fn = getattr(locate, "context_for", None)
    refs: list[EvidenceRef] = []
    ref_ctxs: list[tuple[str, TableRowContext | None]] = []
    for s in (proposed.get("sources") or [])[:8]:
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
    for calc in (proposed.get("calculations") or [])[:12]:
        inputs, shown, used, used_ctxs = {}, [], [], []
        this_col_dates: list[DateMention] = []
        for i in (calc.get("inputs") or [])[:20]:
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
            shown.append(
                {"name": name, "value": str(i["value"])[:60], "evidence": ref.model_dump(exclude_none=True)}
            )
            used.append(ref)
            used_ctxs.append(row_ctx)
        else:
            expr = str(calc.get("expression") or calc.get("formula") or "")
            raw_vals: dict[str, Decimal] = {k: v.value for k, v in inputs.items()}
            scaled_vals: dict[str, Decimal] = {}
            scaled_inputs: dict[str, Figure] = {}
            for k, v in inputs.items():
                if v.kind == "percent":
                    sv = v.value / Decimal(100)
                    scaled_vals[k] = sv
                    scaled_inputs[k] = replace(
                        v, value=sv, kind="amount", has_unit=False, step=v.step / Decimal(100)
                    )
                elif v.kind == "bps":
                    sv = v.value / Decimal(10_000)
                    scaled_vals[k] = sv
                    scaled_inputs[k] = replace(
                        v, value=sv, kind="amount", has_unit=False, step=v.step / Decimal(10_000)
                    )
                else:
                    scaled_vals[k] = v.value
                    scaled_inputs[k] = v
            try:
                etree = ast.parse(expr.strip(), mode="eval").body
                pct_exp, dim_valid, has_pct, has_explicit_scale = _analyze_pct_dimensions(etree, inputs)
                has_mul_div = any(
                    isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Mult, ast.Div, ast.Pow))
                    for n in ast.walk(etree)
                )
            except SyntaxError:
                pct_exp, dim_valid, has_pct, has_explicit_scale, has_mul_div = 0, True, False, False, False

            raw_result: Decimal | None = None
            scaled_result: Decimal | None = None
            bad_exc: BadFormula | None = None
            hits: list[Figure] = []
            matched_result: Decimal | None = None
            saw_dim_mismatch = False
            for f in missing:
                target_exp = 2 if f.kind == "percent" else (4 if f.kind == "bps" else 0)
                if not has_pct:
                    use_scaled = False
                    pct_scaled_flag = False
                elif dim_valid and (pct_exp == 0 or pct_exp == target_exp):
                    use_scaled = False
                    pct_scaled_flag = pct_exp == 0 and has_mul_div
                elif not has_explicit_scale:
                    use_scaled = True
                    pct_scaled_flag = True
                else:
                    saw_dim_mismatch = True
                    continue
                if use_scaled:
                    if scaled_result is None:
                        try:
                            scaled_result = evaluate(expr, scaled_vals)
                        except BadFormula as exc:
                            bad_exc = exc
                            break
                    res_val = scaled_result
                    ev_in = scaled_inputs
                else:
                    if raw_result is None:
                        try:
                            raw_result = evaluate(expr, raw_vals)
                        except BadFormula as exc:
                            bad_exc = exc
                            break
                    res_val = raw_result
                    ev_in = inputs
                if _equals(
                    f,
                    res_val,
                    ev_in,
                    expr,
                    [r.quote for r in used],
                    used_ctxs,
                    percent_inputs_scaled=pct_scaled_flag,
                ):
                    hits.append(f)
                    if matched_result is None:
                        matched_result = res_val
            if bad_exc is not None:
                problem = f"The calculation couldn't be confirmed: {bad_exc}."
                continue
            if not hits:
                if saw_dim_mismatch and raw_result is None and scaled_result is None:
                    problem = "The calculation's percentage scaling doesn't match its inputs."
                else:
                    shown_res = scaled_result if scaled_result is not None else raw_result
                    problem = (
                        f"The inputs give {_show(shown_res)}, not the figure in the answer."
                        if shown_res is not None
                        else "The calculation couldn't be confirmed."
                    )
                continue
            result = (
                matched_result
                if matched_result is not None
                else (scaled_result if scaled_result is not None else raw_result)
            )
            assert result is not None
            missing = [f for f in missing if f not in hits]
            refs.extend(used)
            ref_ctxs.extend((r.quote, c) for r, c in zip(used, used_ctxs, strict=True))
            calc_col_dates.extend(this_col_dates)
            worked.append(
                {"figure": hits[0].raw, "expression": expr[:300], "inputs": shown, "result": _show(result)}
            )
    if worked and others:
        _, others = _covers(claim, ref_ctxs, extra_col_dates=calc_col_dates)
    if claim.kind == "statement" and not claim.parts:
        if not refs:
            return Finding("unsupported", "agent", note="No passage behind this was found in the sources.")
        return Finding(
            "partial" if said == "partly_supported" else "supported", "agent", dedupe(refs), note=reason
        )
    if not missing and not others and said != "partly_supported":
        return Finding("calculated" if worked else "supported", "agent", dedupe(refs), worked, reason)
    if refs and (len(missing) + others < claim.parts or said == "partly_supported"):
        lacking = ", ".join(f.raw for f in missing[:3])
        note = (
            problem
            or (f"Not found in a source: {lacking}." if lacking else reason)
            or "Only part of this was found."
        )
        return Finding("partial", "agent", dedupe(refs), worked, note)
    return Finding(
        "unsupported",
        "agent",
        dedupe(refs),
        note=problem or "No passage behind this was found in the sources.",
    )


def _scale_const_exp(node: ast.AST) -> int | None:
    if (
        isinstance(node, ast.Constant)
        and not isinstance(node.value, bool)
        and isinstance(node.value, (int, float))
    ):
        if node.value in (100, 100.0):
            return 2
        if node.value in (10_000, 10_000.0):
            return 4
        if node.value == 0.01:
            return -2
        if node.value == 0.0001:
            return -4
    return None


def _analyze_pct_dimensions(node: ast.AST, inputs: Mapping[str, Figure]) -> tuple[int, bool, bool, bool]:
    """Return ``(pct_exp, valid, has_pct, has_explicit_scale)`` tracking exact powers of 10 from raw percent (10^2)
    and bps (10^4) inputs across every multiplicative and additive term in ``node`` (M-5)."""
    if isinstance(node, ast.Name):
        fig = inputs.get(node.id)
        if fig is not None:
            if fig.kind == "percent":
                return 2, True, True, False
            if fig.kind == "bps":
                return 4, True, True, False
        return 0, True, False, False
    if isinstance(node, ast.Constant):
        return 0, True, False, False
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        return _analyze_pct_dimensions(node.operand, inputs)
    if isinstance(node, ast.BinOp):
        le, lv, lp, ls = _analyze_pct_dimensions(node.left, inputs)
        re_, rv, rp, rs = _analyze_pct_dimensions(node.right, inputs)
        hp, hs = lp or rp, ls or rs
        if not (lv and rv):
            return 0, False, hp, hs
        if isinstance(node.op, (ast.Add, ast.Sub)):
            if le == re_:
                return le, True, hp, hs
            l_num, r_num = _num_literal(node.left), _num_literal(node.right)
            if l_num == 0:
                return re_, True, hp, hs
            if r_num == 0:
                return le, True, hp, hs
            if not lp and l_num == 100 and re_ == 2:
                return 2, True, hp, hs
            if not rp and r_num == 100 and le == 2:
                return 2, True, hp, hs
            return 0, False, hp, hs
        if isinstance(node.op, ast.Mult):
            sc_r = _scale_const_exp(node.right)
            if lp and sc_r is not None:
                return le + sc_r, True, True, True
            sc_l = _scale_const_exp(node.left)
            if rp and sc_l is not None:
                return re_ + sc_l, True, True, True
            return le + re_, True, hp, hs
        if isinstance(node.op, ast.Div):
            sc_r = _scale_const_exp(node.right)
            if lp and sc_r is not None:
                return le - sc_r, True, True, True
            sc_l = _scale_const_exp(node.left)
            if rp and sc_l is not None:
                return sc_l - re_, True, True, True
            return le - re_, True, hp, hs
        if isinstance(node.op, ast.Pow):
            if rp:
                return 0, False, True, hs
            if not lp:
                return 0, True, False, hs
            if le == 0:
                return 0, True, True, hs
            rn = _num_literal(node.right)
            if rn is not None and rn == int(rn):
                return le * int(rn), True, True, hs
            return 0, False, True, hs
        return 0, False, hp, hs
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.args:
        if node.func.id in ("abs", "round"):
            return _analyze_pct_dimensions(node.args[0], inputs)
        if node.func.id in ("min", "max", "sum", "avg", "mean"):
            sub_res = [_analyze_pct_dimensions(a, inputs) for a in node.args]
            hp = any(x[2] for x in sub_res)
            hs = any(x[3] for x in sub_res)
            if all(x[1] for x in sub_res) and len({x[0] for x in sub_res}) == 1:
                return sub_res[0][0], True, hp, hs
            return 0, False, hp, hs
        if node.func.id == "sqrt" and len(node.args) == 1:
            ae, av, ap, as_ = _analyze_pct_dimensions(node.args[0], inputs)
            if av and ae % 2 == 0:
                return ae // 2, True, ap, as_
            return 0, False, ap, as_
    sub_vals = [_analyze_pct_dimensions(ch, inputs) for ch in ast.iter_child_nodes(node)]
    return 0, False, any(x[2] for x in sub_vals), any(x[3] for x in sub_vals)


def _equals(
    claimed: Figure,
    result: Decimal,
    inputs: Mapping[str, Figure],
    expression: str = "",
    input_quotes: Sequence[str] = (),
    input_ctxs: Sequence[TableRowContext | None] = (),
    *,
    percent_inputs_scaled: bool = False,
) -> bool:
    """Whether ``result`` rounds to the figure as written.

    H1: For a ratio of non-percent inputs (like ``(b - a) / a`` = 0.25) or fraction-scaled percent inputs,
    accept ONLY ``result * 100`` (25%) — NEVER also ``result`` (0.25%) which is 100x wrong!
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
        all_fractions = all(
            not v.has_unit and not v.has_currency and abs(v.value) < 1 and v.step < 1 for v in inputs.values()
        )
        if percent_inputs_scaled or (not has_percent_input and not has_100 and (has_ratio or all_fractions)):
            options = [result * 100]
    elif (
        claimed.kind == "amount"
        and claimed.has_unit
        and all(not v.has_unit and not v.has_currency for v in inputs.values())
    ):
        scales = {n for q in input_quotes for f in figures_in(q) for n in f.header_scales}
        scales |= {n for ctx in input_ctxs if ctx for n in ctx.header.scales}
        options += [result.scaleb(n) for n in sorted(scales)]
    elif (
        claimed.kind == "amount"
        and not claimed.has_unit
        and not claimed.has_currency
        and claimed.header_scales
    ):
        options += [result.scaleb(-n) for n in sorted(claimed.header_scales)]
    signs = (1, -1) if claimed.either_sign else (1,)
    return any(abs(o * s - claimed.value) <= claimed.step / 2 for o in options for s in signs)


def _show(value: Decimal) -> str:
    rounded = round(value, 4) if abs(value) < 1000 else round(value, 2)
    return f"{rounded.normalize():,f}"
