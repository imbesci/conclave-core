from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Literal

from conclave_contracts import EvidenceRef

from session_svc.claims.evidence.dates import DateMention
from session_svc.claims.evidence.figures import Figure
from session_svc.claims.model import Verdict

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
