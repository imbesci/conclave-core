"""Splits an answer into the claims worth checking, and checks each one against what the run read, by rule.

A claim is a sentence, a bullet or a table cell that has a figure, a date, quoted words, or a source named next to it.
Nothing here calls a model or the database, so the same answer and sources always give the same result.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field, replace
from decimal import Decimal
from typing import Any, Literal

from conclave_contracts import EvidenceRef

from .evidence import (
    DateMention,
    Figure,
    Source,
    dates_in,
    figures_in,
    match_quote,
    matching_dates,
    matching_figures,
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


def split_claims(text: str, known_ids: Iterable[str] = ()) -> list[Claim]:
    """The claims in ``text`` with the character range of each. ``known_ids`` are the sources the run read: a sentence
    naming one is a claim even without a figure."""
    ids = sorted({i for i in known_ids if len(i) >= 4}, key=len, reverse=True)
    out: list[Claim] = []
    for start, end, kind, context in _blocks(text):
        claim = _claim(text, start, end, kind, context, ids)
        if claim is None:
            continue
        if len(out) >= MAX_CLAIMS:
            out.append(Claim(len(out) + 1, start, len(text), "The rest of this answer was too long to check.", "rest"))
            break
        claim.n = len(out) + 1
        out.append(claim)
    return out


def _blocks(text: str) -> Iterable[tuple[int, int, str, str]]:
    """Sentences, bullets, headings and table cells, in order."""
    lines: list[tuple[int, str]] = []
    pos = 0
    for line in text.split("\n"):
        lines.append((pos, line))
        pos += len(line) + 1
    i, para = 0, None  # para: [start, end, kind] of the prose being gathered

    def flush():
        nonlocal para
        if para:
            yield from ((a, b, para[2], "") for a, b in _sentences(text, para[0], para[1]))
        para = None

    while i < len(lines):
        at, line = lines[i]
        stripped = line.strip()
        fence = re.match(r"\s*(```+|~~~+)", line)
        if fence:
            yield from flush()
            i += 1
            while i < len(lines) and not lines[i][1].strip().startswith(fence[1]):
                i += 1
            i += 1
            continue
        if "|" in line and i + 1 < len(lines) and "-" in lines[i + 1][1] and _TABLE_RULE_RE.match(lines[i + 1][1]):
            yield from flush()
            heads = [text[a:b] for a, b in _cells(line, at)]
            i += 2
            while i < len(lines) and "|" in lines[i][1] and lines[i][1].strip():
                cells = _cells(lines[i][1], lines[i][0])
                row = text[cells[0][0] : cells[0][1]] if cells else ""
                for c, (a, b) in enumerate(cells):
                    head = heads[c] if c < len(heads) else ""
                    if b > a and (c > 0 or len(cells) == 1):
                        yield a, b, "cell", " · ".join(x for x in (_plain(row), _plain(head)) if x)
                i += 1
            continue
        if not stripped or re.fullmatch(r"[-*_=\s]{3,}", stripped):
            yield from flush()
            i += 1
            continue
        lead = len(line) - len(line.lstrip())
        heading = re.match(r"\s*#{1,6}\s+", line)
        bullet = _BULLET_RE.match(line)
        if heading:
            yield from flush()
            yield at + heading.end(), at + len(line.rstrip()), "heading", ""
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


def _claim(text: str, start: int, end: int, kind: str, context: str, ids: Sequence[str]) -> Claim | None:
    raw = text[start:end]
    # Same length as ``raw``, so positions still match, with everything that only looks like a figure blanked out.
    blank = lambda m: " " * len(m[0])
    seen = _URL_RE.sub(blank, raw)
    cited = [i for i in ids if i in seen]
    dates = dates_in(seen)
    for i in cited:
        seen = seen.replace(i, " " * len(i))
    for d in dates:
        seen = seen[: d.start] + " " * (d.end - d.start) + seen[d.end :]
    seen = _ID_RE.sub(lambda m: " " * len(m[0]) if re.search(r"\d", m[0]) else m[0], seen)
    figures = [f for f in figures_in(seen) if _is_claim_figure(seen, f)]
    quotes = [q for q in ((m[1] or m[2]).strip() for m in _QUOTED_RE.finditer(raw)) if len(q.split()) >= 3]
    if kind == "cell":
        figures = [_with_header_unit(f, context) for f in figures]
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
    after = text[f.end :]
    if re.match(r"[A-Za-z]|-[A-Za-z]", after) or _REFERENCE_WORD_RE.search(text[: f.start]):
        return False  # 5y, 10-K, 3rd, Section 4
    return not (f.step == 1 and abs(f.value) < 10)  # "three risks" and list numbers aren't figures from a source


def _with_header_unit(f: Figure, context: str) -> Figure:
    """A bare number in a table takes the unit its row or column names."""
    if f.has_unit:
        return f
    m = re.search(r"\(?[$€£¥]?\s?(%|bps|bn|billion|mm|mn|million|m|k|thousand|x)\)?(?!\w)", context, re.IGNORECASE)
    if not m or (m[1].isalpha() and len(m[1]) == 1 and "(" not in m[0] and not re.search(r"[$€£¥]", m[0])):
        return f
    probe = figures_in(f"1{m[1]}" if m[1] != "%" else "1%")
    if not probe or (probe[0].kind != "amount" and f.has_currency):
        return f
    unit = probe[0]
    return replace(f, value=f.value * unit.value, step=f.step * unit.value, kind=unit.kind, has_unit=True)


# ---------------------------------------------------------------- checking by rule


@dataclass
class ReadySource:
    """A source with its figures and dates read once, since every claim is compared with every source."""

    source: Source
    figures: list[Figure]
    dates: list[DateMention]


def ready(sources: Iterable[Source]) -> list[ReadySource]:
    return [ReadySource(s, figures_in(s.text), dates_in(s.text)) for s in sources if s.text]


def is_primary(s: Source) -> bool:
    """A saved note, the room's own history and a file an agent wrote repeat claims; they don't prove them. Sandbox
    output counts only when the code worked on real inputs."""
    if s.server in ("memory", "history", "skills") or s.written_by_agent:
        return False
    return s.server != "sandbox" or bool(s.inputs and s.code)


def check_by_rule(claim: Claim, sources: Sequence[ReadySource]) -> Finding | None:
    """``supported`` or ``calculated`` when one document the run read has every figure, date and quote of the claim,
    each in a passage about the same thing. ``None`` when that isn't certain, and an agent should look."""
    if claim.kind in ("statement", "rest", "file") or not claim.parts:
        return None
    usable = [s for s in sources if is_primary(s.source)]
    if claim.cited:
        named = [s for s in usable if any(_names(s.source, c) for c in claim.cited)]
        usable = named or usable
    docs: dict[str, list[ReadySource]] = {}
    for s in usable:
        docs.setdefault(s.source.doc, []).append(s)
    periods = dates_in(claim.context)  # a column headed "Q4 2026" needs a source about that quarter
    for passages in docs.values():
        if not all(any(matching_dates(d, p.dates) for p in passages) for d in periods):
            continue
        found = [_find(claim, part, passages) for part in (*claim.figures, *claim.dates, *claim.quotes)]
        if all(found):
            by_code = any(f.server == "sandbox" for f in found if f)
            return Finding(
                "calculated" if by_code else "supported", "rule", dedupe(f for f in found if f),
                note="Worked out by the agent's code from the files it loaded." if by_code else "",
            )  # fmt: skip
    return None


def _names(s: Source, cited: str) -> bool:
    return cited in (s.object_ref, s.artifact_id) or s.object_ref.startswith(f"{cited}#") or s.doc.endswith(f":{cited}")


def _find(claim: Claim, part: Figure | DateMention | str, passages: Sequence[ReadySource]) -> EvidenceRef | None:
    for p in passages:
        s = p.source
        if isinstance(part, str):
            if match_quote(part, s.text) in ("exact", "close"):
                return ref_for(s, part)
        elif isinstance(part, DateMention):
            hits = matching_dates(part, p.dates)
            if hits:
                return ref_for(s, snippet(s.text, hits[0].start, hits[0].end))
        else:
            for hit in matching_figures(part, p.figures):
                if s.server == "sandbox" and matching_figures(part, figures_in(s.code)):
                    continue  # the code printed a number that was typed into it
                if _same_subject(claim, part, s.text, hit):
                    return ref_for(s, snippet(s.text, hit.start, hit.end))
    return None


def _same_subject(claim: Claim, f: Figure, source: str, hit: Figure) -> bool:
    """The words around the figure must match too: 344 as EBITDA doesn't support 344 as revenue."""
    if claim.kind == "cell":
        mine, near_mine = claim.context, claim.context
    else:
        mine = claim.text
        near_mine = _around(claim.text, claim.text.find(f.raw), len(f.raw), 70, 45) if f.raw in claim.text else claim.text
    near_hit = _around(source, hit.start, hit.end - hit.start, 160, 100)
    # A name on its own ("Northwind") is in every passage about that company, so prefer the words that say what the
    # figure is. In a cell the row and column names are all there is.
    words = _words(near_mine)
    names = {w.casefold() for w in re.findall(r"(?<=[a-z,;:)] )[A-Z][\w&'-]+", mine)} if claim.kind != "cell" else set()
    topics = {_stem(w) for w in words if w not in names} or {_stem(w) for w in words}
    theirs = {_stem(w) for w in _words(near_hit)}
    if topics and not topics & theirs:
        return False
    close_mine = set(re.findall(r"[a-z]+", _around(claim.text, max(0, claim.text.find(f.raw)), len(f.raw), 45, 25).casefold()))
    close_hit = set(re.findall(r"[a-z]+", _around(source, hit.start, hit.end - hit.start, 45, 25).casefold()))
    for one, other in ((_UP, _DOWN), (_BELOW, _ABOVE)):
        for a, b in ((one, other), (other, one)):
            if close_mine & a and not close_mine & b and close_hit & b and not close_hit & a:
                return False
    return True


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


def _covers(claim: Claim, quotes: Sequence[str]) -> tuple[list[Figure], int]:
    """Which figures of the claim no quote has, and how many of its dates and quoted words are missing."""
    missing = [f for f in claim.figures if not any(matching_figures(f, figures_in(q)) for q in quotes)]
    others = sum(not any(matching_dates(d, dates_in(q)) for q in quotes) for d in claim.dates)
    others += sum(not any(match_quote(q, s) in ("exact", "close") for s in quotes) for q in claim.quotes)
    return missing, others


def recheck(claim: Claim, proposed: dict[str, Any], locate) -> Finding:
    """Turn an agent's answer about one claim into a verdict, trusting only what can be confirmed.

    ``locate(server, object_ref, page, quote)`` returns an ``EvidenceRef`` if a source that was really read contains
    the quote, else ``None``.
    """
    from .arithmetic import BadFormula, evaluate

    said = proposed.get("verdict")
    reason = " ".join(str(proposed.get("reason") or "").split())[:300]
    refs: list[EvidenceRef] = []
    for s in (proposed.get("sources") or [])[:6]:
        ref = locate(s.get("server"), s.get("object_ref"), s.get("page"), s.get("quote"))
        if ref:
            refs.append(ref)
    if said == "not_supported":
        return Finding("unsupported", "agent", dedupe(refs), note=reason or "The sources don't say this.")
    if said not in ("supported", "calculated", "partly_supported"):
        return Finding("unchecked", "agent", dedupe(refs), note=reason or "The checker couldn't tell.")

    missing, others = _covers(claim, [r.quote for r in refs])
    worked: list[dict[str, Any]] = []
    problem = ""
    for calc in (proposed.get("calculations") or [])[:4]:
        inputs, shown, used = {}, [], []
        for i in (calc.get("inputs") or [])[:8]:
            ref = locate(i.get("server"), i.get("object_ref"), i.get("page"), i.get("quote"))
            value = figures_in(str(i.get("value") or ""))
            if not ref or len(value) != 1 or not matching_figures(value[0], figures_in(ref.quote)):
                problem = "An input to this calculation isn't in its source."
                break
            name = str(i.get("name") or "")
            inputs[name] = value[0]
            shown.append({"name": name, "value": str(i["value"])[:60], "evidence": ref.model_dump(exclude_none=True)})
            used.append(ref)
        else:
            try:
                result = evaluate(str(calc.get("expression") or ""), {k: v.value for k, v in inputs.items()})
            except BadFormula as exc:
                problem = f"The calculation couldn't be confirmed: {exc}."
                continue
            unitless = not any(v.has_unit for v in inputs.values())
            hits = [f for f in missing if _equals(f, result, unitless)]
            if not hits:
                problem = f"The inputs give {_show(result)}, not the figure in the answer."
                continue
            missing = [f for f in missing if f not in hits]
            refs.extend(used)
            worked.append(
                {"figure": hits[0].raw, "expression": str(calc["expression"])[:300], "inputs": shown, "result": _show(result)}
            )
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


def _equals(claimed: Figure, result: Decimal, unitless: bool) -> bool:
    """Whether ``result`` rounds to the figure as written. A ratio of 0.094 is 9.4%, and tables in millions add up to
    millions."""
    options = [result]
    if claimed.kind == "percent":
        options.append(result * 100)
    elif claimed.kind == "amount" and unitless and claimed.has_unit:
        options += [result.scaleb(n) for n in (3, 6, 9)]
    elif claimed.kind == "amount" and not claimed.has_unit:
        options += [result.scaleb(-n) for n in (3, 6, 9)]
    signs = (1, -1) if claimed.either_sign else (1,)
    return any(abs(o * s - claimed.value) <= claimed.step / 2 for o in options for s in signs)


def _show(value: Decimal) -> str:
    rounded = round(value, 4) if abs(value) < 1000 else round(value, 2)
    return f"{rounded.normalize():,f}"
