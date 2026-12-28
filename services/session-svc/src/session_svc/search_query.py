"""What someone typed into search, turned into a Postgres text query and into the rules that rank and mark a match.

Postgres narrows millions of words to a few hundred candidates; the ranking and the marked snippet then work on the
candidates' real text. Both sides split words the same way (see ``conclave_search_words`` in migration 0021), so
"NW-2031" is always the word "nw" followed by "2031", wherever it is written and however far it has been typed.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, time, timedelta
from functools import cached_property
from itertools import pairwise
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

MAX_QUERY_CHARS = 300
MAX_TERMS = 12
SNIPPET_CHARS = 190
OPERATORS = {"in", "from", "type", "before", "after", "on"}

_TOKEN = re.compile(r'(-?)(?:([A-Za-z]+):)?(?:"([^"]*)"?|(\S+))')
_ALNUM = r"[^\W_]"
_START, _END, _GAP = rf"(?<!{_ALNUM})", rf"(?!{_ALNUM})", r"[\W_]+"
_SCIENTIFIC = re.compile(r"[0-9]+e[0-9]+")
_TITLE = "t."  # the prefix migration 0021 gives words of a file's title


@dataclass(frozen=True)
class Term:
    """One word, code or quoted phrase. ``words`` is how Postgres splits it; ``stem`` finds other forms of one word."""

    text: str
    exact: bool = False
    words: tuple[str, ...] = ()
    stem: str | None = None

    def tsquery(self, *, title: bool = False, phrase: bool = True, prefix: bool = True) -> str:
        *first, last = self.words
        # One or two letters are matched whole: as the start of a word they would match almost everything.
        grow = prefix and not self.exact and len(last) >= (2 if first else 3)
        lexemes = [_lexeme(w, title=title) for w in first] + [_lexeme(last, title=title, prefix=grow)]
        whole = (" <-> " if phrase and not title else " & ").join(lexemes)
        return f"({whole} | {_lexeme(self.stem, title=title, prefix=True)})" if self.stem else f"({whole})"

    @cached_property
    def pattern(self) -> str:
        *first, last = self.words
        grow = not self.exact and len(last) >= (2 if first else 3)
        forms = [_run(self.words) + (rf"{_ALNUM}*" if grow else _END)]
        if self.stem:
            forms.append(rf"{re.escape(self.stem)}{_ALNUM}*")
        return rf"{_START}(?:{'|'.join(forms)})"

    @cached_property
    def whole_word(self) -> str:
        return _START + _run(self.words) + _END

    @cached_property
    def name(self) -> str:
        """The words as ``conclave_search_name`` writes them: a code that Postgres cuts in two is still one word there."""
        typed, out = self.text.lower(), self.words[0]
        for a, b in pairwise(self.words):
            out += b if _may_touch(a, b) and a + b in typed else f" {b}"
        return out


def _may_touch(a: str, b: str) -> bool:
    """Whether Postgres can have cut ``a`` and ``b`` out of one code: it reads "7e3abc" as the number 7e3 and "abc"."""
    return bool(_SCIENTIFIC.fullmatch(a)) and b[0].isalpha()


def _run(words: tuple[str, ...] | list[str]) -> str:
    """A pattern for ``words`` one after the other, as Postgres finds them."""
    out = re.escape(words[0])
    for a, b in pairwise(words):
        out += (r"[\W_]*" if _may_touch(a, b) else _GAP) + re.escape(b)
    return out


def _lexeme(word: str, *, title: bool = False, prefix: bool = False) -> str:
    quoted = word.replace("\\", "\\\\").replace("'", "''")
    return f"'{_TITLE if title else ''}{quoted}'{':*' if prefix else ''}"


@dataclass
class Query:
    """``groups`` must all match; the terms inside one group are alternatives (``a OR b``). ``without`` must not match."""

    groups: list[list[Term]] = field(default_factory=list)
    without: list[Term] = field(default_factory=list)
    filters: list[tuple[str, str]] = field(default_factory=list)

    def __bool__(self) -> bool:
        return bool(self.groups)

    @property
    def terms(self) -> list[Term]:
        return [t for g in self.groups for t in g]

    # ---------------------------------------------------------------- for Postgres
    def tsquery(self, *, titled: bool = False, phrases: bool = True) -> str:
        """``titled``: words may also be in the title, but at least one must be in the text itself.
        ``phrases=False`` asks only for the words, in any order: a wider query the index answers without reading rows."""
        body = [" | ".join(t.tsquery(phrase=phrases) for t in g) for g in self.groups]
        parts = [f"({b})" for b in body]
        if titled and len(self.groups) > 1:
            parts = [
                f"({b} | {' | '.join(t.tsquery(title=True) for t in g)})" for b, g in zip(body, self.groups, strict=True)
            ]
            parts.append(f"({' | '.join(body)})")
        return " & ".join([*parts, *self._without(phrases)])

    def _without(self, phrases: bool) -> list[str]:
        return [f"!{t.tsquery(prefix=False)}" for t in self.without if phrases or len(t.words) == 1]

    @property
    def has_phrase(self) -> bool:
        return any(len(t.words) > 1 for t in [*self.terms, *self.without])

    def _all_words(self) -> list[str]:
        """The query's words in the order typed, when it is a plain run of words."""
        if len(self.groups) < 2 or any(len(g) > 1 for g in self.groups):
            return []
        return [w for t in self.terms for w in t.words]

    def exact_tsquery(self) -> tuple[str, str] | None:
        """The words exactly as typed, next to each other: ``(words, phrase)``. None when that asks nothing new."""
        words = self._all_words()
        if not words:
            only = self.terms[0] if len(self.terms) == 1 else None
            if not only or len(only.words) > 1 or only.exact:
                return None
            lexemes = [_lexeme(only.words[0])]
        else:
            last = _lexeme(words[-1], prefix=not self.terms[-1].exact and len(words[-1]) >= 3)
            lexemes = [*(_lexeme(w) for w in words[:-1]), last]
        return (
            " & ".join([*lexemes, *self._without(False)]),
            " & ".join([f"({' <-> '.join(lexemes)})", *self._without(True)]),
        )

    # ---------------------------------------------------------------- for the text of a candidate
    @cached_property
    def _phrase(self) -> re.Pattern[str] | None:
        words = self._all_words()
        if not words:
            return None
        grow = not self.terms[-1].exact and len(words[-1]) >= 3
        return re.compile(_START + _run(words) + (f"{_ALNUM}*" if grow else _END), re.IGNORECASE)

    @cached_property
    def _any(self) -> re.Pattern[str] | None:
        return re.compile("|".join(t.pattern for t in self.terms), re.IGNORECASE) if self.terms else None

    @cached_property
    def _forms(self) -> list[re.Pattern[str]]:
        return [re.compile("|".join(t.pattern for t in g), re.IGNORECASE) for g in self.groups]

    @cached_property
    def _whole(self) -> list[re.Pattern[str]]:
        return [re.compile("|".join(t.whole_word for t in g), re.IGNORECASE) for g in self.groups]

    def rank(self, title: str, text: str) -> float:
        """How good a match is: a title that says it, then the exact phrase, then whole words, then forms of them."""
        if not self.groups:
            return 0.0
        if title and all(rx.search(title) for rx in self._forms):
            return 4.5 if self._phrase and self._phrase.search(title) else 4.0
        if self._phrase and self._phrase.search(text):
            return 3.0
        if all(rx.search(text) or rx.search(title) for rx in self._whole):
            return 2.0
        return 1.0

    def coverage(self, text: str) -> int:
        """How many of the things asked for are in the text."""
        return sum(1 for rx in self._forms if rx.search(text))

    def in_name(self, name: str) -> bool:
        """Any part of a name counts, except that a quoted term has to be whole and one or two letters start a word."""
        low = " ".join(re.findall(rf"{_ALNUM}+", name.lower()))

        def has(t: Term) -> bool:
            if t.exact:
                return re.search(t.whole_word, low) is not None
            part = t.name
            return (part in low if len(part) > 2 else f" {part}" in f" {low}") or bool(t.stem and t.stem in low)

        return all(any(has(t) for t in g) for g in self.groups) and not any(has(t) for t in self.without)

    def name_patterns(self) -> list[list[str]]:
        """The same rule as ``in_name``, as alternatives for ``like`` on ``conclave_search_name``."""
        return [[f"%{t.name}%" for t in g] + [f"%{t.stem}%" for t in g if t.stem] for g in self.groups]

    def unwanted_patterns(self) -> list[str]:
        return [f"%{t.name}%" for t in self.without] + [f"%{t.stem}%" for t in self.without if t.stem]

    def ranges(self, text: str) -> list[tuple[int, int]]:
        out: list[tuple[int, int]] = []
        for m in self._any.finditer(text) if self._any and text else ():
            if out and m.start() - out[-1][1] <= 1 and not text[out[-1][1] : m.start()].strip():
                out[-1] = (out[-1][0], m.end())
            elif len(out) < 200:
                out.append((m.start(), m.end()))
            else:
                break
        return out

    def _best(self, text: str, width: int) -> tuple[int, int] | None:
        """The stretch of ``text`` that covers most of what was asked: from its first match to its last."""
        if self._phrase and (m := self._phrase.search(text)):
            return m.span()
        found = self.ranges(text)
        best, best_score = None, -1
        for i, (start, end) in enumerate(found):
            for s, e in found[i:]:
                if e - start > width and s != start:
                    break
                end = max(end, e)
            score = sum(1 for rx in self._forms if rx.search(text, start, end))
            if score > best_score:
                best, best_score = (start, end), score
            if score == len(self._forms):
                break
        return best

    def snippet(self, text: str) -> tuple[str, list[tuple[int, int]]]:
        """A short piece of ``text`` around the best match, and which characters in it to mark (counted in code points)."""
        text = re.sub(r"\s+", " ", text).strip()
        span = self._best(text, SNIPPET_CHARS - 40)
        start = 0
        if span and span[1] > SNIPPET_CHARS - 20:
            start = max(0, span[0] - 45)
            cut = text.find(" ", start, span[0]) if start else -1
            start = cut + 1 if cut >= 0 else start
        end = min(len(text), start + SNIPPET_CHARS)
        if end < len(text):
            cut = text.rfind(" ", start + SNIPPET_CHARS // 2, end)
            end = cut if cut > (span[1] if span else 0) else end
        piece = f"{'…' if start else ''}{text[start:end]}{'…' if end < len(text) else ''}"
        return piece, self.ranges(piece)

    def mark(self, text: str) -> str:
        """The words to mark when this text is opened, exactly as written in it."""
        span = self._best(text, 160)
        return text[span[0] : span[1]] if span else ""


_LINK = re.compile(r"!?\[([^\[\]]{0,300})\]\([^()\s]{0,2000}\)")
_LIST_OR_HEADING = re.compile(r"^(?:#{1,6}|>|[-*+])\s+")
_EMPHASIS = re.compile(r"\*\*|`|~~|(?<![\w*])[*_](?=\w)|(?<=\w)[*_](?![\w*])")


def plain_text(text: str) -> str:
    """A message without its formatting, for a snippet: link addresses, table rules and emphasis marks go."""
    lines = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("```") or not line.strip("|:- "):
            continue
        line = _LIST_OR_HEADING.sub("", line)
        lines.append(_EMPHASIS.sub("", _LINK.sub(r"\1", line)).replace("|", " "))
    return "\n".join(lines)


def _tokens(q: str) -> Iterable[tuple[bool, str | None, str, bool]]:
    for m in _TOKEN.finditer(q.translate({0x201C: '"', 0x201D: '"'})):
        op = (m[2] or "").lower()
        quoted = m[3] is not None
        value = m[3] if quoted else m[4]
        if op in OPERATORS:
            yield bool(m[1]), op, value, quoted
        elif op:  # not one of ours: "re:zoning", "https://…"
            yield bool(m[1]), None, f"{m[2]}:{value}", quoted
        elif not (value.endswith(":") and value[:-1].lower() in OPERATORS):  # still typing "in:"
            yield bool(m[1]), None, value, quoted


def parse(conn, q: str) -> Query:
    """Read the words, quotes, minus signs, OR and filters of ``q``. Postgres says how each term splits into words."""
    out = Query()
    terms: list[tuple[Term, bool, bool]] = []
    either = False
    for negative, op, value, quoted in _tokens(q[:MAX_QUERY_CHARS]):
        if op:
            out.filters.append((op, value.strip()))
        elif value == "OR" and not quoted:
            either = bool(terms)
        elif len(terms) < MAX_TERMS:
            terms.append((Term(value, quoted), negative, either))
            either = False
    if not terms:
        return out
    split: dict[int, list[dict]] = {}
    for r in conn.execute(
        """
        select t.i, w.lexeme, ts_lexize('english_stem', w.lexeme) as stem
        from unnest(%s::text[]) with ordinality as t (word, i)
        cross join lateral unnest(to_tsvector('simple', conclave_search_words(t.word))) as w
        cross join lateral unnest(w.positions) as p
        order by t.i, p
        """,
        ([t.text for t, _, _ in terms],),
    ).fetchall():
        split.setdefault(int(r["i"]) - 1, []).append(r)
    for i, (term, negative, alternative) in enumerate(terms):
        parts = split.get(i)
        if not parts:
            continue
        words = tuple(p["lexeme"] for p in parts)
        stem = None if term.exact or len(words) > 1 else _useful_stem(words[0], (parts[0]["stem"] or [None])[0])
        done = Term(term.text, term.exact, words, stem)
        if negative:
            out.without.append(done)
        elif alternative and out.groups:
            out.groups[-1].append(done)
        else:
            out.groups.append([done])
    return out


def _useful_stem(word: str, stem: str | None) -> str | None:
    """The part that forms of a word share. The stemmer turns "company" into "compani", which starts neither form."""
    if stem and stem.endswith("i") and word.endswith(("y", "ies", "ied")):
        stem = stem[:-1]
    return stem if stem and len(stem) >= 3 and stem != word and word.startswith(stem) else None


def days(value: str, tz: str | None) -> tuple[datetime, datetime] | None:
    """The span a typed date stands for, in the person's time zone: "2026-01-31", "2026-01", "2026", "today",
    "yesterday", or "14d" and "2w" for that long ago. None when it isn't a date."""
    try:
        zone = ZoneInfo(tz) if tz else UTC
    except (ZoneInfoNotFoundError, ValueError, OSError):
        zone = UTC
    v = value.strip().lower()
    try:
        if m := re.fullmatch(r"(\d{4})(?:-(\d{1,2})(?:-(\d{1,2}))?)?", v):
            year, month, day = int(m[1]), int(m[2] or 1), int(m[3] or 1)
            first = date(year, month, day)
            if m[3]:
                last = first + timedelta(days=1)
            else:
                last = date(year + (month == 12), month % 12 + 1, 1) if m[2] else date(year + 1, 1, 1)
        else:
            if v in ("today", "yesterday"):
                ago = int(v == "yesterday")
            elif m := re.fullmatch(r"(\d{1,3})([dw])", v):
                ago = int(m[1]) * (7 if m[2] == "w" else 1)
            else:
                return None
            first = datetime.now(zone).date() - timedelta(days=ago)
            last = first + timedelta(days=1)
        return datetime.combine(first, time.min, zone), datetime.combine(last, time.min, zone)
    except (ValueError, OverflowError):
        return None
