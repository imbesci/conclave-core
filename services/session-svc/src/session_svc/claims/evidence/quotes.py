from __future__ import annotations

import re
from collections.abc import Iterable

from session_svc.claims.evidence.figures import figure_supported, figures_in
from session_svc.claims.evidence.scales import QuoteMatch
from session_svc.claims.evidence.tables import normalize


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
    words = _quote_words(re.sub(r"\[(\w)\]", r"\1", q))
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
            step = next(
                ((j, m) for j in range(at, len(window)) if (m := _same_word(words, n, window, j))), None
            )
            if step is None:
                break
            at, n = step[0] + step[1][1], n + step[1][0]
        if n >= len(words) and _turning_words(window[:at]) == turns:
            return "close" if all(figure_supported(f, source) for f in figures_in(quote)) else "missing"
    return "missing"


_ARTICLES = frozenset({"the", "an", "this", "that", "these", "those"})


def _quote_words(text: str) -> list[str]:
    return [w for x in re.findall(r"[\w.%$]+", text) if (w := x.strip("._"))]


def _same_word(words: list[str], n: int, hay: list[str], j: int) -> tuple[int, int] | None:
    """How many words of the quote and of the source are the same word at ``n`` and ``j``, else ``None``: also one that
    a line break has split ("cov- enant") and one with a footnote mark behind it ("facility2")."""
    w, h = words[n], hay[j]
    if w == h:
        return 1, 1
    if (
        h.startswith(w)
        and re.fullmatch(r"\d{1,2}", h[len(w) :])
        and re.fullmatch(r"[a-z]{3,}|\$?[\d.]*\d[%x]", w)
    ):
        return 1, 1
    if w.startswith(h) and j + 1 < len(hay) and w == h + hay[j + 1] and w.isalpha():
        return 1, 2
    if h.startswith(w) and n + 1 < len(words) and h == w + words[n + 1] and h.isalpha():
        return 2, 1
    return None


_TURNING = frozenset(
    """not no never none nor neither without unless except excluding cannot may might shall must should will would can could
    only if until least most more less than above below don doesn didn isn aren wasn weren won wouldn couldn shouldn hasn
    haven hadn""".split()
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
