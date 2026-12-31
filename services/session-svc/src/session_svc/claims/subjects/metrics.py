from __future__ import annotations

import re
from collections.abc import Collection

from session_svc.claims.subjects.names import _stem, _stems, _tokens
from session_svc.claims.subjects.standing import _standing, _unsaid
from session_svc.claims.subjects.words import (
    _DOWN_MOVES,
    _ELSEWHERE,
    _GLUE,
    _LIGHT,
    _METRICS,
    _MODIFIERS,
    _MONTHS,
    _MOVES,
    _STANDING,
    _UP_MOVES,
)


def _compare_measure_words(ignore: Collection[str], my_words, reach, in_range):
    for w in my_words:
        if (
            len(w) <= 2
            or w in _LIGHT
            or w in _MOVES
            or w in _GLUE
            or w in _MONTHS
            or w in ignore
            or any(w in s for s in _STANDING)
        ):
            continue
        if in_range and w in ("upper", "lower"):
            continue
        if w not in ("total", "operating") and _stem(w) not in reach:
            return False


def same_metric(
    mine: str,
    theirs: str,
    *,
    more: str,
    earlier: str,
    before: str,
    after: str,
    own: str = "",
    told: str = "",
    ignore: Collection[str] = (),
    known: Collection[str] = (),
) -> bool:
    """``mine`` and ``theirs`` are the clauses the two figures stand in. ``more`` is the part of the source's sentence
    that isn't about another figure, ``earlier`` the sentence before it; ``before`` and ``after`` are the words on
    either side of the source's figure, ``own`` those before it since the last figure and
    ``told`` those after it that are still about it, and ``known`` words that say
    nothing new, such as the rest of the company's name."""
    my_words, their_words = _tokens(re.sub(r"\[[^\]]*\]", " ", mine)), _tokens(theirs)
    my_stems, their_stems = _stems(my_words), _stems(their_words)
    lead = (
        theirs[: theirs.rfind(before[-12:]) + 12] if len(before) >= 12 and before[-12:] in theirs else theirs
    )
    said_first = any(len(w) > 2 and w not in _GLUE and w not in _LIGHT for w in _tokens(lead))
    measures = _METRICS & set(_tokens(lead) if said_first else their_words)
    if any(_stem(w) not in my_stems for w in measures):
        return False
    more_words = _tokens(more)
    if not measures and not (_METRICS & set(more_words)):
        more_words += _tokens(earlier)
    reach = their_stems | {_stem(w) for w in more_words if not measures or w not in _METRICS}
    in_range = bool(
        re.search(r"[-–—]\s*$", before)
        or re.match(r"\s*[-–—]", after)
        or re.search(r"\d\s*[-–—]\s*\$?\d", theirs)
    )
    decided = _compare_measure_words(ignore, my_words, reach, in_range)
    if decided is not None:
        return decided
    extra = set(their_words) & _MODIFIERS - {"total"} - set(my_words)
    if "leverage" in my_words:
        extra.discard("net")
    if extra or ("total" in their_words and "net" in my_words):
        return False
    mine_is, theirs_is, sentence_is = (
        _standing(my_words),
        _standing(their_words),
        _standing(_tokens(f"{more} {before}")),
    )
    if any(
        (t and not m) or (m and not t and not s)
        for m, t, s in zip(mine_is, theirs_is, sentence_is, strict=True)
    ):
        return False
    known = {*known, *(w for group, said in zip(_STANDING, mine_is, strict=True) if said for w in group)}
    if "leverage" in my_words:
        known.add("net")
    if not {"synergies", "savings"}.isdisjoint(my_words):
        known.add("run-rate")
    if not _UP_MOVES.isdisjoint(my_words):
        known |= _UP_MOVES
    if not _DOWN_MOVES.isdisjoint(my_words):
        known |= _DOWN_MOVES
    if (reached := re.search(r"\b([a-z]+)\s+to\s*$", own, re.IGNORECASE)) and reached[1].casefold() in _MOVES:
        known.add(reached[1].casefold())
    told_clean = told
    if "annum" in my_words or "annual" in my_words:
        told_clean = re.sub(
            r"\b(?:payable|paid)\s+(?:quarterly|monthly|semi-?annually|annually)\b",
            " ",
            told_clean,
            flags=re.IGNORECASE,
        )
    if _unsaid([*_tokens(own), *_tokens(told_clean)], my_stems, known):
        return False
    whose = {m[1].casefold() for m in re.finditer(r"([\w-]+)[’']s?\b", more)} | (
        _ELSEWHERE & set(_tokens(more))
    )
    if _unsaid(whose - _METRICS, my_stems, known):
        return False
    if re.search(r"\d\S*\s*[(\[][^()\[\]]*$", before):
        return False
    if re.search(r"\bfrom\s*$", before, re.IGNORECASE) and re.match(r"\s*to\b", after, re.IGNORECASE):
        return "from" in my_words
    last = _tokens(before)[-1:]
    if last and (last[0] == "by" or last[0] in _MOVES):
        return last[0] in my_words or not _MOVES.isdisjoint(my_words)
    return True
