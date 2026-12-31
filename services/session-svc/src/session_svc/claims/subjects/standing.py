from __future__ import annotations

import re
from collections.abc import Collection, Iterable

from session_svc.claims.subjects.names import _stem
from session_svc.claims.subjects.words import _PLAIN, _SHORT_BUT_TELLING, _STANDING


def _standing(words: Collection[str]) -> tuple[bool, ...]:
    return tuple(not group.isdisjoint(words) for group in _STANDING)


def _unsaid(source_words: Iterable[str], my_stems: set[str], known: Collection[str]) -> bool:
    """Whether the source says something about its figure that the claim leaves out. Any word that isn't plain grammar
    counts: "debt service", "deferred revenue", "its parent", "the sector", "lower than", "in a stress case"."""
    return any(
        (len(w) > 2 or w in _SHORT_BUT_TELLING)
        and w not in _PLAIN
        and w not in known
        and _stem(w) not in my_stems
        for w in source_words
    )


def told_after(after: str, *, more_figures: bool) -> str:
    """The words that follow a figure and are still about it: up to the end of its clause."""
    if after.startswith((")", "]")):
        return ""
    end = len(after)
    if cut := re.search(r"[,;:!?|\n]|\.(?!\d)|\s[-–—]\s", after):
        end = min(end, cut.start())
    if more_figures and (
        opens := re.search(
            r"[(\[]|\b(?:and|with|while|whereas|but|against|versus|vs\.?)\b", after, re.IGNORECASE
        )
    ):
        end = min(end, opens.start())
    return after[:end]
