from __future__ import annotations

import re
from collections.abc import Iterable

from conclave_contracts import EvidenceRef

from session_svc.claims.evidence.sources import Source
from session_svc.claims.vocabulary import _STOP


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
