from __future__ import annotations

import re

_NEGATION_IMMEDIATE_RE = re.compile(
    r"(?i)(?:^|[\s,;(\"'—–-])(?:instead\s+of|rather\s+than|without|except)\s*$"
)


_NEGATION_CLAUSE_RE = re.compile(
    r"(?i)(?:^|[\s,;(\"'—–-])(?:"
    r"not|n't|don'?t|do\s+not|does\s+not|doesn'?t|did\s+not|didn'?t"
    r"|can'?t|cannot|won'?t|wouldn'?t|shouldn'?t|mustn'?t"
    r"|never|stop|avoid|no\s+longer|refrain\s+from"
    r"|(?:is|was|be|are|were|it'?s|that'?s)\s+(?:wrong|incorrect|false|bad|a\s+bad\s+idea|a\s+mistake)"
    r")(?:\s+(?!and\b|but\b|or\b|yet\b|so\b)[a-z']+){0,5}\s*$"
)


_FIRST_PERSON_SUBJ_RE = re.compile(
    r"(?i)(?:^|[\s,;(\"'—–-])(?:i|we)(?:\s+(?:just|already|also|still|really|have|had|always))*\s+$"
)


_ATTRIB_VERB_RE = re.compile(r"(?i)\b(?:claims?|claimed|alleged|said|says|thinks?|thought|suggested)\b")


_ATTRIB_TAIL_RE = re.compile(r"(?i)(?:\s+(?!and\b|but\b|or\b|yet\b|so\b)[a-z']+){0,5}\s*$")


def _normalize_apostrophes(text: str) -> str:
    return re.sub(r"[\u2018\u2019\u02bc\u2032`]", "'", text)


_MAX_REMOVAL_CLAUSE_CHARS = 300


_CLAUSE_DELIM_RE = re.compile(r"(?i)(?:[.!?;:\n—–]+|,\s*|\s+--\s+|\s+(?:and|but|then|so)\s+)")


_GO_AHEAD_END_RE = re.compile(r"(?i)(?:^|\s)go\s+ahead$")


def _split_clauses_with_spans(text: str) -> list[tuple[int, int, str]]:
    """Split ``text`` into clause spans while keeping 'go ahead and ...' intact (linear time)."""
    spans: list[tuple[int, int, str]] = []
    cur = 0
    for m in _CLAUSE_DELIM_RE.finditer(text):
        sep = m.group(0).strip().lower()
        if sep == "and" and _GO_AHEAD_END_RE.search(text[cur : m.start()].rstrip()):
            continue
        seg = text[cur : m.start()].strip()
        if seg:
            spans.append((cur, m.start(), seg))
        cur = m.end()
    tail = text[cur:].strip()
    if tail:
        spans.append((cur, len(text), tail))
    return spans


def _enclosing_clauses(text: str, start: int, end: int) -> list[str]:
    """Return every clause in ``text`` overlapping character span ``[start, end)``."""
    return [seg for c_start, c_end, seg in _split_clauses_with_spans(text) if c_start < end and c_end > start]
