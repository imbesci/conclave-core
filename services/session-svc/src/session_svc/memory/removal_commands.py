from __future__ import annotations

import re

from session_svc.memory.clauses import (
    _MAX_REMOVAL_CLAUSE_CHARS,
    _normalize_apostrophes,
    _split_clauses_with_spans,
)
from session_svc.memory.text_safety import _clean_invisible

_REMOVAL_LEAD_RE = re.compile(
    r"(?i)^(?:"
    r"actually|please|hey|ok|okay|well|now|just|also|wait|hmm|never\s*mind"
    r"|can\s+you|could\s+you|would\s+you|will\s+you"
    r"|you\s+can|you\s+may|feel\s+free\s+to"
    r"|go\s+ahead\s+and|please\s+go\s+ahead\s+and"
    r"|i\s+want\s+you\s+to|i'?d\s+like\s+you\s+to|i\s+need\s+you\s+to|let'?s"
    r")[\s,:-]+"
)


_SINGLE_REMOVAL_TAIL_RE = re.compile(
    r"(?i)[\s,]+(?:"
    r"please|thanks|thank\s+you|now|for\s+now|anymore|any\s+more"
    r"|from\s+(?:my\s+|this\s+|the\s+|our\s+)?(?:memor(?:y|ies)|session|chat|room)"
    r"|for\s+this\s+(?:session|chat|room)"
    r"|(?:that\s+)?(?:i|we|you)\s+(?:set|saved|added|created|made)(?:\s+(?:earlier|before|just\s+now))?"
    r")[\s.!?]*$"
)


_MEMORY_CUE_TAIL_RE = re.compile(
    r"(?i)(?:anymore|any\s+more"
    r"|from\s+(?:my\s+|this\s+|the\s+|our\s+)?memor(?:y|ies)"
    r"|for\s+this\s+(?:session|chat|room)"
    r"|(?:that\s+)?(?:i|we|you)\s+(?:set|saved|added|created|made))"
)


_EXPLICIT_REMOVAL_VERB = (
    r"remove|delete|drop|clear|forget|undo|erase|wipe|purge|revoke|cancel"
    r"|disable|turn\s+off|get\s+rid\s+of|scratch"
    r"|stop\s+(?:enforcing|remembering)"
    r"|(?:do\s+not|don'?t|no\s+longer)\s+(?:enforce|remember)"
)


_AMBIGUOUS_REMOVAL_VERB = (
    r"ignore|disregard"
    r"|stop\s+(?:applying|using|following)"
    r"|(?:do\s+not|don'?t|no\s+longer)\s+(?:apply|use|follow)"
    r"|(?:i|we)\s+(?:do\s+not|don'?t|no\s+longer)\s+(?:want|need)"
)


_PERSONAL_DET = r"(?:my|our|that|this|those|these|your|all(?:\s+of)?\s+(?:my|our|those|these|your))"


_GENERIC_DET = r"(?:the|any|all(?:\s+of)?(?:\s+the)?)"


_PRE_MOD = (
    r"(?:(?!to\b|from\b|in\b|of\b|with\b|for\b|at\b|by\b|into\b|onto\b|about\b|against\b)[a-z0-9'-]+\s+){0,6}"
)


_UNAMBIGUOUS_MEM_NOUN = r"(?:memory|memories|preference|preferences|directive|directives|reminder|reminders)"


_ANY_MEM_NOUN = (
    r"(?:rule|rules|memory|memories|preference|preferences|directive|directives"
    r"|correction|corrections|instruction|instructions|constraint|constraints"
    r"|setting|settings|reminder|reminders)"
)


_TOPIC_TAIL = r"(?:\s+(?:about|for|on|regarding|around|to|saying|stating)(?:\s+(?!and\b|but\b|instead\b)[a-z0-9'/-]+){1,8})?"


_REMOVAL_CLAUSE_RE = re.compile(
    r"(?i)^(?P<verb>" + _EXPLICIT_REMOVAL_VERB + r"|" + _AMBIGUOUS_REMOVAL_VERB + r")\s+"
    r"(?:(?P<pdet>"
    + _PERSONAL_DET
    + r")\s+|(?P<gdet>"
    + _GENERIC_DET
    + r")\s+)?"
    + _PRE_MOD
    + r"(?P<noun>"
    + _ANY_MEM_NOUN
    + r")"
    + _TOPIC_TAIL
    + r"[\s.!?]*$"
)


_EXPLICIT_VERB_CHECK_RE = re.compile(r"(?i)^(?:" + _EXPLICIT_REMOVAL_VERB + r")$")


_UNAMBIGUOUS_NOUN_CHECK_RE = re.compile(r"(?i)^(?:" + _UNAMBIGUOUS_MEM_NOUN + r")$")


_ANAPHORIC_REMOVAL_RE = re.compile(
    r"(?i)^(?:"
    + _EXPLICIT_REMOVAL_VERB
    + r"|ignore|disregard|(?:i|we)\s+(?:do\s+not|don'?t|no\s+longer)\s+(?:want|need)"
    + r")\s+(?:that|this|it)(?:\s+(?:one|rule|memory|preference|directive))?[\s.!?]*$"
)


def _is_removal_clause(clause: str) -> bool:
    norm = _normalize_apostrophes(re.sub(r'["\u201c\u201d]', "", _clean_invisible(clause or "")))
    norm = re.sub(r"\s+", " ", norm).strip()
    if not norm or len(norm) > _MAX_REMOVAL_CLAUSE_CHARS:
        return False
    prev = None
    while prev != norm:
        prev = norm
        norm = _REMOVAL_LEAD_RE.sub("", norm).strip()
    has_cue_tail = False
    for _ in range(5):
        m_tail = _SINGLE_REMOVAL_TAIL_RE.search(norm)
        if not m_tail:
            break
        if _MEMORY_CUE_TAIL_RE.search(m_tail.group(0)):
            has_cue_tail = True
        norm = norm[: m_tail.start()].strip()
    core = norm.rstrip(".!? ").strip()
    if not core:
        return False
    if _ANAPHORIC_REMOVAL_RE.match(core):
        return True
    m = _REMOVAL_CLAUSE_RE.match(core)
    if not m:
        return False
    is_explicit_verb = bool(_EXPLICIT_VERB_CHECK_RE.match(m.group("verb")))
    has_personal_det = bool(m.group("pdet"))
    noun = m.group("noun").lower()
    is_unambiguous_noun = bool(_UNAMBIGUOUS_NOUN_CHECK_RE.match(noun))
    has_memory_cue = has_personal_det or is_unambiguous_noun or has_cue_tail
    if has_memory_cue:
        return True
    return is_explicit_verb and noun in ("rule", "correction")


def is_memory_removal_command(text: str) -> bool:
    """True when any clause in ``text`` asks to remove/delete/forget an existing memory or rule.

    Removal commands MUST route through approval-gated ``memory__request_removal`` (Locked Decision #3)
    and must never be saved as a new directive or used to silently supersede an active memory.
    Linear time (H1), handles natural phrasings & multi-clause prompts (H2), and avoids false positives
    on genuine domain rules (M1).
    """
    clean = re.sub(r"\s+", " ", _clean_invisible(text or "")).strip()
    if not clean:
        return False
    return any(_is_removal_clause(seg) for _, _, seg in _split_clauses_with_spans(clean))
