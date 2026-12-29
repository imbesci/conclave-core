"""Unified Autonomous Agent Memory Engine (Phases 1-4).

Implements all 10 locked architectural decisions on top of the evolved `memory` table:
1. Single server-side Eligibility Query (`eligible_memories_for_context`) shared identically between
   runtime sourcing and the user pre-flight inspector ("What could this task source?"), enforcing
   Scope x Room x IFC Labels x Epoch x Barriers x Teams bridge suppression.
2. Three orthogonal dimensions: Scope (`session | personal | space | division`, plus live `memory_share`),
   Authority (`directive | data`, enforced via deterministic verbatim quote verification or approval),
   and IFC Sensitivity (`label_ids`, `untrusted`, zero silent Turn-0 taint escalation).
3. Three-tier lifecycle & salience: Session Working Memory -> Candidate Reinforcement Buffer
   (graduating after N=2 distinct sessions) -> Durable Active Memory (with superseding & Undo).
4. Hybrid RRF Recall over the pre-filtered eligible set: OR-scored stemmed FTS (title/keywords/body) +
   `pg_trgm` fuzzy/identifier similarity + exact post-filter cosine scan over `memory_embedding` +
   Eligible Memory Directory for progressive disclosure.
5. Governed change requests (`memory_change_request` + `stage_approval.py` + Temporal `supervise`):
   non-blocking Inbox approval for agent removal of active memories (max 3/run, untrusted-flagged),
   4-eyes `room_peer` confirmation for shared-room `data -> directive` upgrades, and division
   publication refusing labelled memories with separation of duties + SHA-256 attestation.
6. Live person-to-person sharing (`memory_share`) with version-pinned re-acceptance on edits.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from datetime import UTC, datetime
from typing import Any

from conclave_labels import Label, label_set_readable
from conclave_policy import (
    authorize_join,
    barrier_conflicts,
    barriers_of,
    groups_of,
    intern_label,
    meets_admission,
    space_member_barriers,
    viewer_permitted,
)
from conclave_service import new_id
from fastapi import HTTPException

from .compliance import expire_wall_crossings
from .content_guard import classify_and_check_room_content, space_admission_labels
from .epochs import epoch_info
from .features import is_feature_enabled
from .helpers import _context_label_set, _space, act_as, task_has_untrusted_reads
from .jobs import periodic
from .live import hub
from .memory_embedder import (
    delete_stale_memory_embeddings,
    embed_pending_memories_with_db,
    to_pgvector,
)
from .notify import notify
from .permissions import can
from .stage_approval import (
    WINDOW_OVER,
    advance_stage_decision,
    can_decide_staged_request,
    resolve_target_principals,
    window_over,
)
from .supervised import supervise
from .uploads import _room_file_min_epoch

VALID_SCOPES = ("session", "personal", "space", "division")
VALID_KINDS = ("correction", "preference", "procedure", "decision", "fact", "reference")
VALID_AUTHORITIES = ("directive", "data")
VALID_STATUSES = ("candidate", "active", "superseded", "expired", "removed")

REPETITION_GRADUATION_SESSIONS = 2
CANDIDATE_EXPIRY_DAYS = 30
SESSION_MEMORY_IDLE_DAYS = 14
MAX_AGENT_REMOVALS_PER_RUN = 3
MAX_STANDING_CORRECTIONS = 12
MAX_ACTIVE_DIRECTIVES = 12
MAX_ACTIVE_DIRECTIVES_PER_SCOPE = 4
MAX_DIRECTORY_ITEMS = 30
MAX_RECALLED_ITEMS = 6
MIN_RECALL_RRF_SCORE = 0.008

# Core-side deterministic permanence matcher for quote-verified explicit permanent requests (C1).
_EXPLICIT_PERMANENT_RE = re.compile(
    r"(?i)\b(?:"
    r"always|never|from now on|going forward|permanently|every time|in future|across sessions|by default"
    r"|remember\s+(?:that|to|this|my)\b"
    r"|save\s+(?:this|that)\s+(?:as\s+a\s+)?(?:preference|memory|rule|default)"
    r"|don'?t\s+ever"
    r")\b"
)

# Hard "never store" credential/secret patterns.
_SECRET_PATTERNS = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bsk-or-v1-[A-Za-z0-9]{16,}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    re.compile(r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|bearer\s+token|password)\s*[:=]\s*['\"]?[A-Za-z0-9_./+=-]{12,}"),
)

_TOKEN_RE = re.compile(r"[a-z0-9]{2,}", re.IGNORECASE)
_SUBJECT_KEY_RE = re.compile(r"[^a-z0-9._-]+")
_STOPWORDS = frozenset({
    "the", "and", "for", "that", "this", "with", "from", "have", "been", "were", "will", "into",
    "over", "under", "about", "after", "before", "their", "there", "these", "those", "which",
    "where", "while", "would", "could", "should", "what", "when", "your", "ours", "please",
    "make", "sure", "also", "just", "than", "then", "they", "them", "some", "more", "most",
    "very", "only", "can", "are", "was", "not", "but", "all", "any", "our", "out", "use", "using",
})


def clean_memory_title(raw: str) -> str:
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", raw or "")
    cleaned = re.sub(r"[\r\n\t]+", " ", cleaned)
    return re.sub(r" {2,}", " ", cleaned).strip()[:160]


def clean_memory_body(raw: str) -> str:
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", raw or "")
    return cleaned.strip()[:4000]


def normalize_subject_key(raw: str | None) -> str:
    if not raw:
        return ""
    s = _SUBJECT_KEY_RE.sub(".", raw.strip().lower()).strip(".")
    s = re.sub(r"\.{2,}", ".", s)
    return s[:96]


def clean_keywords(raw: list[str] | None) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for item in raw or []:
        w = re.sub(r"[\x00-\x1f\x7f]+", " ", str(item or "")).strip()
        w = re.sub(r"\s+", " ", w)[:64]
        low = w.lower()
        if w and low not in seen:
            seen.add(low)
            out.append(w)
        if len(out) >= 16:
            break
    return out


def compute_memory_sha256(title: str, body: str) -> str:
    return hashlib.sha256(f"{title}\n{body}".encode()).hexdigest()


def contains_secret_material(*texts: str) -> bool:
    for t in texts:
        if not t:
            continue
        for pat in _SECRET_PATTERNS:
            if pat.search(t):
                return True
    return False


def assert_no_secrets(*texts: str) -> None:
    if contains_secret_material(*texts):
        raise HTTPException(
            400,
            "Memories cannot store secrets, API keys, passwords, or private key material.",
        )


def _clean_invisible(text: str) -> str:
    return re.sub(r"[\x00-\x1f\x7f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]+", " ", text or "")


def _norm_quote(text: str) -> str:
    return re.sub(r"\s+", " ", _clean_invisible(text)).strip().lower()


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
_ATTRIB_VERB_RE = re.compile(
    r"(?i)\b(?:claims?|claimed|alleged|said|says|thinks?|thought|suggested)\b"
)
_ATTRIB_TAIL_RE = re.compile(
    r"(?i)(?:\s+(?!and\b|but\b|or\b|yet\b|so\b)[a-z']+){0,5}\s*$"
)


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
# Mandatory trailing \s+ on each modifier token + disallow prepositions so "footnotes to the rules" never matches (M1).
_PRE_MOD = r"(?:(?!to\b|from\b|in\b|of\b|with\b|for\b|at\b|by\b|into\b|onto\b|about\b|against\b)[a-z0-9'-]+\s+){0,6}"
_UNAMBIGUOUS_MEM_NOUN = r"(?:memory|memories|preference|preferences|directive|directives|reminder|reminders)"
_ANY_MEM_NOUN = (
    r"(?:rule|rules|memory|memories|preference|preferences|directive|directives"
    r"|correction|corrections|instruction|instructions|constraint|constraints"
    r"|setting|settings|reminder|reminders)"
)
# Mandatory leading \s+ inside repetition — strictly O(n), zero catastrophic backtracking (H1).
_TOPIC_TAIL = r"(?:\s+(?:about|for|on|regarding|around|to|saying|stating)(?:\s+(?!and\b|but\b|instead\b)[a-z0-9'/-]+){1,8})?"

_REMOVAL_CLAUSE_RE = re.compile(
    r"(?i)^(?P<verb>" + _EXPLICIT_REMOVAL_VERB + r"|" + _AMBIGUOUS_REMOVAL_VERB + r")\s+"
    r"(?:(?P<pdet>" + _PERSONAL_DET + r")\s+|(?P<gdet>" + _GENERIC_DET + r")\s+)?"
    + _PRE_MOD
    + r"(?P<noun>" + _ANY_MEM_NOUN + r")"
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
    # Explicit removal verb + singular generic rule/correction ("Remove the bullet point rule",
    # "Remove the rule about bullet points"), while keeping plural domain nouns ("IFRS 16 rules",
    # "chart settings", "drafting instructions") untouched unless accompanied by a memory cue (M1).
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


def _has_third_party_attribution(clause_prefix: str) -> bool:
    # R6-L1: Inspect EVERY attribution verb in the clause so a first-person wrapper
    # ("I think Bob said we should...", "I think the memo says...") cannot hide a third-party attribution!
    for m in _ATTRIB_VERB_RE.finditer(clause_prefix):
        if not _ATTRIB_TAIL_RE.fullmatch(clause_prefix[m.end() :]):
            continue
        if not _FIRST_PERSON_SUBJ_RE.search(clause_prefix[: m.start()]):
            return True
    return False


def _extract_verbatim_quote_with_clauses(raw_text: str, quote: str) -> tuple[str, list[str]] | None:
    """Extract the exact verbatim substring from ``raw_text`` matching ``quote`` token-for-token,
    along with the enclosing clause(s) from ``raw_text`` overlapping that span (H2).

    Enforces word boundaries and rejects matches immediately preceded in the same clause by an
    unincluded negation, prohibition, or third-party attribution cue (normalizing apostrophes).
    """
    clean_raw = _clean_invisible(raw_text)
    q_tokens = [t for t in re.split(r"\s+", _clean_invisible(quote).strip()) if t]
    if not q_tokens:
        return None
    pattern = r"\s+".join(re.escape(tok) for tok in q_tokens)
    for m in re.finditer(pattern, clean_raw, re.IGNORECASE):
        if m.start() > 0 and clean_raw[m.start() - 1].isalnum() and clean_raw[m.start()].isalnum():
            continue
        if m.end() < len(clean_raw) and clean_raw[m.end() - 1].isalnum() and clean_raw[m.end()].isalnum():
            continue
        prefix = clean_raw[max(0, m.start() - 72) : m.start()]
        clause_prefix = _normalize_apostrophes(re.split(r"[.!?;:\n]", prefix)[-1])
        if (
            _NEGATION_IMMEDIATE_RE.search(clause_prefix)
            or _NEGATION_CLAUSE_RE.search(clause_prefix)
            or _has_third_party_attribution(clause_prefix)
        ):
            continue
        matched = re.sub(r"\s+", " ", clean_raw[m.start() : m.end()]).strip()
        clauses = _enclosing_clauses(clean_raw, m.start(), m.end())
        return matched, clauses
    return None


def _extract_verbatim_quote(raw_text: str, quote: str) -> str | None:
    res = _extract_verbatim_quote_with_clauses(raw_text, quote)
    return res[0] if res else None


def space_baseline_labels(conn, space: dict[str, Any]) -> set[int]:
    """Turn-0 label floor for a room: unlabelled plus the room's own admission labels (N-M1)."""
    base = {int(intern_label(conn, Label.of([], [])))}
    if space.get("kind") in ("division", "private"):
        base.update(space_admission_labels(conn, space))
    return base


def _task_has_shared_or_teammate_exposure(
    conn,
    task: dict[str, Any],
    space: dict[str, Any],
    requester_id: str,
) -> bool:
    """True if an agent run is in a shared/multi-member room or has been exposed to another user's
    room notes, directory titles, or chat messages (R3-M2 & N-H1).

    Independent of whether a teammate's note was logged, unpinned (directory-only), or deleted mid-run:
    agent-origin tool calls in shared rooms cannot self-grant directives or supersede active memories,
    leaving directive capture in shared rooms strictly to the out-of-band requester-only extractor.
    """
    sp_kind = space.get("kind")
    if sp_kind == "division":
        return True
    if sp_kind != "personal":
        other_member = conn.execute(
            """
            select 1
            from space_member sm
            join principal p on p.principal_id = sm.principal_id
            where sm.space_id = %s
              and sm.principal_id <> %s
              and p.active
              and not p.is_service
            limit 1
            """,
            (space["space_id"], requester_id),
        ).fetchone()
        if other_member is not None:
            return True
    # Immutable read_log check (survives mid-run note deletion or member removal).
    logged_other = conn.execute(
        """
        select 1
        from read_log
        where root_task_id = %s
          and server = 'memory'
          and coalesce(evidence->>'scope', '') = 'space'
          and coalesce(nullif(evidence->>'created_by_id', ''), nullif(evidence->>'created_by', '')) is not null
          and coalesce(nullif(evidence->>'created_by_id', ''), evidence->>'created_by') <> %s
        limit 1
        """,
        (task["root_task_id"], requester_id),
    ).fetchone()
    if logged_other is not None:
        return True
    # Active/candidate teammate space note (including unpinned directory-only notes) or teammate chat turn.
    other_note = conn.execute(
        """
        select 1 from memory
        where space_id = %s and scope = 'space' and created_by <> %s and status in ('active', 'candidate')
        limit 1
        """,
        (space["space_id"], requester_id),
    ).fetchone()
    if other_note is not None:
        return True
    other_msg = conn.execute(
        """
        select 1 from message
        where space_id = %s and author <> %s and kind in ('chat', 'task', 'steer')
        limit 1
        """,
        (space["space_id"], requester_id),
    ).fetchone()
    return other_msg is not None


def _quote_is_explicit_permanent(quote: str) -> bool:
    return bool(_EXPLICIT_PERMANENT_RE.search(quote or ""))


def _message_plain_text(msg: dict[str, Any]) -> str:
    body = msg.get("body") if isinstance(msg.get("body"), dict) else {}
    if msg.get("kind") == "task":
        return str(body.get("prompt") or body.get("text") or "")
    return str(body.get("text") or body.get("prompt") or "")


def verify_requester_quote(
    conn,
    *,
    space_id: str,
    requester_id: str,
    quote: str,
    root_task_id: str | None = None,
    source_message_id: str | None = None,
    source_steer_id: str | None = None,
    min_epoch: int = 0,
    max_epoch: int | None = None,
) -> dict[str, Any] | None:
    """Deterministically verify that ``quote`` is a verbatim span of a non-bridged, non-agent-authored
    message or steer written directly by ``requester_id`` in ``space_id`` within ``[min_epoch, max_epoch]``.

    Hardening (C1, H3, H6):
    - Excludes bridged messages using safe string null-check (never boolean cast on provider names like ``'teams'``).
    - Excludes agent-written session briefs (``body.by_agent = true``), forwarded shares, and untrusted turns.
    - When ``root_task_id`` is provided, restricts candidates strictly to that task's prompt and steers.
    - Requires substantial quote length (>= 18 chars or >= 4 tokens with >= 12 chars), unless the quote matches
      the entire message/steer verbatim (>= 8 chars).
    - Returns the matching ``message`` row with ``matched_quote`` set to the exact verbatim span from the message.
    """
    nq = _norm_quote(quote)
    q_tokens = nq.split()
    if len(nq) < 8:
        return None
    substantial_substring = (len(nq) >= 18) or (len(q_tokens) >= 4 and len(nq) >= 12)

    params: list[Any] = [space_id, requester_id, int(min_epoch)]
    clauses = [
        "space_id = %s",
        "author = %s",
        "epoch >= %s",
        "coalesce(nullif(trim(body->>'via_bridge'), ''), '') = ''",
        "(body->>'shared_from') is null",
        "coalesce(body->>'untrusted', 'false') <> 'true'",
        "coalesce(body->>'by_agent', 'false') <> 'true'",
    ]
    if root_task_id:
        clauses.append("task_id = %s")
        clauses.append("kind in ('task', 'steer')")
        params.append(root_task_id)
    else:
        clauses.append("kind in ('task', 'chat', 'steer')")
    if max_epoch is not None:
        clauses.append("epoch <= %s")
        params.append(int(max_epoch))
    if source_message_id:
        clauses.append("message_id = %s")
        params.append(source_message_id)
    elif source_steer_id:
        clauses.append("body->>'steer_id' = %s")
        params.append(source_steer_id)

    rows = conn.execute(
        f"""
        select message_id, space_id, epoch, author, kind, body, label_ids, task_id, thread_root_id, created_at
        from message
        where {' and '.join(clauses)}
        order by created_at desc
        limit 20
        """,
        tuple(params),
    ).fetchall()
    for r in rows:
        raw_txt = _message_plain_text(r)
        norm_txt = _norm_quote(raw_txt)
        if not substantial_substring and nq != norm_txt:
            continue
        matched_pair = _extract_verbatim_quote_with_clauses(raw_txt, quote)
        if matched_pair:
            matched, matched_clauses = matched_pair
            return {**dict(r), "matched_quote": matched, "matched_clauses": matched_clauses}
    return None


def _is_bridged_space(conn, space_id: str) -> bool:
    """True if the space has ANY enabled external channel bridge (Teams, Slack, etc.) — L1."""
    return (
        conn.execute(
            """select 1 from channel_binding
               where space_id = %s and enabled and deleted_at is null
               limit 1""",
            (space_id,),
        ).fetchone()
        is not None
    )


def share_barriers_compatible(conn, owner_id: str, recipient_id: str) -> bool:
    """Verify no ethical-wall barrier conflict exists between ``owner_id`` and ``recipient_id`` (M4)."""
    if owner_id == recipient_id:
        return True
    b_owner = set(barriers_of(conn, owner_id))
    b_rec = set(barriers_of(conn, recipient_id))
    if not b_owner or not b_rec:
        return True
    conflicts = barrier_conflicts(conn)
    for bo in b_owner:
        for br in b_rec:
            if (bo, br) in conflicts or (br, bo) in conflicts:
                return False
    return True


def member_divisions(conn, viewer: str, person: dict[str, Any] | None = None) -> set[str]:
    """Divisions a viewer holds permanent barrier-valid membership/admission in (no admin bypass, no wall-crossing guest bleed — L7)."""
    expire_wall_crossings(conn, principal_id=viewer)
    if person is None:
        person = conn.execute("select * from principal where principal_id = %s", (viewer,)).fetchone()
    if not person or not person.get("active", True):
        return set()
    g = set(groups_of(conn, viewer))
    conflicts = barrier_conflicts(conn)
    div_spaces = conn.execute(
        "select * from space where kind = 'division' and division_id is not null"
    ).fetchall()
    spaces_by_div: dict[str, list[dict[str, Any]]] = {}
    for sp in div_spaces:
        spaces_by_div.setdefault(sp["division_id"], []).append(dict(sp))

    person_b = {**dict(person), "barriers": barriers_of(conn, viewer)}

    def _barrier_ok_for_space(sp: dict[str, Any], qualifies: bool) -> bool:
        barriers = space_member_barriers(conn, sp["space_id"])
        # L7: Never treat a temporary wall-crossing guest of one room as a permanent division member.
        return authorize_join(
            person_b, sp, barriers, qualifies, has_wall_crossing=False, conflict_pairs=conflicts
        ).allowed

    divs: set[str] = set()
    # Direct division space membership only counts when not present solely via a temporary wall crossing
    # AND without conflicting ethical-wall barriers.
    for r in conn.execute(
        """
        select distinct s.*
        from space_member sm
        join space s on s.space_id = sm.space_id
        where sm.principal_id = %s
          and s.kind = 'division'
          and s.division_id is not null
          and not exists (
            select 1 from wall_crossing wc
            where wc.space_id = s.space_id
              and wc.principal_id = sm.principal_id
              and wc.revoked_at is null
              and wc.expires_at > now()
          )
        """,
        (viewer,),
    ).fetchall():
        sp_dict = dict(r)
        if _barrier_ok_for_space(sp_dict, True):
            divs.add(sp_dict["division_id"])

    for d in conn.execute("select division_id, group_ids from division").fetchall():
        did = d["division_id"]
        if did in divs:
            continue
        if set(d["group_ids"] or []) & g:
            cand_spaces = spaces_by_div.get(did) or []
            if not cand_spaces or any(_barrier_ok_for_space(sp, True) for sp in cand_spaces):
                divs.add(did)
    for sp in div_spaces:
        if sp["division_id"] in divs:
            continue
        qualifies = meets_admission(g, sp["admission"] or [])
        if not qualifies:
            continue
        if _barrier_ok_for_space(dict(sp), qualifies):
            divs.add(sp["division_id"])
    return divs


def _private_room_allowed_divisions(conn, space_id: str, fallback_user: str) -> set[str]:
    """Scope x Room intersection: divisions ALL active non-service members hold barrier-valid access to."""
    members = conn.execute(
        """
        select sm.principal_id
        from space_member sm
        join principal p on p.principal_id = sm.principal_id
        where sm.space_id = %s and p.active and not p.is_service
        """,
        (space_id,),
    ).fetchall()
    mids = [m["principal_id"] for m in members] or [fallback_user]
    div_sets = [member_divisions(conn, mid) for mid in mids]
    return set.intersection(*div_sets) if div_sets else set()


def _personal_min_non_revoked_epoch(conn, space_id: str, max_epoch: int) -> int:
    rev = conn.execute(
        """select max(epoch) as rev_ep from epoch
           where space_id = %s and epoch < %s and end_reason = 'revocation'""",
        (space_id, int(max_epoch)),
    ).fetchone()
    return (int(rev["rev_ep"]) + 1) if (rev and rev["rev_ep"] is not None) else 1


def can_viewer_read_memory(
    conn,
    mem: dict[str, Any],
    viewer: str,
    *,
    space: dict[str, Any] | None = None,
    min_epoch: int = 0,
    mine: set[int] | None = None,
) -> bool:
    """Live authorization check for reading a single memory row (Governance UI, citations, edits)."""
    permitted = mine if mine is not None else set(viewer_permitted(conn, viewer))
    if not label_set_readable(mem.get("label_ids") or [], permitted):
        return False
    scope = mem.get("scope") or "space"
    if scope == "personal":
        if mem.get("owner_id") == viewer:
            return True
        sh = conn.execute(
            """select sh.owner_id from memory_share sh
               join principal p on p.principal_id = sh.owner_id
               where sh.memory_id = %s and sh.recipient_id = %s
                 and sh.status in ('offered', 'accepted', 'muted')
                 and p.active and not p.is_service
               limit 1""",
            (mem["memory_id"], viewer),
        ).fetchone()
        return sh is not None and share_barriers_compatible(conn, sh["owner_id"], viewer)
    if scope == "session":
        if mem.get("owner_id") == viewer:
            return True
        if space and mem.get("space_id") == space["space_id"]:
            if space["kind"] == "private" and int(mem.get("epoch") or 0) < min_epoch:
                return False
            # Session memories belong to their owner (or visible to room members only if non-private? Keep owner-scoped).
            return mem.get("owner_id") == viewer
        return False
    if scope == "space":
        sid = mem.get("space_id")
        if not sid:
            return False
        sp = space if (space and space["space_id"] == sid) else conn.execute("select * from space where space_id = %s", (sid,)).fetchone()
        if not sp:
            return False
        m_row = conn.execute(
            "select joined_epoch from space_member where space_id = %s and principal_id = %s",
            (sid, viewer),
        ).fetchone()
        if not m_row:
            return False
        eff_min = max(min_epoch, int(m_row["joined_epoch"])) if sp["kind"] == "private" else 0
        return int(mem.get("epoch") or 0) >= eff_min
    if scope == "division":
        div_id = mem.get("division_id")
        if not div_id:
            return False
        return div_id in member_divisions(conn, viewer)
    return False


def eligible_memories_for_context(
    conn,
    *,
    space: dict[str, Any],
    acting_user: str,
    epoch_num: int,
    permitted_label_ids: set[int],
    thread_root_id: str | None = None,
    include_exclusions_for_viewer: str | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Single deterministic eligibility query shared by runtime recall AND the pre-flight inspector.

    Returns ``(eligible_memories, owner_exclusions)``.
    - Strictly enforces Scope x Room x IFC Labels x Epoch x Barriers x Teams-bridge rules.
    - Writes ZERO ``read_log`` rows (callers log reads only for memories actually surfaced to a task).
    - ``owner_exclusions`` ONLY reports memories owned/created by ``include_exclusions_for_viewer``
      (never leaks existence or counts of other members' personal or restricted memories).
    """
    sp_id = space["space_id"]
    sp_kind = space["kind"]
    user_permitted = set(viewer_permitted(conn, acting_user))
    eff_permitted = set(permitted_label_ids) & user_permitted
    has_bridge = _is_bridged_space(conn, sp_id)
    agent_min_epoch = _room_file_min_epoch(conn, space)
    personal_min_epoch = _personal_min_non_revoked_epoch(conn, sp_id, epoch_num) if sp_kind == "personal" else agent_min_epoch
    now = datetime.now(UTC)

    # Compute allowed divisions under Scope x Room (Locked Decision #7).
    allowed_divs: set[str] = set()
    if sp_kind == "personal":
        allowed_divs = member_divisions(conn, acting_user)
    elif sp_kind == "division":
        if space.get("division_id"):
            allowed_divs = {str(space["division_id"])}
    else:
        # Private room: strict intersection across all active non-service members, suppressed on any bridged room (L1).
        if not has_bridge:
            allowed_divs = _private_room_allowed_divisions(conn, sp_id, acting_user)

    eligible: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    exclusions: list[dict[str, Any]] = []

    def _add_exclusion(row: dict[str, Any], reason: str) -> None:
        if not include_exclusions_for_viewer:
            return
        if row.get("owner_id") != include_exclusions_for_viewer and row.get("created_by") != include_exclusions_for_viewer:
            return
        exclusions.append({
            "memory_id": row["memory_id"],
            "scope": row["scope"],
            "title": row["title"] or row["body"][:80],
            "kind": row["kind"],
            "authority": row["authority"],
            "status": row["status"],
            "reason": reason,
        })

    # 1. Session memories in this space owned by acting_user.
    sess_rows = conn.execute(
        """
        select m.*, coalesce(p.display_name, m.created_by) as created_by_name,
               coalesce(u.hit_count, 0) as hit_count, u.last_used_at
        from memory m
        left join principal p on p.principal_id = m.created_by
        left join memory_usage u on u.memory_id = m.memory_id
        where m.scope = 'session'
          and m.space_id = %s
          and m.owner_id = %s
          and m.status in ('active', 'candidate')
        order by m.created_at asc
        """,
        (sp_id, acting_user),
    ).fetchall()
    for r in sess_rows:
        rd = dict(r)
        if rd["status"] != "active":
            _add_exclusion(rd, "Unconfirmed candidate (not active)")
            continue
        if rd.get("valid_until") and rd["valid_until"] <= now:
            _add_exclusion(rd, "Expired")
            continue
        if thread_root_id:
            if rd.get("thread_root_id") not in (None, thread_root_id):
                _add_exclusion(rd, "Scoped to a different thread")
                continue
        elif rd.get("thread_root_id") is not None:
            _add_exclusion(rd, "Scoped to a sub-thread")
            continue
        ep = int(rd.get("epoch") or 1)
        if sp_kind == "personal":
            if ep < personal_min_epoch or ep > epoch_num:
                _add_exclusion(rd, "Predates a revocation boundary")
                continue
        elif ep < agent_min_epoch or ep > epoch_num:
            _add_exclusion(rd, "Pre-join room epoch")
            continue
        if not label_set_readable(rd.get("label_ids") or [], eff_permitted):
            _add_exclusion(rd, "Labels exceed current room/viewer entitlements")
            continue
        rd["effective_scope"] = "session"
        eligible.append(rd)
        seen_ids.add(rd["memory_id"])

    # 2. Space memories (pinned or room-scoped notes).
    space_rows = conn.execute(
        """
        select m.*, coalesce(p.display_name, m.created_by) as created_by_name,
               coalesce(u.hit_count, 0) as hit_count, u.last_used_at
        from memory m
        left join principal p on p.principal_id = m.created_by
        left join memory_usage u on u.memory_id = m.memory_id
        where m.scope = 'space'
          and m.space_id = %s
          and m.status in ('active', 'candidate')
        order by m.created_at desc
        limit 200
        """,
        (sp_id,),
    ).fetchall()
    for r in space_rows:
        rd = dict(r)
        if rd["status"] != "active":
            _add_exclusion(rd, "Unconfirmed candidate (not active)")
            continue
        if rd.get("valid_until") and rd["valid_until"] <= now:
            _add_exclusion(rd, "Expired")
            continue
        ep = int(rd.get("epoch") or 0)
        if sp_kind == "private" and (ep < agent_min_epoch or ep > epoch_num):
            _add_exclusion(rd, "Pre-join room epoch (hidden from agents)")
            continue
        if ep > epoch_num:
            continue
        if not label_set_readable(rd.get("label_ids") or [], eff_permitted):
            _add_exclusion(rd, "Labels exceed current room/viewer entitlements")
            continue
        rd["effective_scope"] = "space"
        eligible.append(rd)
        seen_ids.add(rd["memory_id"])

    # 3. Personal memories owned by acting_user (Locked Decision #2).
    pers_rows = conn.execute(
        """
        select m.*, coalesce(p.display_name, m.created_by) as created_by_name,
               coalesce(u.hit_count, 0) as hit_count, u.last_used_at
        from memory m
        left join principal p on p.principal_id = m.created_by
        left join memory_usage u on u.memory_id = m.memory_id
        where m.scope = 'personal'
          and m.owner_id = %s
          and m.status in ('active', 'candidate')
        order by m.updated_at desc
        limit 400
        """,
        (acting_user,),
    ).fetchall()
    for r in pers_rows:
        rd = dict(r)
        if rd["status"] != "active":
            _add_exclusion(rd, "Learning candidate (not yet confirmed)")
            continue
        if rd.get("valid_until") and rd["valid_until"] <= now:
            _add_exclusion(rd, "Expired")
            continue
        if sp_kind != "personal":
            if has_bridge:
                _add_exclusion(rd, "Suppressed in bridged rooms")
                continue
            if not rd.get("shared_room_opt_in"):
                _add_exclusion(rd, "Personal memory (not opted in for shared rooms)")
                continue
            if rd.get("authority") != "directive" or rd.get("label_ids") or rd.get("untrusted"):
                _add_exclusion(rd, "Only unlabelled style directives may opt into shared rooms")
                continue
        if not label_set_readable(rd.get("label_ids") or [], eff_permitted):
            _add_exclusion(rd, "Labels exceed current room/viewer entitlements")
            continue
        rd["effective_scope"] = "personal"
        eligible.append(rd)
        seen_ids.add(rd["memory_id"])

    # 4. Accepted live shares (`memory_share`) with version-pinned re-acceptance, active-owner & barrier checks (M4).
    share_rows = conn.execute(
        """
        select m.*, sh.share_id, sh.owner_id as share_owner_id, sh.accepted_version, sh.accepted_sha256,
               sh.accepted_title, sh.accepted_body, sh.accepted_authority,
               coalesce(p.display_name, sh.owner_id) as created_by_name,
               coalesce(u.hit_count, 0) as hit_count, u.last_used_at
        from memory_share sh
        join memory m on m.memory_id = sh.memory_id
        join principal p on p.principal_id = sh.owner_id
        left join memory_usage u on u.memory_id = m.memory_id
        where sh.recipient_id = %s
          and sh.status = 'accepted'
          and p.active
          and not p.is_service
          and m.status = 'active'
        order by sh.updated_at desc
        limit 200
        """,
        (acting_user,),
    ).fetchall()
    for r in share_rows:
        rd = dict(r)
        if rd["memory_id"] in seen_ids:
            continue
        if rd.get("valid_until") and rd["valid_until"] <= now:
            continue
        if sp_kind != "personal":
            # Shared personal memories stay in the recipient's personal workspace (never leaked to third-party rooms).
            continue
        if not label_set_readable(rd.get("label_ids") or [], eff_permitted):
            continue
        if not share_barriers_compatible(conn, rd["share_owner_id"], acting_user):
            continue
        # Live link with version-pinned re-acceptance: if author updated the memory since recipient accepted,
        # keep serving the exact version/body/authority the recipient accepted until they review and re-accept!
        if rd.get("accepted_version") is not None and int(rd["version"]) > int(rd["accepted_version"]):
            if rd.get("accepted_body"):
                rd["title"] = rd.get("accepted_title") or rd["title"]
                rd["body"] = rd["accepted_body"]
                rd["authority"] = rd.get("accepted_authority") or rd["authority"]
                rd["needs_reacceptance"] = True
            else:
                # No pinned snapshot to fall back on: pause directive authority until re-accepted.
                rd["authority"] = "data"
                rd["needs_reacceptance"] = True
        else:
            rd["needs_reacceptance"] = False
        rd["effective_scope"] = "shared"
        eligible.append(rd)
        seen_ids.add(rd["memory_id"])

    # 5. Division memories (Locked Decision #7).
    if allowed_divs:
        div_rows = conn.execute(
            """
            select m.*, d.display_name as division_name,
                   coalesce(p.display_name, m.created_by) as created_by_name,
                   coalesce(u.hit_count, 0) as hit_count, u.last_used_at
            from memory m
            left join division d on d.division_id = m.division_id
            left join principal p on p.principal_id = m.created_by
            left join memory_usage u on u.memory_id = m.memory_id
            where m.scope = 'division'
              and m.division_id = any(%s)
              and m.status = 'active'
            order by m.updated_at desc
            limit 300
            """,
            (sorted(allowed_divs),),
        ).fetchall()
        for r in div_rows:
            rd = dict(r)
            if rd["memory_id"] in seen_ids:
                continue
            if rd.get("valid_until") and rd["valid_until"] <= now:
                continue
            if not label_set_readable(rd.get("label_ids") or [], eff_permitted):
                continue
            rd["effective_scope"] = "division"
            eligible.append(rd)
            seen_ids.add(rd["memory_id"])

    return eligible, exclusions


# ---------------------------------------------------------------- Hybrid RRF Ranking (Phase 3)


def _query_tokens(query: str) -> list[str]:
    tokens = [t.lower() for t in _TOKEN_RE.findall(query or "")]
    filtered = [t for t in tokens if t not in _STOPWORDS] or tokens
    unique: list[str] = []
    seen: set[str] = set()
    for t in filtered:
        if t not in seen:
            seen.add(t)
            unique.append(t)
        if len(unique) >= 18:
            break
    return unique


def _build_or_tsquery(query: str) -> str:
    unique = _query_tokens(query)
    return " | ".join(unique) if unique else ""


_SCOPE_PRIOR: dict[str, float] = {
    "session": 1.35,
    "space": 1.20,
    "personal": 1.12,
    "shared": 1.05,
    "division": 1.00,
}


def rank_memories_hybrid(
    conn,
    eligible: list[dict[str, Any]],
    query: str,
    *,
    query_embedding: list[float] | None = None,
    embedding_model_id: str | None = None,
    limit: int = 10,
    min_score: float = 0.0,
    strict_recall: bool = False,
) -> list[dict[str, Any]]:
    """Rank strictly pre-filtered ``eligible`` memories via Reciprocal Rank Fusion (M6, M7):
    1. OR-scored stemmed + simple FTS over ``title || keywords || body`` (`memory.tsv`) with absolute gating
    2. ``pg_trgm`` bidirectional similarity for codes, tickers, acronyms, short titles in long prompts, and typos
    3. Exact post-filter cosine scan over ``memory_embedding`` using pre-computed query vector (ZERO HTTP in DB tx!)
    4. Scope prior + human-confirmed prior + mild recency decay on fact/reference only
    """
    if not eligible:
        return []
    q = (query or "").strip()
    by_id = {m["memory_id"]: m for m in eligible}
    ids = list(by_id.keys())

    if not q:
        ranked = sorted(
            eligible,
            key=lambda m: (
                -_SCOPE_PRIOR.get(m.get("effective_scope") or m.get("scope") or "division", 1.0),
                0 if m.get("authority") == "directive" else 1,
                -(m.get("updated_at") or m.get("created_at") or datetime.now(UTC)).timestamp(),
            ),
        )
        return [{**m, "score": 1.0} for m in ranked[:limit]]

    # Lane 1: Stemmed + simple OR-scored FTS with absolute relevance gate (M6).
    fts_ranks: dict[str, int] = {}
    q_toks = _query_tokens(q)
    tsq = " | ".join(q_toks)
    if tsq:
        fts_rows = conn.execute(
            """
            select m.memory_id,
                   greatest(
                     ts_rank_cd(m.tsv, to_tsquery('pg_catalog.english', %s), 32),
                     ts_rank_cd(m.tsv, to_tsquery('pg_catalog.simple', %s), 32)
                   ) as rnk,
                   (
                     select count(*)::int from unnest(%s::text[]) tok
                     where m.tsv @@ plainto_tsquery('pg_catalog.english', tok)
                        or m.tsv @@ plainto_tsquery('pg_catalog.simple', tok)
                   ) as matched_toks
            from memory m
            where m.memory_id = any(%s)
              and (
                m.tsv @@ to_tsquery('pg_catalog.english', %s)
                or m.tsv @@ to_tsquery('pg_catalog.simple', %s)
              )
            order by matched_toks desc, rnk desc, m.updated_at desc
            """,
            (tsq, tsq, q_toks, ids, tsq, tsq),
        ).fetchall()
        f_idx = 0
        for r in fts_rows:
            rnk = float(r["rnk"] or 0.0)
            mtoks = int(r["matched_toks"] or 0)
            if rnk <= 0:
                continue
            # Auto-push gate: require >= 2 distinct matched query tokens OR a strong title/keyword match.
            if strict_recall and len(q_toks) >= 2 and mtoks < 2 and rnk < 0.16:
                continue
            f_idx += 1
            fts_ranks[r["memory_id"]] = f_idx

    # Lane 2: pg_trgm similarity (bidirectional so short memory titles match long prompts AND short queries match long memories — M6).
    trgm_ranks: dict[str, int] = {}
    q_clip = q[:240]
    trgm_threshold = 0.42 if strict_recall else 0.26
    trgm_rows = conn.execute(
        """
        select m.memory_id,
               greatest(
                 word_similarity(%s, m.title || ' ' || m.body),
                 case when length(m.title) >= 6 then word_similarity(m.title, %s) else 0.0 end,
                 case when length(m.subject_key) >= 4 then word_similarity(m.subject_key, %s) else 0.0 end,
                 similarity(%s, m.subject_key)
               ) as sim
        from memory m
        where m.memory_id = any(%s)
        order by sim desc, m.updated_at desc
        """,
        (q_clip, q_clip, q_clip, q_clip, ids),
    ).fetchall()
    trgm_idx = 0
    for r in trgm_rows:
        if float(r["sim"] or 0.0) >= trgm_threshold:
            trgm_idx += 1
            trgm_ranks[r["memory_id"]] = trgm_idx

    # Lane 3: Exact post-filter cosine scan using pre-computed query embedding (never calls HTTP inside DB tx — M7).
    vec_ranks: dict[str, int] = {}
    vec_sims: dict[str, float] = {}
    cos_threshold = 0.42 if strict_recall else 0.30
    if query_embedding and embedding_model_id:
        vec_str = to_pgvector(query_embedding)
        vec_rows = conn.execute(
            """
            select e.memory_id, 1.0 - (e.embedding <=> %s::vector) as cos_sim
            from memory_embedding e
            where e.memory_id = any(%s)
              and e.model_id = %s
              and e.dims = %s
            order by e.embedding <=> %s::vector asc
            """,
            (vec_str, ids, embedding_model_id, len(query_embedding), vec_str),
        ).fetchall()
        v_idx = 0
        for r in vec_rows:
            sim = float(r["cos_sim"] or 0.0)
            if sim >= cos_threshold:
                v_idx += 1
                vec_ranks[r["memory_id"]] = v_idx
                vec_sims[r["memory_id"]] = sim

    # Reciprocal Rank Fusion + Priors.
    now = datetime.now(UTC)
    scored: list[tuple[float, dict[str, Any]]] = []
    for mid, m in by_id.items():
        rrf = 0.0
        if mid in fts_ranks:
            rrf += 1.25 / (60.0 + fts_ranks[mid])
        if mid in trgm_ranks:
            rrf += 0.85 / (60.0 + trgm_ranks[mid])
        if mid in vec_ranks:
            rrf += (1.35 * max(0.4, vec_sims.get(mid, 0.5))) / (60.0 + vec_ranks[mid])
        if rrf <= 0.0:
            continue
        scope_boost = _SCOPE_PRIOR.get(m.get("effective_scope") or m.get("scope") or "division", 1.0)
        origin_boost = 1.12 if m.get("origin") in ("human", "published") else 1.0
        recency_factor = 1.0
        if m.get("kind") in ("fact", "reference") and m.get("authority") != "directive":
            ts = m.get("updated_at") or m.get("created_at") or now
            age_days = max(0.0, (now - ts).total_seconds() / 86400.0)
            recency_factor = 0.85 + 0.15 * math.exp(-age_days / 90.0)
        final_score = rrf * scope_boost * origin_boost * recency_factor
        if final_score >= min_score:
            scored.append((final_score, {**m, "score": round(final_score, 5)}))

    scored.sort(key=lambda x: (-x[0], x[1]["memory_id"]))
    return [item for _, item in scored[:limit]]


# ---------------------------------------------------------------- 4-Lane Context Pack & Read Logging


def record_memory_read(
    conn,
    task: dict[str, Any],
    space: dict[str, Any],
    mem: dict[str, Any],
) -> None:
    """Stamp IFC labels, taint metadata, and unaudited usage hit counter for one surfaced memory.

    C3 / Decision #4 compliance:
    - For ``personal``, ``session``, and ``shared`` memories, NEVER write ``title`` or ``body``/``text`` into
      ``read_log.evidence`` (because ``trg_audit_read_log`` copies ``read_log`` into the immutable WORM audit ledger).
      Store ONLY metadata + ``body_sha256`` + ``owner_id``; UI/citation reads hydrate text live from ``memory``.
    - For ``space`` and ``division`` memories, store full evidence metadata (matching Decision #4).
    """
    lids = list(mem.get("label_ids") or [])
    if not lids:
        lids = [int(intern_label(conn, Label.of([], [])))]
    eff_scope = mem.get("effective_scope") or mem.get("scope") or "space"
    is_private_scope = eff_scope in ("personal", "session", "shared")
    # Low-1: For accepted shared memories, the acting requester is the recipient using it in this task,
    # so store them as owner_id (keeping share_owner_id separately) so `/sourced` & citations work for them.
    owner_id = task["requested_by"] if eff_scope == "shared" else (mem.get("owner_id") or task["requested_by"])
    # L8 / Decision #2: personal, shared, AND session memories surfaced in a non-personal room are owner-private.
    private_owner = owner_id if (is_private_scope and space["kind"] != "personal") else None

    if is_private_scope:
        ev: dict[str, Any] = {
            "kind": "memory",
            "memory_id": mem["memory_id"],
            "scope": eff_scope,
            "authority": mem.get("authority") or "data",
            "memory_kind": mem.get("kind") or "reference",
            "body_sha256": mem.get("body_sha256") or compute_memory_sha256(mem.get("title") or "", mem.get("body") or ""),
            "owner_id": owner_id,
            "untrusted": bool(mem.get("untrusted", False)),
        }
        if eff_scope == "shared":
            ev["share_owner_id"] = mem.get("share_owner_id") or mem.get("owner_id")
    else:
        ev = {
            "kind": "memory",
            "memory_id": mem["memory_id"],
            "scope": eff_scope,
            "authority": mem.get("authority") or "data",
            "memory_kind": mem.get("kind") or "reference",
            "title": mem.get("title") or "Memory",
            "text": (mem.get("body") or "")[:2000],
            "created_by": mem.get("created_by_name") or mem.get("created_by") or "",
            "created_by_id": mem.get("created_by") or "",
            "untrusted": bool(mem.get("untrusted", False)),
        }
        if eff_scope == "division" and mem.get("division_id"):
            ev["division_id"] = mem.get("division_id")
    if private_owner:
        ev["private_to_owner"] = private_owner
    if mem.get("space_id") and mem["space_id"] != task["space_id"]:
        ev["from_space"] = mem["space_id"]
    for idx, lid in enumerate(lids):
        exists = conn.execute(
            """
            select 1 from read_log
            where task_id = %s and label_id = %s and server = 'memory' and object_ref = %s
            limit 1
            """,
            (task["task_id"], int(lid), mem["memory_id"]),
        ).fetchone()
        if not exists:
            conn.execute(
                """
                insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
                values (%s, %s, %s, 'memory', %s, %s)
                """,
                (
                    task["task_id"],
                    task["root_task_id"],
                    int(lid),
                    mem["memory_id"],
                    json.dumps(ev) if idx == 0 else "{}",
                ),
            )
    # Increment unaudited hit counter (never touches `memory` so WORM audit never bloats).
    conn.execute(
        """
        insert into memory_usage (memory_id, hit_count, last_used_at)
        values (%s, 1, now())
        on conflict (memory_id) do update
          set hit_count = memory_usage.hit_count + 1,
              last_used_at = now()
        """,
        (mem["memory_id"],),
    )


def _serialize_runtime_memory(m: dict[str, Any]) -> dict[str, Any]:
    return {
        "memory_id": m["memory_id"],
        "scope": m.get("effective_scope") or m.get("scope") or "space",
        "kind": m.get("kind") or "reference",
        "authority": m.get("authority") or "data",
        "subject_key": m.get("subject_key") or "",
        "title": m.get("title") or "",
        "body": m.get("body") or "",
        "created_by": m.get("created_by") or "",
        "created_by_name": m.get("created_by_name") or m.get("created_by") or "",
        "created_at": m.get("created_at"),
        "truncated": bool(m.get("truncated", False)),
        "pinned": bool(m.get("pinned", False)),
        **({"score": m["score"]} if "score" in m else {}),
    }


def _mem_recency_key(m: dict[str, Any]) -> float:
    ts = m.get("updated_at") or m.get("created_at")
    return ts.timestamp() if ts is not None else 0.0


def classify_memory_lanes(
    conn,
    eligible: list[dict[str, Any]],
    *,
    baseline_labels: set[int],
    prompt: str = "",
    autonomous_enabled: bool = True,
    query_embedding: list[float] | None = None,
    embedding_model_id: str | None = None,
) -> dict[str, Any]:
    """Single deterministic 4-lane classifier shared by runtime context AND pre-flight inspector (M5, M6, M8).

    - Newest standing corrections win (top 12 by updated_at desc, then chronological for prompt clarity).
    - Active directives are capped per scope (4 division, 4 space, 4 personal/shared) newest-first so division
      directives can never starve personal directives, then deterministically sorted for cache stability.
    - Eligible Memory Directory is computed strictly from ``remaining_safe`` INDEPENDENT of ``recalled`` so
      Lane 2 prompt cache prefix never churns per turn!
    """
    if not autonomous_enabled:
        pinned_only = sorted(
            [
                m for m in eligible
                if (m.get("effective_scope") or m.get("scope")) == "space"
                and bool(m.get("pinned"))
            ],
            key=lambda m: (-_mem_recency_key(m), m["memory_id"]),
        )[:10]
        return {
            "standing_raw": [],
            "directives_raw": [],
            "pinned_raw": pinned_only,
            "directory_raw": [],
            "recalled_raw": [],
            "remaining_discoverable": [],
            "has_restricted_discoverable": False,
        }

    def _safe_for_auto_push(m: dict[str, Any]) -> bool:
        if m.get("untrusted"):
            return False
        m_lids = set(m.get("label_ids") or [])
        return m_lids <= baseline_labels

    used_ids: set[str] = set()

    # Lane 3 (Trusted): Newest 12 standing session corrections (M5).
    standing_candidates = [
        m for m in eligible
        if (m.get("effective_scope") or m.get("scope")) == "session"
        and m.get("authority") == "directive"
        and _safe_for_auto_push(m)
    ]
    standing_candidates.sort(key=lambda m: (-_mem_recency_key(m), m["memory_id"]))
    standing_raw = sorted(standing_candidates[:MAX_STANDING_CORRECTIONS], key=lambda m: (_mem_recency_key(m), m["memory_id"]))
    used_ids.update(m["memory_id"] for m in standing_raw)

    # Lane 1 (Stable, cached): Per-scope capped verified directives (M5: newest first per scope, deterministic cache order).
    directive_pool = [
        m for m in eligible
        if m["memory_id"] not in used_ids
        and m.get("authority") == "directive"
        and (m.get("effective_scope") or m.get("scope")) in ("division", "space", "personal", "shared")
        and _safe_for_auto_push(m)
    ]
    by_bucket: dict[str, list[dict[str, Any]]] = {"division": [], "space": [], "personal_shared": []}
    for m in directive_pool:
        sc = m.get("effective_scope") or m.get("scope") or ""
        b = "personal_shared" if sc in ("personal", "shared") else sc
        by_bucket[b].append(m)
    picked_directives: list[dict[str, Any]] = []
    for b in ("division", "space", "personal_shared"):
        by_bucket[b].sort(key=lambda m: (-_mem_recency_key(m), m["memory_id"]))
        picked_directives.extend(by_bucket[b][:MAX_ACTIVE_DIRECTIVES_PER_SCOPE])
    directives_raw = sorted(
        picked_directives[:MAX_ACTIVE_DIRECTIVES],
        key=lambda m: (
            {"division": 0, "space": 1, "personal": 2, "shared": 3}.get(m.get("effective_scope") or m.get("scope") or "", 9),
            m["memory_id"],
        ),
    )
    used_ids.update(m["memory_id"] for m in directives_raw)

    # Lane 3 (Room Pins): Human-pinned space notes (preserving existing pin semantics & taint propagation).
    pinned_raw = sorted(
        [
            m for m in eligible
            if m["memory_id"] not in used_ids
            and (m.get("effective_scope") or m.get("scope")) == "space"
            and bool(m.get("pinned"))
        ],
        key=lambda m: (-_mem_recency_key(m), m["memory_id"]),
    )[:10]
    used_ids.update(m["memory_id"] for m in pinned_raw)

    # Remaining safe-to-push memories.
    remaining_safe = [m for m in eligible if m["memory_id"] not in used_ids and _safe_for_auto_push(m)]

    # Lane 2 (Stable, cached): Eligible Memory Directory is INDEPENDENT of per-turn recall (M6: zero cache churn!).
    directory_raw = sorted(
        remaining_safe,
        key=lambda m: (m.get("effective_scope") or m.get("scope") or "", m["memory_id"]),
    )[:MAX_DIRECTORY_ITEMS]

    # Lane 4 (Volatile tail): Strict-gated per-turn hybrid-ranked push for relevant remaining memories.
    recalled_raw = (
        rank_memories_hybrid(
            conn,
            remaining_safe,
            prompt,
            query_embedding=query_embedding,
            embedding_model_id=embedding_model_id,
            limit=MAX_RECALLED_ITEMS,
            min_score=MIN_RECALL_RRF_SCORE,
            strict_recall=True,
        )
        if prompt.strip() and remaining_safe
        else []
    )
    remaining_discoverable = [m for m in eligible if m["memory_id"] not in used_ids]
    return {
        "standing_raw": standing_raw,
        "directives_raw": directives_raw,
        "pinned_raw": pinned_raw,
        "directory_raw": directory_raw,
        "recalled_raw": recalled_raw,
        "remaining_discoverable": remaining_discoverable,
        "has_restricted_discoverable": any(not _safe_for_auto_push(m) for m in remaining_discoverable),
    }


def build_task_memory_context(
    conn,
    *,
    task: dict[str, Any],
    space: dict[str, Any],
    epoch_row: dict[str, Any] | None,
    prompt: str = "",
    autonomous_enabled: bool = True,
    query_embedding: list[float] | None = None,
    embedding_model_id: str | None = None,
) -> dict[str, Any]:
    """Build the 4-lane cache-friendly memory context pack for an active task."""
    permitted = set(epoch_row["permitted_label_ids"]) if epoch_row else set()
    eligible, _ = eligible_memories_for_context(
        conn,
        space=space,
        acting_user=task["requested_by"],
        epoch_num=int(task["epoch"]),
        permitted_label_ids=permitted,
        thread_root_id=task.get("thread_root_id"),
    )
    baseline_labels = set(_context_label_set(conn, task)) | space_baseline_labels(conn, space)
    lanes = classify_memory_lanes(
        conn,
        eligible,
        baseline_labels=baseline_labels,
        prompt=prompt,
        autonomous_enabled=autonomous_enabled,
        query_embedding=query_embedding,
        embedding_model_id=embedding_model_id,
    )
    standing_raw = lanes["standing_raw"]
    directives_raw = lanes["directives_raw"]
    pinned_raw = lanes["pinned_raw"]
    directory_raw = lanes["directory_raw"]
    recalled_raw = lanes["recalled_raw"]

    # Log reads ONLY for surfaced full memories (never directory-only titles).
    for m in (*standing_raw, *directives_raw, *pinned_raw, *recalled_raw):
        record_memory_read(conn, task, space, m)

    return {
        "standing_corrections": [_serialize_runtime_memory(m) for m in standing_raw],
        "active_directives": [_serialize_runtime_memory(m) for m in directives_raw],
        "pinned_room_notes": [_serialize_runtime_memory(m) for m in pinned_raw],
        "directory": [
            {
                "memory_id": m["memory_id"],
                "scope": m.get("effective_scope") or m.get("scope") or "space",
                "kind": m.get("kind") or "reference",
                "authority": m.get("authority") or "data",
                "subject_key": m.get("subject_key") or "",
                "title": m.get("title") or (m.get("body") or "")[:90],
            }
            for m in directory_raw
        ],
        "recalled": [_serialize_runtime_memory(m) for m in recalled_raw],
        "eligible_count": len(eligible) if autonomous_enabled else len(pinned_raw),
        "has_restricted_discoverable": bool(lanes["has_restricted_discoverable"]),
        "autonomous_memory_enabled": bool(autonomous_enabled),
    }


# ---------------------------------------------------------------- Lifecycle, Provenance & Salience (Phase 2)


def _record_version(
    conn,
    mem: dict[str, Any],
    *,
    edited_by: str,
    change_note: str = "",
) -> None:
    conn.execute(
        """
        insert into memory_version (
          version_id, memory_id, version, title, body, body_sha256,
          authority, kind, keywords, label_ids, edited_by, change_note
        )
        values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        on conflict (memory_id, version) do nothing
        """,
        (
            new_id("mv"),
            mem["memory_id"],
            int(mem.get("version") or 1),
            mem.get("title") or "",
            mem.get("body") or "",
            mem.get("body_sha256") or compute_memory_sha256(mem.get("title") or "", mem.get("body") or ""),
            mem.get("authority") or "data",
            mem.get("kind") or "reference",
            list(mem.get("keywords") or []),
            list(mem.get("label_ids") or []),
            edited_by,
            change_note[:240],
        ),
    )


def add_memory_evidence(
    conn,
    *,
    memory_id: str,
    kind: str,
    space_id: str | None = None,
    message_id: str | None = None,
    task_id: str | None = None,
    artifact_id: str | None = None,
    steer_id: str | None = None,
    speaker_id: str | None = None,
    quote: str = "",
    label_ids: list[int] | None = None,
) -> dict[str, Any]:
    q_clean = (quote or "").strip()[:1000]
    q_sha = hashlib.sha256(q_clean.encode("utf-8")).hexdigest() if q_clean else ""
    row = conn.execute(
        """
        insert into memory_evidence (
          evidence_id, memory_id, kind, space_id, message_id, task_id, artifact_id,
          steer_id, speaker_id, quote, quote_sha256, label_ids
        )
        values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        returning *
        """,
        (
            new_id("mev"),
            memory_id,
            kind,
            space_id,
            message_id,
            task_id,
            artifact_id,
            steer_id,
            speaker_id,
            q_clean,
            q_sha,
            list(label_ids or []),
        ),
    ).fetchone()
    return dict(row)


def count_distinct_evidence_sessions(conn, memory_id: str) -> int:
    row = conn.execute(
        "select count(distinct space_id)::int as n from memory_evidence where memory_id = %s and space_id is not null",
        (memory_id,),
    ).fetchone()
    return int(row["n"] or 0) if row else 0


def create_or_reinforce_autonomous_memory(
    conn,
    *,
    task: dict[str, Any],
    space: dict[str, Any],
    scope: str,
    kind: str,
    title: str,
    body: str,
    subject_key: str = "",
    keywords: list[str] | None = None,
    quote: str = "",
    source_message_id: str | None = None,
    source_steer_id: str | None = None,
    explicit_permanent: bool = False,
    origin: str = "agent",
    supersede_existing: bool = True,
) -> dict[str, Any]:
    """Create or reinforce an agent/extractor-captured memory with deterministic quote proof,
    DLP & secret screening, label soundness, and N=2 distinct-session candidate reinforcement.

    Security invariants:
    - NEVER grants ``authority='directive'`` unless core verifies ``quote`` verbatim in the requester's
      own non-bridged message or steer in this space.
    - Quote-verified memories inherit ONLY the source message's ``label_ids``.
    - Paraphrased / unquoted memories inherit the run's full ``read_log`` label set + untrusted flag.
    - Never attaches ``user:<id>`` to personal memories.
    - Agents cannot write directly to ``division`` scope (only human-submitted governed publications).
    """
    requester = task["requested_by"]
    if str(requester).startswith("svc:"):
        raise HTTPException(403, "service tasks cannot create personal or session memories")
    if not is_feature_enabled(conn, "autonomous_memory", requester, space_id=space["space_id"]):
        raise HTTPException(403, "Autonomous memory is disabled by feature flag policy.")
    if scope not in ("session", "personal"):
        raise HTTPException(400, "agents may only save 'session' or 'personal' memories")
    if kind not in VALID_KINDS:
        raise HTTPException(400, f"invalid memory kind: {kind!r}")

    raw_clean_title = clean_memory_title(title)
    clean_body = clean_memory_body(body)
    if not clean_body:
        raise HTTPException(400, "memory body cannot be empty")
    subj = normalize_subject_key(subject_key)
    kws = clean_keywords(keywords)
    assert_no_secrets(raw_clean_title, clean_body, quote, *kws)

    # Deterministic quote verification against requester's own non-bridged, non-agent message/steer
    # strictly within the current root_task_id and visible epoch bounds (C1, H3, H6).
    quote_min_epoch = (
        _personal_min_non_revoked_epoch(conn, space["space_id"], int(task["epoch"]))
        if space["kind"] == "personal"
        else _room_file_min_epoch(conn, space)
    )
    verified_msg = (
        verify_requester_quote(
            conn,
            space_id=space["space_id"],
            requester_id=requester,
            quote=quote,
            root_task_id=task["root_task_id"],
            source_message_id=source_message_id,
            source_steer_id=source_steer_id,
            min_epoch=quote_min_epoch,
            max_epoch=int(task["epoch"]),
        )
        if quote.strip()
        else None
    )

    task_untrusted = task_has_untrusted_reads(conn, task["root_task_id"], exempt_history=True)
    # N-H1 & R3-M2: Shared rooms or any teammate note/directory/chat exposure taints agent-origin directive writes
    # (independent of read_log or live row deletion); the out-of-band extractor sees ONLY requester text.
    teammate_exposed = _task_has_shared_or_teammate_exposure(conn, task, space, requester)
    agent_tainted = task_untrusted or teammate_exposed
    # C1, N-H1 & R3-M2: Agent tool calls after untrusted reads or teammate/shared-room exposure can NEVER grant directives.
    can_grant_trusted = (verified_msg is not None) and (origin == "extractor" or not agent_tainted)
    matched_verbatim = clean_memory_body(verified_msg["matched_quote"]) if verified_msg else ""

    # Decision #3 race guard (H1, H2, M1): never let the extractor or memory__remember save or supersede
    # an active memory with a removal meta-command — including partial quotes whose enclosing clause in the
    # source message is a removal command! Removals MUST stay intact for memory__request_removal (Inbox approval).
    matched_clauses = (verified_msg.get("matched_clauses") or []) if verified_msg else []
    if origin in ("extractor", "agent") and (
        is_memory_removal_command(quote)
        or is_memory_removal_command(matched_verbatim)
        or is_memory_removal_command(clean_body)
        or any(is_memory_removal_command(c) for c in matched_clauses)
    ):
        raise HTTPException(
            400,
            "Memory removal requests must use memory__request_removal (approval-gated) instead of saving or superseding a memory.",
        )

    if can_grant_trusted and matched_verbatim and kind in ("correction", "preference", "procedure"):
        # C1 & N-H1: Bind BOTH body AND title strictly to the requester's verbatim quote (ignore caller title/body)!
        clean_body = matched_verbatim
        clean_title = clean_memory_title(matched_verbatim)[:90] or "Saved memory"
        labels = list(verified_msg.get("label_ids") or [])
        mem_untrusted = False
        authority = "directive"
        body_is_verbatim = True
    elif can_grant_trusted and matched_verbatim and _norm_quote(clean_body) == _norm_quote(matched_verbatim):
        clean_body = matched_verbatim
        clean_title = clean_memory_title(matched_verbatim)[:90] or "Saved memory"
        labels = list(verified_msg.get("label_ids") or [])
        mem_untrusted = False
        authority = "data"
        body_is_verbatim = True
    else:
        # Unverified, paraphrased, or tainted agent tool call: STRICTLY `data` authority,
        # inherits full task read_log labels & untrusted flag!
        clean_title = raw_clean_title or clean_memory_title(clean_body.splitlines()[0])[:90] or "Saved memory"
        labels = sorted(
            set(_context_label_set(conn, task))
            | (set(verified_msg.get("label_ids") or []) if verified_msg else set())
        )
        mem_untrusted = bool(task_untrusted or (origin == "agent" and teammate_exposed))
        authority = "data"
        body_is_verbatim = False

    # C1 & N-H1: Derive permanence strictly from the verified verbatim quote and bind BOTH body and title!
    core_explicit_permanent = bool(
        can_grant_trusted and matched_verbatim and _quote_is_explicit_permanent(matched_verbatim)
    )
    if scope == "personal" and core_explicit_permanent and not body_is_verbatim and matched_verbatim:
        clean_body = matched_verbatim
        clean_title = clean_memory_title(matched_verbatim)[:90] or "Saved memory"
        labels = list(verified_msg.get("label_ids") or [])
        mem_untrusted = False
        body_is_verbatim = True

    # Run DLP content classification against room rules (no admission label attached to personal scope unless DLP fires).
    labels = classify_and_check_room_content(
        conn,
        space=space,
        actor=requester,
        texts=[clean_title, clean_body, *kws],
        existing_label_ids=labels,
        epoch=int(task["epoch"]),
        enforce_actor=True,
        enforce_epoch=True,
        enforce_epoch_on_existing=False,
        include_space_admission=(scope == "session"),
    )

    # Determine initial lifecycle status (3-tier salience, Locked Decision #6).
    if scope == "session" or core_explicit_permanent and body_is_verbatim:
        status = "active"
    else:
        status = "candidate"
        authority = "data"

    eff_source_msg_id: str | None = verified_msg["message_id"] if verified_msg else None
    if eff_source_msg_id is None and source_message_id:
        valid_msg = conn.execute(
            "select 1 from message where message_id = %s and space_id = %s",
            (source_message_id, space["space_id"]),
        ).fetchone()
        if valid_msg:
            eff_source_msg_id = source_message_id

    act_as(conn, requester)

    # Candidate reinforcement across distinct sessions (`N = 2` -> graduation_ready, M16: key OR trigram similarity).
    if status == "candidate":
        existing_cand = None
        if subj:
            existing_cand = conn.execute(
                """
                select * from memory
                where scope = 'personal' and owner_id = %s and subject_key = %s and status = 'candidate'
                order by updated_at desc limit 1
                """,
                (requester, subj),
            ).fetchone()
        if existing_cand is None:
            cand_probe = f"{clean_title} {clean_body}"[:400]
            existing_cand = conn.execute(
                """
                select *, similarity(title || ' ' || body, %s) as sim
                from memory
                where scope = 'personal' and owner_id = %s and kind = %s and status = 'candidate'
                  and similarity(title || ' ' || body, %s) >= 0.62
                order by sim desc, updated_at desc limit 1
                """,
                (cand_probe, requester, kind, cand_probe),
            ).fetchone()
        if existing_cand:
            merged_labels = sorted(set(existing_cand["label_ids"] or []) | set(labels))
            merged_kw = clean_keywords(list(existing_cand.get("keywords") or []) + kws)
            updated = conn.execute(
                """
                update memory
                set title = %s,
                    body = %s,
                    keywords = %s,
                    label_ids = %s,
                    untrusted = (untrusted or %s),
                    version = version + 1,
                    updated_at = now(),
                    updated_by = %s
                where memory_id = %s
                returning *
                """,
                (clean_title, clean_body, merged_kw, merged_labels, mem_untrusted, requester, existing_cand["memory_id"]),
            ).fetchone()
            add_memory_evidence(
                conn,
                memory_id=existing_cand["memory_id"],
                kind="reinforcement",
                space_id=space["space_id"],
                message_id=eff_source_msg_id,
                task_id=task["task_id"],
                steer_id=source_steer_id,
                speaker_id=requester if verified_msg else None,
                quote=matched_verbatim if verified_msg else "",
                label_ids=labels,
            )
            distinct_sessions = count_distinct_evidence_sessions(conn, existing_cand["memory_id"])
            graduation_ready = distinct_sessions >= REPETITION_GRADUATION_SESSIONS
            if graduation_ready:
                notify(
                    conn,
                    [requester],
                    kind="memory_graduation_ready",
                    title="Save recurring preference across sessions?",
                    safe_title="Save recurring preference across sessions?",
                    body=f"\"{clean_title}\" came up in {distinct_sessions} separate sessions. Confirm it in Memories to apply it automatically.",
                    severity="action",
                    space_id=None,
                    label_ids=merged_labels,
                    source={"kind": "memory", "id": existing_cand["memory_id"]},
                    dedupe_key=f"mem_grad:{existing_cand['memory_id']}:{distinct_sessions}",
                    link="/memories?tab=candidates",
                )
            return {
                **dict(updated),
                "action": "reinforced",
                "quote_verified": verified_msg is not None,
                "distinct_sessions": distinct_sessions,
                "graduation_ready": graduation_ready,
            }

    # Check for eligibility-aware normalized-body deduplication (N-M3, R3-M1, R4-M1, R5-M1)
    # and subject_key contradiction superseding on active memories (M10, M15, N-M2b).
    # All retires/supersedes are deferred until the insert is certain (atomic — no partial retires on kept_existing!).
    superseded_id: str | None = None
    if status == "active":
        now_ts = datetime.now(UTC)
        viewer_perm = set(viewer_permitted(conn, requester))
        ep_info_now = epoch_info(conn, space["space_id"], int(task["epoch"]))
        eff_permitted = (
            (set(ep_info_now["permitted_label_ids"]) if ep_info_now else set())
            & viewer_perm
        )
        task_ep = int(task["epoch"])
        # R4-M1 & R5-M1: A stale-epoch task NEVER retires ineligible rows and NEVER touches newer-epoch
        # session rows (epoch > task_ep), while still allowing live steers on in-flight runs to supersede
        # session rows at epoch <= task_ep and personal-scope rows!
        stale_task_epoch = task_ep != int(space["current_epoch"])

        def _row_newer_epoch(r: dict[str, Any]) -> bool:
            return scope == "session" and int(r.get("epoch") or 1) > task_ep

        def _row_past_valid_until(r: dict[str, Any]) -> bool:
            return bool(r.get("valid_until") and r["valid_until"] <= now_ts)

        def _row_pre_epoch(r: dict[str, Any]) -> bool:
            if scope != "session":
                return False
            return int(r.get("epoch") or 1) < quote_min_epoch

        def _row_labels_readable_now(r: dict[str, Any]) -> bool:
            return label_set_readable(r.get("label_ids") or [], eff_permitted)

        def _row_unreadable_by_owner(r: dict[str, Any]) -> bool:
            return not label_set_readable(r.get("label_ids") or [], viewer_perm)

        def _can_retire_ineligible(r: dict[str, Any]) -> bool:
            if stale_task_epoch:
                return False
            if _row_past_valid_until(r):
                return True
            if (
                _row_pre_epoch(r)
                or (scope == "session" and not _row_labels_readable_now(r))
                or (scope == "personal" and _row_unreadable_by_owner(r))
            ):
                # Only a trusted verbatim replacement of equal/higher authority may retire a pre-join
                # or permanently unreadable row (prevents Decision #3 bypass!).
                return bool(
                    can_grant_trusted
                    and body_is_verbatim
                    and (r["authority"] != "directive" or authority == "directive")
                )
            return False

        deferred_retires: list[tuple[str, str]] = []
        deferred_retire_ids: set[str] = set()
        deferred_supersedes_id: str | None = None

        norm_new_body = _norm_quote(clean_body)
        if scope == "session":
            body_pool = conn.execute(
                """
                select * from memory
                where scope = 'session' and space_id = %s and owner_id = %s
                  and status = 'active'
                  and coalesce(thread_root_id, '') = coalesce(%s, '')
                order by updated_at desc limit 50 for update
                """,
                (space["space_id"], requester, task.get("thread_root_id")),
            ).fetchall()
        else:
            body_pool = conn.execute(
                """
                select * from memory
                where scope = 'personal' and owner_id = %s and status = 'active'
                order by updated_at desc limit 200 for update
                """,
                (requester,),
            ).fetchall()

        for existing_same in body_pool:
            if _norm_quote(existing_same["body"]) != norm_new_body:
                continue
            # R4-M1 & R5-M1: Newer-epoch session rows are strictly untouchable by older-epoch tasks!
            if _row_newer_epoch(existing_same):
                return {
                    **dict(existing_same),
                    "action": "kept_existing",
                    "quote_verified": verified_msg is not None,
                    "distinct_sessions": count_distinct_evidence_sessions(conn, existing_same["memory_id"]),
                    "graduation_ready": False,
                }
            is_ineligible = (
                _row_past_valid_until(existing_same)
                or _row_pre_epoch(existing_same)
                or not _row_labels_readable_now(existing_same)
            )
            if is_ineligible:
                if _can_retire_ineligible(existing_same):
                    r_status = "expired" if _row_past_valid_until(existing_same) else "superseded"
                    deferred_retires.append((existing_same["memory_id"], r_status))
                    deferred_retire_ids.add(existing_same["memory_id"])
                    if r_status == "superseded" and deferred_supersedes_id is None:
                        deferred_supersedes_id = existing_same["memory_id"]
                    continue
                return {
                    **dict(existing_same),
                    "action": "kept_existing",
                    "quote_verified": verified_msg is not None,
                    "distinct_sessions": count_distinct_evidence_sessions(conn, existing_same["memory_id"]),
                    "graduation_ready": False,
                }
            # Dedupe-squat guard: never deduplicate a clean/verified memory into a prior untrusted row!
            if existing_same.get("untrusted") and not mem_untrusted:
                if (
                    not stale_task_epoch
                    and existing_same["authority"] != "directive"
                    and can_grant_trusted
                    and body_is_verbatim
                ):
                    deferred_retires.append((existing_same["memory_id"], "superseded"))
                    deferred_retire_ids.add(existing_same["memory_id"])
                continue
            if existing_same["authority"] == authority or existing_same["authority"] == "directive":
                add_memory_evidence(
                    conn,
                    memory_id=existing_same["memory_id"],
                    kind="reinforcement",
                    space_id=space["space_id"],
                    message_id=eff_source_msg_id,
                    task_id=task["task_id"],
                    steer_id=source_steer_id,
                    speaker_id=requester if verified_msg else None,
                    quote=matched_verbatim if verified_msg else "",
                    label_ids=labels,
                )
                return {
                    **dict(existing_same),
                    "action": "deduplicated",
                    "quote_verified": verified_msg is not None,
                    "distinct_sessions": count_distinct_evidence_sessions(conn, existing_same["memory_id"]),
                    "graduation_ready": False,
                }

        if subj:
            if scope == "session":
                prior = conn.execute(
                    """
                    select * from memory
                    where scope = 'session' and space_id = %s and owner_id = %s
                      and subject_key = %s and status = 'active'
                      and coalesce(thread_root_id, '') = coalesce(%s, '')
                    order by updated_at desc limit 1 for update
                    """,
                    (space["space_id"], requester, subj, task.get("thread_root_id")),
                ).fetchone()
            else:
                prior = conn.execute(
                    """
                    select * from memory
                    where scope = 'personal' and owner_id = %s
                      and subject_key = %s and status = 'active'
                    order by updated_at desc limit 1 for update
                    """,
                    (requester, subj),
                ).fetchone()
            if prior and prior["memory_id"] in deferred_retire_ids:
                prior = None
            if prior:
                if _row_newer_epoch(prior):
                    return {
                        **dict(prior),
                        "action": "kept_existing",
                        "quote_verified": verified_msg is not None,
                        "distinct_sessions": count_distinct_evidence_sessions(conn, prior["memory_id"]),
                        "graduation_ready": False,
                    }
                prior_ineligible = (
                    _row_past_valid_until(prior)
                    or _row_pre_epoch(prior)
                    or not _row_labels_readable_now(prior)
                )
                if prior_ineligible:
                    if _can_retire_ineligible(prior):
                        r_status = "expired" if _row_past_valid_until(prior) else "superseded"
                        deferred_retires.append((prior["memory_id"], r_status))
                        deferred_retire_ids.add(prior["memory_id"])
                        if r_status == "superseded":
                            deferred_supersedes_id = prior["memory_id"]
                        prior = None
                    else:
                        return {
                            **dict(prior),
                            "action": "kept_existing",
                            "quote_verified": verified_msg is not None,
                            "distinct_sessions": count_distinct_evidence_sessions(conn, prior["memory_id"]),
                            "graduation_ready": False,
                        }
            if prior:
                new_sha = compute_memory_sha256(clean_title, clean_body)
                same_body = prior["body_sha256"] == new_sha or _norm_quote(prior["body"]) == norm_new_body
                if (
                    same_body
                    and not (prior.get("untrusted") and not mem_untrusted)
                    and (prior["authority"] == authority or prior["authority"] == "directive")
                ):
                    add_memory_evidence(
                        conn,
                        memory_id=prior["memory_id"],
                        kind="reinforcement",
                        space_id=space["space_id"],
                        message_id=eff_source_msg_id,
                        task_id=task["task_id"],
                        steer_id=source_steer_id,
                        speaker_id=requester if verified_msg else None,
                        quote=matched_verbatim if verified_msg else "",
                        label_ids=labels,
                    )
                    return {
                        **dict(prior),
                        "action": "deduplicated",
                        "quote_verified": verified_msg is not None,
                        "distinct_sessions": count_distinct_evidence_sessions(conn, prior["memory_id"]),
                        "graduation_ready": False,
                    }
                # M15, N-M2b & R4 squat fix:
                # - Normal supersede requires fresh verified verbatim quote strictly NEWER than prior memory in a clean run,
                #   and never allows a weaker `data` row to supersede an active `directive` (Decision #3 bypass).
                # - A clean verified replacement ALWAYS supersedes a prior untrusted `data` squat regardless of timestamps.
                replacing_untrusted_squat = (
                    not stale_task_epoch
                    and bool(prior.get("untrusted"))
                    and not mem_untrusted
                    and prior["authority"] != "directive"
                    and can_grant_trusted
                    and body_is_verbatim
                    and verified_msg is not None
                )
                can_supersede = (
                    supersede_existing
                    and can_grant_trusted
                    and body_is_verbatim
                    and verified_msg is not None
                    and (verified_msg["created_at"] > prior["created_at"] or replacing_untrusted_squat)
                    and (prior["authority"] != "directive" or authority == "directive")
                )
                if can_supersede:
                    deferred_retires.append((prior["memory_id"], "superseded"))
                    deferred_retire_ids.add(prior["memory_id"])
                    deferred_supersedes_id = prior["memory_id"]
                else:
                    return {
                        **dict(prior),
                        "action": "kept_existing",
                        "quote_verified": verified_msg is not None,
                        "distinct_sessions": count_distinct_evidence_sessions(conn, prior["memory_id"]),
                        "graduation_ready": False,
                    }

        # Apply deferred retires/supersedes ONLY now that the new INSERT is certain!
        applied_retire: set[str] = set()
        for r_mid, r_status in deferred_retires:
            if r_mid in applied_retire:
                continue
            applied_retire.add(r_mid)
            conn.execute(
                "update memory set status = %s, updated_at = now(), updated_by = %s where memory_id = %s",
                (r_status, requester, r_mid),
            )
            conn.execute("delete from memory_embedding where memory_id = %s", (r_mid,))
        superseded_id = deferred_supersedes_id

    memory_id = new_id("mem")
    mem_space_id = space["space_id"] if scope == "session" else None
    mem_epoch = int(task["epoch"]) if scope == "session" else None
    mem_thread = task.get("thread_root_id") if scope == "session" else None
    row = conn.execute(
        """
        insert into memory (
          memory_id, space_id, epoch, task_id, source_message_id, label_ids,
          title, body, created_by, pinned, untrusted, truncated,
          scope, owner_id, division_id, thread_root_id, kind, authority, status,
          subject_key, keywords, version, supersedes_id, shared_room_opt_in,
          origin, source_steer_id, updated_by
        )
        values (
          %s, %s, %s, %s, %s, %s,
          %s, %s, %s, false, %s, false,
          %s, %s, null, %s, %s, %s, %s,
          %s, %s, 1, %s, false,
          %s, %s, %s
        )
        returning *
        """,
        (
            memory_id,
            mem_space_id,
            mem_epoch,
            task["task_id"],
            eff_source_msg_id,
            labels,
            clean_title,
            clean_body,
            requester,
            mem_untrusted,
            scope,
            requester,
            mem_thread,
            kind,
            authority,
            status,
            subj,
            kws,
            superseded_id,
            origin,
            source_steer_id,
            requester,
        ),
    ).fetchone()
    mem = dict(row)
    _record_version(conn, mem, edited_by=requester, change_note=f"Captured by {origin}")
    add_memory_evidence(
        conn,
        memory_id=memory_id,
        kind="quote" if (verified_msg is not None and body_is_verbatim) else "agent_note",
        space_id=space["space_id"],
        message_id=eff_source_msg_id,
        task_id=task["task_id"],
        steer_id=source_steer_id,
        speaker_id=requester if verified_msg else None,
        quote=matched_verbatim if verified_msg else "",
        label_ids=labels,
    )
    # M15 & N-M2b: Notify owner with Undo link whenever an active personal memory is created/superseded
    # OR an active session memory is superseded autonomously (space_id=None preserves L8 privacy).
    if status == "active" and origin in ("agent", "extractor") and (scope == "personal" or superseded_id is not None):
        is_personal = scope == "personal"
        notif_title = (
            "Personal memory updated"
            if (is_personal and superseded_id)
            else "Personal memory saved"
            if is_personal
            else "Session memory updated"
        )
        notify(
            conn,
            [requester],
            kind="memory_saved",
            title=notif_title,
            safe_title=notif_title,
            body=f"Saved \"{clean_title}\". Open Memories to review or undo.",
            severity="info",
            space_id=None,
            label_ids=labels,
            source={"kind": "memory", "id": memory_id},
            dedupe_key=f"mem_saved:{memory_id}",
            link=f"/memories/{memory_id}",
        )
    return {
        **mem,
        "action": "superseded" if superseded_id else "created",
        "superseded_memory_id": superseded_id,
        "quote_verified": verified_msg is not None,
        "distinct_sessions": count_distinct_evidence_sessions(conn, memory_id),
        "graduation_ready": False,
    }


# ---------------------------------------------------------------- Governed Change Requests (Decisions #3, #8, #9)


def _copy_source_evidence(conn, source_memory_id: str | None, target_memory_id: str) -> None:
    """Propagate provenance evidence (artifact_id/message_id/task_id) onto published copies so retroactive
    reclassification reaches them (H8)."""
    if not source_memory_id:
        return
    rows = conn.execute(
        """
        select kind, space_id, message_id, task_id, artifact_id, steer_id, speaker_id, quote, quote_sha256, label_ids
        from memory_evidence
        where memory_id = %s
        order by created_at asc
        limit 50
        """,
        (source_memory_id,),
    ).fetchall()
    for r in rows:
        conn.execute(
            """
            insert into memory_evidence (
              evidence_id, memory_id, kind, space_id, message_id, task_id, artifact_id,
              steer_id, speaker_id, quote, quote_sha256, label_ids
            )
            values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                new_id("mev"),
                target_memory_id,
                r["kind"],
                r["space_id"],
                r["message_id"],
                r["task_id"],
                r["artifact_id"],
                r["steer_id"],
                r["speaker_id"],
                r["quote"],
                r["quote_sha256"],
                list(r.get("label_ids") or []),
            ),
        )


def _redact_snapshot(conn, request_id: str) -> dict[str, Any]:
    """Erase frozen memory body/keywords/subject/rationale while keeping snapshot_sha256 for audit (M13, N-M2).

    For ``personal``/``session`` sources or ``remove_active`` requests, ALSO blank ``decision_reason`` and
    every stage's ``reason`` (Decision #4); for ``space``/``division`` publications, preserve the reviewer's
    decline/cancel reason so the requester can see why their team publication was declined.
    """
    row = conn.execute(
        """
        update memory_change_request
        set snapshot_title = '',
            snapshot_body = '',
            snapshot_keywords = '{}'::text[],
            snapshot_subject_key = '',
            rationale = '',
            decision_reason = case
              when source_scope in ('personal', 'session') or request_kind = 'remove_active' then ''
              else decision_reason
            end,
            stages = case
              when source_scope in ('personal', 'session') or request_kind = 'remove_active' then coalesce(
                (select jsonb_agg(elem - 'reason') from jsonb_array_elements(coalesce(stages, '[]'::jsonb)) as elem),
                '[]'::jsonb
              )
              else stages
            end,
            updated_at = now()
        where request_id = %s
        returning *
        """,
        (request_id,),
    ).fetchone()
    return dict(row)


def can_decide_memory_change_stage(conn, req_row: dict[str, Any], principal_id: str) -> tuple[bool, str | None]:
    ok, err = can_decide_staged_request(
        conn,
        req_row,
        principal_id,
        allow_self_approve=bool(req_row.get("allow_self_approve", False)),
        division_id=req_row.get("target_division_id"),
        space_id=req_row.get("target_space_id"),
        scoped_roles=True,
        self_deny_msg="separation of duties: requester cannot approve their own memory change request",
    )
    if not ok:
        return False, err

    # H4: Approver must hold all snapshot label entitlements AND (for room-scoped/source requests) be authorized
    # to read the source memory and its room epoch (no pre-join or label leak via Inbox/notifications!).
    snap_labels = list(req_row.get("snapshot_label_ids") or [])
    mine = set(viewer_permitted(conn, principal_id))
    if snap_labels and not label_set_readable(snap_labels, mine):
        return False, "approver lacks required label entitlements for this memory"

    snap_epoch = req_row.get("snapshot_epoch")
    t_space = req_row.get("target_space_id")
    if t_space and snap_epoch is not None and req_row.get("request_kind") in ("upgrade_room_directive", "remove_active"):
        sp = conn.execute("select kind from space where space_id = %s", (t_space,)).fetchone()
        mem_row = conn.execute(
            "select joined_epoch from space_member where space_id = %s and principal_id = %s",
            (t_space, principal_id),
        ).fetchone()
        if sp and sp["kind"] == "private" and (not mem_row or int(snap_epoch) < int(mem_row["joined_epoch"])):
            return False, "memory predates your room join epoch"

    src_mid = req_row.get("source_memory_id")
    if src_mid and req_row.get("request_kind") in ("upgrade_room_directive", "remove_active"):
        src_mem = conn.execute("select * from memory where memory_id = %s", (src_mid,)).fetchone()
        if src_mem:
            is_div_mgr = src_mem["scope"] == "division" and can(
                conn, principal_id, "memory.manage", division_id=src_mem.get("division_id")
            )
            if not is_div_mgr and not can_viewer_read_memory(conn, dict(src_mem), principal_id, mine=mine):
                return False, "not authorized to read the source memory"
    return True, None


def create_agent_removal_request(
    conn,
    *,
    task: dict[str, Any],
    space: dict[str, Any],
    memory_id: str,
    rationale: str,
) -> dict[str, Any]:
    """Locked Decision #3:
    - Removing a `candidate` memory executes directly (audited, no approval nag).
    - Removing an `active` memory creates a non-blocking Inbox `memory_change_request` (max 3/run,
      flagged with `untrusted_source` if the run read untrusted external data); the memory stays active until approved.
    """
    requester = task["requested_by"]
    if not is_feature_enabled(conn, "autonomous_memory", requester, space_id=space["space_id"]):
        raise HTTPException(403, "Autonomous memory is disabled by feature flag policy.")
    mem = conn.execute("select * from memory where memory_id = %s", (memory_id,)).fetchone()
    if not mem or mem["status"] in ("removed", "expired", "superseded"):
        raise HTTPException(404, "unknown memory")
    if not can_viewer_read_memory(conn, dict(mem), requester, space=space):
        raise HTTPException(404, "unknown memory")

    # Agents may prune unconfirmed candidates owned by the requester directly.
    if mem["status"] == "candidate" and mem.get("owner_id") == requester:
        act_as(conn, requester)
        conn.execute(
            "update memory set status = 'removed', updated_at = now(), updated_by = %s where memory_id = %s",
            (requester, memory_id),
        )
        conn.execute("delete from memory_embedding where memory_id = %s", (memory_id,))
        return {"removed_directly": True, "memory_id": memory_id, "status": "removed"}

    if mem["status"] != "active":
        raise HTTPException(409, f"memory is already {mem['status']}")

    # Cap agent removal requests at MAX_AGENT_REMOVALS_PER_RUN per root_task_id (blocks injection fatigue attacks).
    cnt_row = conn.execute(
        """
        select count(*)::int as n
        from memory_change_request r
        join task t on t.task_id = r.source_task_id
        where t.root_task_id = %s and r.request_kind = 'remove_active'
        """,
        (task["root_task_id"],),
    ).fetchone()
    if cnt_row and int(cnt_row["n"]) >= MAX_AGENT_REMOVALS_PER_RUN:
        raise HTTPException(
            429,
            f"At most {MAX_AGENT_REMOVALS_PER_RUN} memory removal requests may be proposed per run.",
        )

    # Deduplicate if an identical pending removal request already exists for this memory.
    existing = conn.execute(
        """
        select * from memory_change_request
        where source_memory_id = %s and request_kind = 'remove_active' and status = 'pending'
        limit 1
        """,
        (memory_id,),
    ).fetchone()
    if existing:
        return {"removed_directly": False, "request": dict(existing), "duplicate": True}

    scope = mem["scope"]
    if scope in ("personal", "session"):
        if mem.get("owner_id") != requester:
            raise HTTPException(403, "cannot request removal of another person's personal or session memory")
        stages = [{"stage": 0, "kind": "user", "id": requester, "label": "Memory owner", "status": "pending"}]
        allow_self = True
        target_space_id = mem.get("space_id")
        target_div_id = None
    elif scope == "space":
        if mem["created_by"] == requester:
            stages = [{"stage": 0, "kind": "user", "id": requester, "label": "Note author", "status": "pending"}]
            allow_self = True
        else:
            stages = [{"stage": 0, "kind": "user", "id": mem["created_by"], "label": "Note author", "status": "pending"}]
            allow_self = False
        target_space_id = mem.get("space_id")
        target_div_id = None
    elif scope == "division":
        stages = [{"stage": 0, "kind": "permission", "id": "memory.manage", "label": "Division memory manager", "status": "pending"}]
        allow_self = False
        target_space_id = None
        target_div_id = mem.get("division_id")
    else:
        raise HTTPException(400, "unsupported scope")

    untrusted_src = task_has_untrusted_reads(conn, task["root_task_id"], exempt_history=True)
    req_id = new_id("mcr")
    act_as(conn, requester)
    row = conn.execute(
        """
        insert into memory_change_request (
          request_id, request_kind, source_memory_id, source_scope,
          target_space_id, target_division_id, target_authority, target_kind,
          snapshot_title, snapshot_body, snapshot_keywords, snapshot_subject_key,
          snapshot_sha256, snapshot_version, snapshot_label_ids, snapshot_epoch, snapshot_untrusted,
          rationale, requested_by,
          source_task_id, untrusted_source, stages, current_stage,
          allow_self_approve, reminder_hours, ttl_hours, status
        )
        values (
          %s, 'remove_active', %s, %s,
          %s, %s, %s, %s,
          %s, %s, %s, %s,
          %s, %s, %s, %s, %s,
          %s, %s,
          %s, %s, %s::jsonb, 0,
          %s, 24, 168, 'pending'
        )
        returning *
        """,
        (
            req_id,
            memory_id,
            scope,
            target_space_id,
            target_div_id,
            mem["authority"],
            mem["kind"],
            mem["title"],
            mem["body"],
            list(mem.get("keywords") or []),
            mem.get("subject_key") or "",
            mem["body_sha256"],
            int(mem.get("version") or 1),
            list(mem.get("label_ids") or []),
            mem.get("epoch"),
            bool(mem.get("untrusted", False)),
            (rationale or "").strip()[:500],
            requester,
            task["task_id"],
            untrusted_src,
            json.dumps(stages),
            allow_self,
        ),
    ).fetchone()
    req_dict = dict(row)
    notify_memory_change_stage(conn, req_dict, reminder=False)
    return {"removed_directly": False, "request": req_dict}


def create_publish_or_upgrade_request(
    conn,
    *,
    actor: str,
    memory_id: str,
    request_kind: str,
    target_space_id: str | None = None,
    target_division_id: str | None = None,
    target_authority: str = "data",
    rationale: str = "",
) -> dict[str, Any]:
    """Create a governed change request for:
    - `upgrade_room_directive` (Locked Decision #8): upgrading a shared-room note to a team-wide directive (4-eyes `room_peer`).
    - `publish_space`: publishing a personal/session memory into a room.
    - `publish_division` (Locked Decision #9): publishing an unlabelled memory to a division (`memory.manage`, separation of duties).
    """
    if request_kind not in ("upgrade_room_directive", "publish_space", "publish_division"):
        raise HTTPException(400, f"invalid request_kind: {request_kind!r}")
    if target_authority not in VALID_AUTHORITIES:
        raise HTTPException(400, f"invalid target_authority: {target_authority!r}")

    mem = conn.execute("select * from memory where memory_id = %s", (memory_id,)).fetchone()
    if not mem or mem["status"] != "active":
        raise HTTPException(404, "unknown or inactive memory")
    if not can_viewer_read_memory(conn, dict(mem), actor):
        raise HTTPException(404, "unknown memory")

    # Ownership check: only memory owner/creator (or division memory manager) may initiate publication/upgrade.
    if mem["scope"] in ("personal", "session") and mem.get("owner_id") != actor:
        raise HTTPException(403, "only the memory owner can publish this memory")
    if mem["scope"] == "space" and mem["created_by"] != actor:
        sp = _space(conn, mem["space_id"], for_update=False)
        if not (sp["kind"] == "division" and can(conn, actor, "content.moderate", sp.get("division_id"))):
            raise HTTPException(403, "only the note author can request upgrading this room note")
    if mem["scope"] == "division" and not can(conn, actor, "memory.manage", mem.get("division_id")):
        raise HTTPException(403, "only division memory managers can republish division memories")

    assert_no_secrets(mem["title"], mem["body"], *list(mem.get("keywords") or []))
    mine = set(viewer_permitted(conn, actor))
    if mem.get("label_ids") and not label_set_readable(mem["label_ids"], mine):
        raise HTTPException(403, "actor lacks required label entitlements")

    t_scope: str | None = None
    t_space: str | None = None
    t_div: str | None = None
    stages: list[dict[str, Any]] = []
    allow_self = False
    snap_labels: list[int] = list(mem.get("label_ids") or [])
    snap_epoch: int | None = mem.get("epoch")
    snap_untrusted = bool(mem.get("untrusted", False))

    if request_kind == "upgrade_room_directive":
        if mem["scope"] != "space" or not mem.get("space_id"):
            raise HTTPException(400, "only room-scoped notes can be upgraded to a room directive")
        if snap_untrusted:
            raise HTTPException(
                403,
                "Untrusted room notes derived from external data cannot be upgraded to a directive. Rewrite and verify the content first.",
            )
        sp = _space(conn, mem["space_id"], for_update=False)
        if sp.get("closed_by"):
            raise HTTPException(409, "this room is closed")
        t_scope = "space"
        t_space = sp["space_id"]
        target_authority = "directive"
        peer_cnt = conn.execute(
            """select count(*)::int as n from space_member sm
               join principal p on p.principal_id = sm.principal_id
               where sm.space_id = %s and p.active and not p.is_service and sm.principal_id <> %s""",
            (sp["space_id"], actor),
        ).fetchone()["n"]
        if peer_cnt == 0:
            act_as(conn, actor)
            updated = conn.execute(
                """update memory set authority = 'directive', version = version + 1, updated_at = now(), updated_by = %s
                   where memory_id = %s returning *""",
                (actor, memory_id),
            ).fetchone()
            _record_version(conn, dict(updated), edited_by=actor, change_note="Upgraded to room directive (solo room)")
            return {"applied_directly": True, "memory": dict(updated)}
        stages = [{"stage": 0, "kind": "room_peer", "label": "Second room member", "status": "pending"}]
        allow_self = False

    elif request_kind == "publish_space":
        if not target_space_id:
            raise HTTPException(400, "target_space_id is required")
        if target_authority == "directive" and snap_untrusted:
            raise HTTPException(
                403,
                "Untrusted memories derived from external data cannot be published as a room directive.",
            )
        sp = _space(conn, target_space_id, for_update=False)
        if sp.get("closed_by"):
            raise HTTPException(409, "target room is closed")
        is_member = conn.execute(
            "select 1 from space_member where space_id = %s and principal_id = %s",
            (target_space_id, actor),
        ).fetchone()
        if not is_member:
            raise HTTPException(403, "not a member of target room")
        labels = classify_and_check_room_content(
            conn,
            space=sp,
            actor=actor,
            texts=[mem["title"], mem["body"], *list(mem.get("keywords") or [])],
            existing_label_ids=list(mem.get("label_ids") or []),
            epoch=int(sp["current_epoch"]),
            enforce_actor=True,
            enforce_epoch=True,
            enforce_epoch_on_existing=True,
            include_space_admission=True,
        )
        ep = epoch_info(conn, target_space_id, int(sp["current_epoch"]))
        if not ep or not label_set_readable(labels, set(ep["permitted_label_ids"])):
            raise HTTPException(403, "memory labels exceed target room scope")
        snap_labels = list(labels)
        snap_epoch = int(sp["current_epoch"])
        t_scope = "space"
        t_space = target_space_id
        peer_cnt = conn.execute(
            """select count(*)::int as n from space_member sm
               join principal p on p.principal_id = sm.principal_id
               where sm.space_id = %s and p.active and not p.is_service and sm.principal_id <> %s""",
            (target_space_id, actor),
        ).fetchone()["n"]
        if target_authority == "directive" and peer_cnt > 0:
            stages = [{"stage": 0, "kind": "room_peer", "label": "Second room member", "status": "pending"}]
            allow_self = False
        elif peer_cnt == 0 or target_authority == "data":
            act_as(conn, actor)
            new_mid = new_id("mem")
            inserted = conn.execute(
                """
                insert into memory (
                  memory_id, space_id, epoch, label_ids, title, body, created_by, pinned, untrusted,
                  scope, owner_id, division_id, kind, authority, status, subject_key, keywords,
                  version, origin, updated_by
                )
                values (%s, %s, %s, %s, %s, %s, %s, true, %s, 'space', null, null, %s, %s, 'active', %s, %s, 1, 'published', %s)
                returning *
                """,
                (
                    new_mid,
                    target_space_id,
                    int(sp["current_epoch"]),
                    labels,
                    mem["title"],
                    mem["body"],
                    actor,
                    snap_untrusted,
                    mem["kind"],
                    target_authority,
                    mem.get("subject_key") or "",
                    list(mem.get("keywords") or []),
                    actor,
                ),
            ).fetchone()
            _record_version(conn, dict(inserted), edited_by=actor, change_note=f"Published from {memory_id}")
            _copy_source_evidence(conn, memory_id, new_mid)
            add_memory_evidence(
                conn,
                memory_id=new_mid,
                kind="publish",
                space_id=target_space_id,
                speaker_id=actor,
                quote=f"Published from {memory_id}",
                label_ids=labels,
            )
            hub.publish_space_event(
                target_space_id, "memory", epoch=int(sp["current_epoch"]), vis_epoch=int(sp["current_epoch"]), vis_labels=labels, conn=conn
            )
            return {"applied_directly": True, "memory": dict(inserted)}

    elif request_kind == "publish_division":
        if not target_division_id:
            raise HTTPException(400, "target_division_id is required")
        div = conn.execute("select * from division where division_id = %s", (target_division_id,)).fetchone()
        if not div:
            raise HTTPException(404, "unknown division")
        if target_division_id not in member_divisions(conn, actor) and not can(conn, actor, "memory.manage", target_division_id):
            raise HTTPException(403, "you do not belong to the target division")
        # Locked Decision #9: Refuse ANY labelled or untrusted memory for division publication!
        if mem.get("label_ids"):
            raise HTTPException(
                403,
                "Labelled or restricted memories cannot be published to a division. Create an unlabelled version first.",
            )
        if snap_untrusted:
            raise HTTPException(
                403,
                "Untrusted memories derived from external data cannot be published to a division.",
            )
        dlp_labels = classify_and_check_room_content(
            conn,
            space={"space_id": f"div_check_{target_division_id}", "kind": "division", "division_id": target_division_id, "admission": []},
            actor=actor,
            texts=[mem["title"], mem["body"], *list(mem.get("keywords") or [])],
            existing_label_ids=[],
            epoch=0,
            enforce_actor=True,
            enforce_epoch=False,
            enforce_epoch_on_existing=False,
            include_space_admission=False,
        )
        if dlp_labels:
            raise HTTPException(
                403,
                "DLP classified restricted content in this memory; labelled memories cannot be published to a division.",
            )
        snap_labels = []
        snap_epoch = None
        t_scope = "division"
        t_div = target_division_id
        stages = [{"stage": 0, "kind": "permission", "id": "memory.manage", "label": f"{div['display_name']} memory manager", "status": "pending"}]
        allow_self = False

    req_id = new_id("mcr")
    act_as(conn, actor)
    row = conn.execute(
        """
        insert into memory_change_request (
          request_id, request_kind, source_memory_id, source_scope,
          target_scope, target_space_id, target_division_id,
          target_authority, target_kind,
          snapshot_title, snapshot_body, snapshot_keywords, snapshot_subject_key,
          snapshot_sha256, snapshot_version, snapshot_label_ids, snapshot_epoch, snapshot_untrusted,
          rationale, requested_by,
          untrusted_source, stages, current_stage, allow_self_approve,
          reminder_hours, ttl_hours, status
        )
        values (
          %s, %s, %s, %s,
          %s, %s, %s,
          %s, %s,
          %s, %s, %s, %s,
          %s, %s, %s, %s, %s,
          %s, %s,
          %s, %s::jsonb, 0, %s,
          24, 168, 'pending'
        )
        returning *
        """,
        (
            req_id,
            request_kind,
            memory_id,
            mem["scope"],
            t_scope,
            t_space,
            t_div,
            target_authority,
            mem["kind"],
            mem["title"],
            mem["body"],
            list(mem.get("keywords") or []),
            mem.get("subject_key") or "",
            mem["body_sha256"],
            int(mem.get("version") or 1),
            snap_labels,
            snap_epoch,
            snap_untrusted,
            (rationale or "").strip()[:500],
            actor,
            snap_untrusted,
            json.dumps(stages),
            allow_self,
        ),
    ).fetchone()
    req_dict = dict(row)
    notify_memory_change_stage(conn, req_dict, reminder=False)
    return {"applied_directly": False, "request": req_dict}


def notify_memory_change_stage(conn, req_row: dict[str, Any], *, reminder: bool = False) -> list[str]:
    if req_row.get("status") != "pending":
        return []
    stages = req_row.get("stages") or []
    idx = int(req_row.get("current_stage") or 0)
    if idx >= len(stages):
        return []
    stage = stages[idx]
    raw_targets = resolve_target_principals(
        conn,
        stage,
        division_id=req_row.get("target_division_id"),
        space_id=req_row.get("target_space_id"),
        scoped_roles=True,
    )
    # H4: Notify ONLY principals who pass the full live label/epoch/readability decision check!
    targets = [p for p in raw_targets if can_decide_memory_change_stage(conn, req_row, p)[0]]
    if not targets:
        return []
    kind = req_row["request_kind"]
    prefix = "Reminder: " if reminder else ""
    if kind == "remove_active":
        title = f"{prefix}Approve agent memory removal"
        safe_title = title
        warn = " (Flagged: run read untrusted external data)" if req_row.get("untrusted_source") else ""
        body = f"An agent proposed removing \"{req_row.get('snapshot_title') or 'a memory'}\"{warn}."
    elif kind == "upgrade_room_directive":
        title = f"{prefix}Confirm room-wide memory directive"
        safe_title = title
        body = f"Confirm promoting \"{req_row.get('snapshot_title') or 'room note'}\" into a shared room directive."
    elif kind == "publish_division":
        title = f"{prefix}Approve division memory publication"
        safe_title = title
        body = f"Review and approve publishing \"{req_row.get('snapshot_title') or 'memory'}\" to the division."
    else:
        title = f"{prefix}Approve room memory publication"
        safe_title = title
        body = f"Review and approve publishing \"{req_row.get('snapshot_title') or 'memory'}\" to the room."
    notify(
        conn,
        targets,
        kind="memory_change_request",
        title=title,
        safe_title=safe_title,
        body=body,
        severity="action",
        space_id=req_row.get("target_space_id"),
        epoch=req_row.get("snapshot_epoch"),
        label_ids=list(req_row.get("snapshot_label_ids") or []),
        source={"kind": "memory_change_request", "id": req_row["request_id"]},
        dedupe_key=f"mem_req:{req_row['request_id']}:s{req_row.get('current_stage', 0)}:{'rem' if reminder else 'init'}",
        link="/inbox",
    )
    return targets


def decide_memory_change_in_tx(
    conn,
    request_id: str,
    *,
    actor: str,
    allow: bool,
    reason: str = "",
    reviewed_sha256: str | None = None,
) -> dict[str, Any]:
    row = conn.execute(
        "select * from memory_change_request where request_id = %s for update",
        (request_id,),
    ).fetchone()
    if not row:
        raise HTTPException(404, "unknown memory change request")
    req = dict(row)
    if window_over(req, req.get("ttl_hours")):
        expire_memory_change_in_tx(conn, request_id)
        raise HTTPException(409, WINDOW_OVER)
    ok_decide, err = can_decide_memory_change_stage(conn, req, actor)
    if not ok_decide:
        raise HTTPException(403, err or "not authorized to decide this request")

    if (
        allow
        and req["request_kind"] in ("publish_division", "publish_space", "upgrade_room_directive")
        and (not reviewed_sha256 or reviewed_sha256.strip() != req["snapshot_sha256"])
    ):
        raise HTTPException(
            400,
            "reviewed_sha256 attestation matching snapshot_sha256 is required to approve this memory publication.",
        )

    stages, outcome, next_idx = advance_stage_decision(
        req.get("stages") or [],
        int(req.get("current_stage") or 0),
        principal_id=actor,
        allow=allow,
        reason=(reason or "").strip()[:500] or None,
    )
    act_as(conn, actor)
    if outcome == "declined":
        conn.execute(
            """
            update memory_change_request
            set stages = %s::jsonb,
                status = 'declined',
                decision_reason = %s,
                updated_at = now()
            where request_id = %s
            """,
            (json.dumps(stages), (reason or "").strip()[:500], request_id),
        )
        # M13: Return the REDACTED row so declined snapshots never leak in the response!
        return _redact_snapshot(conn, request_id)

    if outcome == "next_stage":
        updated = conn.execute(
            """
            update memory_change_request
            set stages = %s::jsonb,
                current_stage = %s,
                updated_at = now()
            where request_id = %s
            returning *
            """,
            (json.dumps(stages), next_idx, request_id),
        ).fetchone()
        res = dict(updated)
        notify_memory_change_stage(conn, res, reminder=False)
        return res

    conn.execute(
        """
        update memory_change_request
        set stages = %s::jsonb,
            current_stage = %s,
            status = 'approved',
            decision_reason = %s,
            updated_at = now()
        where request_id = %s
        """,
        (json.dumps(stages), next_idx, (reason or "").strip()[:500], request_id),
    )
    return apply_memory_change_in_tx(conn, request_id, actor=actor)


def _cancel_on_apply_drift(conn, request_id: str, reason: str) -> dict[str, Any]:
    conn.execute(
        "update memory_change_request set status = 'cancelled', decision_reason = %s, updated_at = now() where request_id = %s",
        (reason, request_id),
    )
    return _redact_snapshot(conn, request_id)


def apply_memory_change_in_tx(conn, request_id: str, *, actor: str = "system") -> dict[str, Any]:
    row = conn.execute(
        "select * from memory_change_request where request_id = %s for update",
        (request_id,),
    ).fetchone()
    if not row:
        raise HTTPException(404, "unknown memory change request")
    cur = dict(row)
    if cur["status"] == "applied":
        return cur
    if cur["status"] != "approved":
        raise HTTPException(409, f"cannot apply request in status {cur['status']}")

    act_as(conn, actor)
    # H5: Allow system-governed memory apply updates even if a room was closed during approval.
    conn.execute("select set_config('conclave.system_memory_op', '1', true)")
    kind = cur["request_kind"]
    applied_mid: str | None = None
    snap_labels = sorted(set(cur.get("snapshot_label_ids") or []))
    snap_untrusted = bool(cur.get("snapshot_untrusted", False))

    if kind == "remove_active":
        mid = cur.get("source_memory_id")
        mem = conn.execute("select * from memory where memory_id = %s for update", (mid,)).fetchone() if mid else None
        # Low-3: Cancel on drift if the source memory was edited or already retired before removal approval!
        if not mem or mem["status"] != "active" or mem["body_sha256"] != cur["snapshot_sha256"]:
            return _cancel_on_apply_drift(conn, request_id, "source memory changed or removed before removal approval")
        conn.execute(
            "update memory set status = 'removed', updated_at = now(), updated_by = %s where memory_id = %s",
            (actor, mid),
        )
        conn.execute("delete from memory_embedding where memory_id = %s", (mid,))
        if mem["scope"] == "space" and mem.get("space_id"):
            hub.publish_space_event(
                mem["space_id"],
                "memory",
                epoch=int(mem.get("epoch") or 1),
                vis_epoch=int(mem.get("epoch") or 1),
                vis_labels=list(mem.get("label_ids") or []),
                conn=conn,
            )
        applied_mid = mid

    elif kind == "upgrade_room_directive":
        mid = cur.get("source_memory_id")
        mem = conn.execute("select * from memory where memory_id = %s for update", (mid,)).fetchone() if mid else None
        if (
            not mem
            or mem["status"] != "active"
            or mem["body_sha256"] != cur["snapshot_sha256"]
            or bool(mem.get("untrusted", False))
            or snap_untrusted
            or sorted(set(mem.get("label_ids") or [])) != snap_labels
        ):
            return _cancel_on_apply_drift(conn, request_id, "source memory changed, relabelled, or untrusted before approval")
        sp = _space(conn, mem["space_id"], for_update=False) if mem.get("space_id") else None
        if not sp or sp.get("closed_by"):
            return _cancel_on_apply_drift(conn, request_id, "room unavailable or closed before approval")
        up = conn.execute(
            """update memory
               set authority = 'directive', version = version + 1, updated_at = now(), updated_by = %s
               where memory_id = %s returning *""",
            (actor, mid),
        ).fetchone()
        _record_version(conn, dict(up), edited_by=actor, change_note=f"Approved room directive ({request_id})")
        if mem.get("space_id"):
            hub.publish_space_event(
                mem["space_id"],
                "memory",
                epoch=int(mem.get("epoch") or 1),
                vis_epoch=int(mem.get("epoch") or 1),
                vis_labels=list(mem.get("label_ids") or []),
                conn=conn,
            )
        applied_mid = mid

    elif kind == "publish_space":
        sp_id = cur.get("target_space_id")
        sp = _space(conn, sp_id, for_update=False) if sp_id else None
        if not sp or sp.get("closed_by"):
            return _cancel_on_apply_drift(conn, request_id, "target room unavailable or closed")
        # H8: Re-read source memory FOR UPDATE and cancel on any deletion, edit, relabel, or untrusted drift!
        src_row = (
            conn.execute("select * from memory where memory_id = %s for update", (cur["source_memory_id"],)).fetchone()
            if cur.get("source_memory_id")
            else None
        )
        if not src_row or src_row["status"] != "active" or src_row["body_sha256"] != cur["snapshot_sha256"]:
            return _cancel_on_apply_drift(conn, request_id, "source memory changed or removed before approval")
        src_labels = sorted(set(src_row.get("label_ids") or []))
        src_untrusted = bool(src_row.get("untrusted", False))
        if cur["target_authority"] == "directive" and (src_untrusted or snap_untrusted):
            return _cancel_on_apply_drift(conn, request_id, "untrusted source cannot be published as a room directive")
        if src_untrusted != snap_untrusted or (set(src_labels) - set(snap_labels)):
            return _cancel_on_apply_drift(conn, request_id, "source memory labels or trust changed before approval")
        merged_existing_labels = sorted(set(snap_labels) | set(src_labels))
        try:
            pub_labels = classify_and_check_room_content(
                conn,
                space=sp,
                actor=None,
                texts=[cur["snapshot_title"], cur["snapshot_body"], *list(cur.get("snapshot_keywords") or [])],
                existing_label_ids=merged_existing_labels,
                epoch=int(sp["current_epoch"]),
                enforce_actor=False,
                enforce_epoch=True,
                enforce_epoch_on_existing=True,
                include_space_admission=True,
            )
        except HTTPException:
            return _cancel_on_apply_drift(conn, request_id, "memory labels exceed target room scope on apply")
        ep = epoch_info(conn, sp_id, int(sp["current_epoch"]))
        if not ep or not label_set_readable(pub_labels, set(ep["permitted_label_ids"])):
            return _cancel_on_apply_drift(conn, request_id, "memory labels exceed target room scope on apply")
        applied_mid = new_id("mem")
        inserted = conn.execute(
            """
            insert into memory (
              memory_id, space_id, epoch, label_ids, title, body, created_by, pinned, untrusted,
              scope, owner_id, division_id, kind, authority, status, subject_key, keywords,
              version, origin, updated_by
            )
            values (%s, %s, %s, %s, %s, %s, %s, true, %s, 'space', null, null, %s, %s, 'active', %s, %s, 1, 'published', %s)
            returning *
            """,
            (
                applied_mid,
                sp_id,
                int(sp["current_epoch"]),
                pub_labels,
                cur["snapshot_title"],
                cur["snapshot_body"],
                cur["requested_by"],
                bool(snap_untrusted or src_untrusted),
                cur["target_kind"],
                cur["target_authority"],
                cur["snapshot_subject_key"],
                list(cur.get("snapshot_keywords") or []),
                actor,
            ),
        ).fetchone()
        _record_version(conn, dict(inserted), edited_by=actor, change_note=f"Published to room ({request_id})")
        _copy_source_evidence(conn, cur.get("source_memory_id"), applied_mid)
        add_memory_evidence(
            conn,
            memory_id=applied_mid,
            kind="publish",
            space_id=sp_id,
            speaker_id=cur["requested_by"],
            quote=f"Published via {request_id}",
            label_ids=pub_labels,
        )
        hub.publish_space_event(
            sp_id, "memory", epoch=int(sp["current_epoch"]), vis_epoch=int(sp["current_epoch"]), vis_labels=pub_labels, conn=conn
        )

    elif kind == "publish_division":
        div_id = cur.get("target_division_id")
        div = conn.execute("select 1 from division where division_id = %s", (div_id,)).fetchone() if div_id else None
        if not div:
            return _cancel_on_apply_drift(conn, request_id, "target division no longer exists")
        # H8: Re-read source memory FOR UPDATE — refuse if deleted, changed, relabelled, or untrusted!
        src_row = (
            conn.execute("select * from memory where memory_id = %s for update", (cur["source_memory_id"],)).fetchone()
            if cur.get("source_memory_id")
            else None
        )
        if not src_row or src_row["status"] != "active" or src_row["body_sha256"] != cur["snapshot_sha256"]:
            return _cancel_on_apply_drift(conn, request_id, "source memory changed or removed before approval")
        if src_row.get("label_ids") or snap_labels or src_row.get("untrusted") or snap_untrusted:
            return _cancel_on_apply_drift(
                conn, request_id, "source memory is now labelled or untrusted and cannot be published to a division"
            )
        dlp = classify_and_check_room_content(
            conn,
            space={"space_id": f"div_check_{div_id}", "kind": "division", "division_id": div_id, "admission": []},
            actor=None,
            texts=[cur["snapshot_title"], cur["snapshot_body"], *list(cur.get("snapshot_keywords") or [])],
            existing_label_ids=[],
            epoch=0,
            enforce_actor=False,
            enforce_epoch=False,
            enforce_epoch_on_existing=False,
            include_space_admission=False,
        )
        if dlp:
            return _cancel_on_apply_drift(conn, request_id, "DLP detected restricted content on apply")
        applied_mid = new_id("mem")
        inserted = conn.execute(
            """
            insert into memory (
              memory_id, space_id, epoch, label_ids, title, body, created_by, pinned, untrusted,
              scope, owner_id, division_id, kind, authority, status, subject_key, keywords,
              version, origin, updated_by
            )
            values (%s, null, null, '{}', %s, %s, %s, false, false, 'division', null, %s, %s, %s, 'active', %s, %s, 1, 'published', %s)
            returning *
            """,
            (
                applied_mid,
                cur["snapshot_title"],
                cur["snapshot_body"],
                cur["requested_by"],
                div_id,
                cur["target_kind"],
                cur["target_authority"],
                cur["snapshot_subject_key"],
                list(cur.get("snapshot_keywords") or []),
                actor,
            ),
        ).fetchone()
        _record_version(conn, dict(inserted), edited_by=actor, change_note=f"Published to division ({request_id})")
        _copy_source_evidence(conn, cur.get("source_memory_id"), applied_mid)
        add_memory_evidence(
            conn,
            memory_id=applied_mid,
            kind="publish",
            speaker_id=cur["requested_by"],
            quote=f"Published to division {div_id} via {request_id}",
        )

    updated = conn.execute(
        """
        update memory_change_request
        set status = 'applied',
            applied_memory_id = %s,
            applied_at = now(),
            updated_at = now()
        where request_id = %s
        returning *
        """,
        (applied_mid, request_id),
    ).fetchone()
    # M13: Redact personal/session/remove_active snapshots immediately on apply so personal text does not linger!
    if cur.get("source_scope") in ("personal", "session") or kind == "remove_active":
        return _redact_snapshot(conn, request_id)
    return dict(updated)


def expire_memory_change_in_tx(conn, request_id: str) -> dict[str, Any]:
    row = conn.execute(
        "select * from memory_change_request where request_id = %s for update",
        (request_id,),
    ).fetchone()
    if not row:
        raise HTTPException(404, "unknown memory change request")
    if row["status"] != "pending":
        return dict(row)
    conn.execute(
        """
        update memory_change_request
        set status = 'expired',
            decision_reason = 'expired before decision',
            updated_at = now()
        where request_id = %s
        """,
        (request_id,),
    )
    return _redact_snapshot(conn, request_id)


def cancel_memory_change_in_tx(conn, request_id: str, *, actor: str, reason: str = "") -> dict[str, Any]:
    row = conn.execute(
        "select * from memory_change_request where request_id = %s for update",
        (request_id,),
    ).fetchone()
    if not row:
        raise HTTPException(404, "unknown memory change request")
    if row["status"] != "pending":
        raise HTTPException(409, f"cannot cancel request in status {row['status']}")
    # M13: Global/division memory.manage admins may ONLY cancel division-scoped requests, NEVER another user's personal requests!
    can_admin_cancel = (
        row.get("target_scope") == "division"
        and bool(row.get("target_division_id"))
        and can(conn, actor, "memory.manage", row.get("target_division_id"))
    )
    if row["requested_by"] != actor and not can_admin_cancel:
        raise HTTPException(403, "only the requester or a division memory manager can cancel this request")
    act_as(conn, actor)
    conn.execute(
        """
        update memory_change_request
        set status = 'cancelled',
            decision_reason = %s,
            updated_at = now()
        where request_id = %s
        """,
        ((reason or "cancelled by requester").strip()[:500], request_id),
    )
    return _redact_snapshot(conn, request_id)


def _open_memory_changes(conn) -> list[dict]:
    return conn.execute(
        """select request_id as id, status || ':' || current_stage as rev
           from memory_change_request
           where status in ('pending', 'approved')
           order by created_at"""
    ).fetchall()


supervise("memory_change", open=_open_memory_changes)


# ---------------------------------------------------------------- Periodic Hygiene & Embeddings Jobs


@periodic("memory-hygiene", seconds=3600)
def run_memory_hygiene(conn) -> int:
    """Expire unreinforced candidates (>30d), valid_until memories, cold session memories (>14d idle),
    stale embeddings, and timed-out memory_change_requests (H5: system_memory_op + per-step savepoints)."""
    changed = 0
    conn.execute("select set_config('conclave.system_memory_op', '1', true)")

    with conn.transaction():
        cand = conn.execute(
            """
            update memory
            set status = 'expired', updated_at = now(), updated_by = 'system'
            where status = 'candidate'
              and updated_at < now() - make_interval(days => %s)
            returning memory_id
            """,
            (CANDIDATE_EXPIRY_DAYS,),
        ).fetchall()
        changed += len(cand)

    with conn.transaction():
        vu = conn.execute(
            """
            update memory
            set status = 'expired', updated_at = now(), updated_by = 'system'
            where status = 'active'
              and valid_until is not null
              and valid_until <= now()
            returning memory_id
            """
        ).fetchall()
        changed += len(vu)

    with conn.transaction():
        sess = conn.execute(
            """
            update memory m
            set status = 'expired', updated_at = now(), updated_by = 'system'
            where m.scope = 'session'
              and m.status = 'active'
              and m.updated_at < now() - make_interval(days => %s)
              and not exists (
                select 1 from message msg
                where msg.space_id = m.space_id
                  and msg.created_at >= now() - make_interval(days => %s)
              )
            returning m.memory_id
            """,
            (SESSION_MEMORY_IDLE_DAYS, SESSION_MEMORY_IDLE_DAYS),
        ).fetchall()
        changed += len(sess)

    # L12: Prune embeddings for expired/removed/superseded memories.
    with conn.transaction():
        delete_stale_memory_embeddings(conn)

    # Backup expiry for memory_change_request rows if Temporal was unavailable.
    stale_reqs = conn.execute(
        """
        select request_id from memory_change_request
        where status = 'pending'
          and created_at + make_interval(hours => coalesce(ttl_hours, 168)) <= now()
        limit 50
        """
    ).fetchall()
    for sr in stale_reqs:
        with conn.transaction():
            expire_memory_change_in_tx(conn, sr["request_id"])
            changed += 1

    return changed


@periodic("memory-embeddings", seconds=30, needs_tx=False)
def run_memory_embeddings_backfill(db) -> int:
    """Asynchronously embed newly created or updated active/candidate memories OUTSIDE DB transactions (M7)."""
    return embed_pending_memories_with_db(db, batch_size=24)
