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

import re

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


_EXPLICIT_PERMANENT_RE = re.compile(
    r"(?i)\b(?:"
    r"always|never|from now on|going forward|permanently|every time|in future|across sessions|by default"
    r"|remember\s+(?:that|to|this|my)\b"
    r"|save\s+(?:this|that)\s+(?:as\s+a\s+)?(?:preference|memory|rule|default)"
    r"|don'?t\s+ever"
    r")\b"
)


_SECRET_PATTERNS = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bsk-or-v1-[A-Za-z0-9]{16,}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    re.compile(
        r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|bearer\s+token|password)\s*[:=]\s*['\"]?[A-Za-z0-9_./+=-]{12,}"
    ),
)


_TOKEN_RE = re.compile(r"[a-z0-9]{2,}", re.IGNORECASE)


_SUBJECT_KEY_RE = re.compile(r"[^a-z0-9._-]+")


_STOPWORDS = frozenset(
    {
        "the",
        "and",
        "for",
        "that",
        "this",
        "with",
        "from",
        "have",
        "been",
        "were",
        "will",
        "into",
        "over",
        "under",
        "about",
        "after",
        "before",
        "their",
        "there",
        "these",
        "those",
        "which",
        "where",
        "while",
        "would",
        "could",
        "should",
        "what",
        "when",
        "your",
        "ours",
        "please",
        "make",
        "sure",
        "also",
        "just",
        "than",
        "then",
        "they",
        "them",
        "some",
        "more",
        "most",
        "very",
        "only",
        "can",
        "are",
        "was",
        "not",
        "but",
        "all",
        "any",
        "our",
        "out",
        "use",
        "using",
    }
)
