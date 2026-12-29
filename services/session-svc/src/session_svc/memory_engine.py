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
from datetime import UTC, datetime, timedelta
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

from .compliance import expire_wall_crossings, has_active_wall_crossing
from .content_guard import classify_and_check_room_content
from .epochs import epoch_info
from .features import is_feature_enabled
from .helpers import _context_label_set, _principal, _space, act_as, task_has_untrusted_reads
from .jobs import periodic
from .live import hub
from .memory_embedder import embed_pending_memories, resolve_memory_embedder, to_pgvector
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
MAX_DIRECTORY_ITEMS = 30
MAX_RECALLED_ITEMS = 6
MIN_RECALL_RRF_SCORE = 0.008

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
    return hashlib.sha256(f"{title}\n{body}".encode("utf-8")).hexdigest()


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


def _norm_quote(text: str) -> str:
    s = re.sub(r"[\x00-\x1f\x7f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]+", " ", text or "")
    return re.sub(r"\s+", " ", s).strip().lower()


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
    source_message_id: str | None = None,
    source_steer_id: str | None = None,
    min_epoch: int = 0,
    max_epoch: int | None = None,
) -> dict[str, Any] | None:
    """Deterministically verify that ``quote`` is a verbatim substring of a non-bridged message or steer
    authored directly by ``requester_id`` in ``space_id`` within ``[min_epoch, max_epoch]``.

    Returns the matching ``message`` row when verified, or ``None`` if verification fails.
    """
    nq = _norm_quote(quote)
    if len(nq) < 6:
        return None

    params: list[Any] = [space_id, requester_id, int(min_epoch)]
    clauses = [
        "space_id = %s",
        "author = %s",
        "epoch >= %s",
        "kind in ('task', 'chat', 'steer')",
        "coalesce((body->>'via_bridge')::boolean, false) = false",
        "coalesce((body->>'shared_from') is null, true) = true",
        "coalesce((body->>'untrusted')::boolean, false) = false",
    ]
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
        limit 60
        """,
        tuple(params),
    ).fetchall()
    for r in rows:
        txt = _norm_quote(_message_plain_text(r))
        if nq in txt:
            return dict(r)
    return None


def _is_teams_bridged(conn, space_id: str) -> bool:
    return (
        conn.execute(
            """select 1 from channel_binding
               where space_id = %s and provider = 'teams' and enabled and deleted_at is null
               limit 1""",
            (space_id,),
        ).fetchone()
        is not None
    )


def member_divisions(conn, viewer: str, person: dict[str, Any] | None = None) -> set[str]:
    """Divisions a viewer holds barrier-valid membership/admission in (strictly group + barrier checks, no admin bypass)."""
    expire_wall_crossings(conn, principal_id=viewer)
    if person is None:
        person = conn.execute("select * from principal where principal_id = %s", (viewer,)).fetchone()
    if not person or not person.get("active", True):
        return set()
    divs: set[str] = set()
    for r in conn.execute(
        """
        select distinct s.division_id
        from space_member sm
        join space s on s.space_id = sm.space_id
        where sm.principal_id = %s and s.kind = 'division' and s.division_id is not null
        """,
        (viewer,),
    ).fetchall():
        divs.add(r["division_id"])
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
        crossed = has_active_wall_crossing(conn, viewer, sp["space_id"])
        return authorize_join(
            person_b, sp, barriers, qualifies, has_wall_crossing=crossed, conflict_pairs=conflicts
        ).allowed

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
            """select 1 from memory_share
               where memory_id = %s and recipient_id = %s and status in ('offered', 'accepted', 'muted')
               limit 1""",
            (mem["memory_id"], viewer),
        ).fetchone()
        return sh is not None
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
    has_teams = _is_teams_bridged(conn, sp_id)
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
        # Private room: strict intersection across all active non-service members, suppressed on Teams-bridged rooms.
        if not has_teams:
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
            if has_teams:
                _add_exclusion(rd, "Suppressed in Teams-bridged rooms")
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

    # 4. Accepted live shares (`memory_share`) with version-pinned re-acceptance on directive edits.
    share_rows = conn.execute(
        """
        select m.*, sh.share_id, sh.owner_id as share_owner_id, sh.accepted_version, sh.accepted_sha256,
               sh.accepted_title, sh.accepted_body, sh.accepted_authority,
               coalesce(p.display_name, sh.owner_id) as created_by_name,
               coalesce(u.hit_count, 0) as hit_count, u.last_used_at
        from memory_share sh
        join memory m on m.memory_id = sh.memory_id
        left join principal p on p.principal_id = sh.owner_id
        left join memory_usage u on u.memory_id = m.memory_id
        where sh.recipient_id = %s
          and sh.status = 'accepted'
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


def _build_or_tsquery(query: str) -> str:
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
    if not unique:
        return ""
    return " | ".join(unique)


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
) -> list[dict[str, Any]]:
    """Rank strictly pre-filtered ``eligible`` memories via Reciprocal Rank Fusion:
    1. OR-scored stemmed + simple FTS over ``title || keywords || body`` (`memory.tsv`)
    2. ``pg_trgm`` word/full similarity for codes, tickers, acronyms, and typos
    3. Exact post-filter cosine scan over ``memory_embedding`` (100% recall, zero HNSW filter starvation)
    4. Scope prior + human-confirmed prior + mild recency decay on fact/reference only
    """
    if not eligible:
        return []
    q = (query or "").strip()
    by_id = {m["memory_id"]: m for m in eligible}
    ids = list(by_id.keys())

    if not q:
        # Without a query, rank by scope prior + authority + recency.
        ranked = sorted(
            eligible,
            key=lambda m: (
                -_SCOPE_PRIOR.get(m.get("effective_scope") or m.get("scope") or "division", 1.0),
                0 if m.get("authority") == "directive" else 1,
                -(m.get("updated_at") or m.get("created_at") or datetime.now(UTC)).timestamp(),
            ),
        )
        return [{**m, "score": 1.0} for m in ranked[:limit]]

    # Lane 1: Stemmed + simple OR-scored FTS.
    fts_ranks: dict[str, int] = {}
    tsq = _build_or_tsquery(q)
    if tsq:
        fts_rows = conn.execute(
            """
            select m.memory_id,
                   greatest(
                     ts_rank_cd(m.tsv, to_tsquery('pg_catalog.english', %s), 32),
                     ts_rank_cd(m.tsv, to_tsquery('pg_catalog.simple', %s), 32)
                   ) as rnk
            from memory m
            where m.memory_id = any(%s)
              and (
                m.tsv @@ to_tsquery('pg_catalog.english', %s)
                or m.tsv @@ to_tsquery('pg_catalog.simple', %s)
              )
            order by rnk desc, m.updated_at desc
            """,
            (tsq, tsq, ids, tsq, tsq),
        ).fetchall()
        for idx, r in enumerate(fts_rows, start=1):
            if float(r["rnk"] or 0.0) > 0:
                fts_ranks[r["memory_id"]] = idx

    # Lane 2: pg_trgm similarity (great for tickers, codes, acronyms, typos).
    trgm_ranks: dict[str, int] = {}
    q_clip = q[:240]
    trgm_rows = conn.execute(
        """
        select m.memory_id,
               greatest(
                 word_similarity(%s, m.title),
                 word_similarity(%s, m.title || ' ' || m.body),
                 similarity(%s, m.subject_key)
               ) as sim
        from memory m
        where m.memory_id = any(%s)
        order by sim desc, m.updated_at desc
        """,
        (q_clip, q_clip, q_clip, ids),
    ).fetchall()
    trgm_idx = 0
    for r in trgm_rows:
        if float(r["sim"] or 0.0) >= 0.24:
            trgm_idx += 1
            trgm_ranks[r["memory_id"]] = trgm_idx

    # Lane 3: Exact post-filter cosine scan over memory_embedding (no HNSW index needed!).
    vec_ranks: dict[str, int] = {}
    vec_sims: dict[str, float] = {}
    if query_embedding is None:
        emb = resolve_memory_embedder(conn)
        if emb is not None:
            try:
                vecs = emb.embed([q])
                if vecs:
                    query_embedding = vecs[0]
                    embedding_model_id = emb.model_id
            except Exception:
                query_embedding = None
    if query_embedding and embedding_model_id:
        vec_rows = conn.execute(
            """
            select e.memory_id, 1.0 - (e.embedding <=> %s::vector) as cos_sim
            from memory_embedding e
            where e.memory_id = any(%s)
              and e.model_id = %s
              and e.dims = %s
            order by e.embedding <=> %s::vector asc
            """,
            (to_pgvector(query_embedding), ids, embedding_model_id, len(query_embedding), to_pgvector(query_embedding)),
        ).fetchall()
        v_idx = 0
        for r in vec_rows:
            sim = float(r["cos_sim"] or 0.0)
            if sim >= 0.28:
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
    """Stamp IFC labels, taint metadata, and unaudited usage hit counter for one surfaced memory."""
    lids = list(mem.get("label_ids") or [])
    if not lids:
        lids = [int(intern_label(conn, Label.of([], [])))]
    eff_scope = mem.get("effective_scope") or mem.get("scope") or "space"
    # Privacy invariant: personal/shared memories surfaced in a shared room are marked private_to_owner
    # so public room message.body.sources never exposes their existence or titles to teammates!
    private_owner = (
        mem.get("owner_id") or task["requested_by"]
        if (eff_scope in ("personal", "shared") and space["kind"] != "personal")
        else None
    )
    ev: dict[str, Any] = {
        "kind": "memory",
        "memory_id": mem["memory_id"],
        "scope": eff_scope,
        "authority": mem.get("authority") or "data",
        "memory_kind": mem.get("kind") or "reference",
        "title": mem.get("title") or "Memory",
        "text": (mem.get("body") or "")[:2000],
        "created_by": mem.get("created_by_name") or mem.get("created_by") or "",
        "untrusted": bool(mem.get("untrusted", False)),
    }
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


def build_task_memory_context(
    conn,
    *,
    task: dict[str, Any],
    space: dict[str, Any],
    epoch_row: dict[str, Any] | None,
    prompt: str = "",
    autonomous_enabled: bool = True,
) -> dict[str, Any]:
    """Build the 4-lane cache-friendly memory context pack for an active task.

    Zero silent Turn-0 taint escalation:
    - Autonomous lanes (`standing_corrections`, `active_directives`, `directory`, `recalled`) NEVER push
      `untrusted=True` rows or rows whose `label_ids` would exceed the task's current baseline label set.
    - Explicitly human-pinned room notes (`scope='space', pinned=True`) remain surfaced in `pinned_room_notes`
      (honoring Decision #9 and existing room-pin behavior).
    - Label-raising or untrusted eligible memories remain discoverable via `memory__search` + `memory__read`.
    - `read_log` is written ONLY for surfaced full memories (`standing_corrections`, `active_directives`,
      `pinned_room_notes`, `recalled`), NEVER for directory-only titles or suppressed lanes.
    """
    permitted = set(epoch_row["permitted_label_ids"]) if epoch_row else set()
    eligible, _ = eligible_memories_for_context(
        conn,
        space=space,
        acting_user=task["requested_by"],
        epoch_num=int(task["epoch"]),
        permitted_label_ids=permitted,
        thread_root_id=task.get("thread_root_id"),
    )

    if not autonomous_enabled:
        pinned_only = [
            m for m in eligible
            if (m.get("effective_scope") or m.get("scope")) == "space"
            and bool(m.get("pinned"))
        ][:10]
        for m in pinned_only:
            record_memory_read(conn, task, space, m)
        return {
            "standing_corrections": [],
            "active_directives": [],
            "pinned_room_notes": [_serialize_runtime_memory(m) for m in pinned_only],
            "directory": [],
            "recalled": [],
            "eligible_count": len(pinned_only),
            "has_restricted_discoverable": False,
            "autonomous_memory_enabled": False,
        }

    # Current task baseline labels (existing read_log labels) — automatic pushes never raise beyond this set.
    baseline_labels = set(_context_label_set(conn, task))

    def _safe_for_auto_push(m: dict[str, Any]) -> bool:
        if m.get("untrusted"):
            return False
        m_lids = set(m.get("label_ids") or [])
        return m_lids <= baseline_labels

    used_ids: set[str] = set()

    # Lane 3 (Trusted): Standing session corrections (directive, non-untrusted, non-label-raising).
    standing_raw = [
        m for m in eligible
        if (m.get("effective_scope") or m.get("scope")) == "session"
        and m.get("authority") == "directive"
        and _safe_for_auto_push(m)
    ][:MAX_STANDING_CORRECTIONS]
    used_ids.update(m["memory_id"] for m in standing_raw)

    # Lane 1 (Stable, cached): Core verified directives (division + personal + shared, deterministically sorted).
    directives_raw = sorted(
        [
            m for m in eligible
            if m["memory_id"] not in used_ids
            and m.get("authority") == "directive"
            and (m.get("effective_scope") or m.get("scope")) in ("division", "personal", "shared", "space")
            and _safe_for_auto_push(m)
        ],
        key=lambda m: (
            {"division": 0, "space": 1, "personal": 2, "shared": 3}.get(m.get("effective_scope") or m.get("scope") or "", 9),
            m["memory_id"],
        ),
    )[:MAX_ACTIVE_DIRECTIVES]
    used_ids.update(m["memory_id"] for m in directives_raw)

    # Lane 3 (Room Pins): Human-pinned space notes (preserving existing pin semantics & taint propagation).
    pinned_raw = [
        m for m in eligible
        if m["memory_id"] not in used_ids
        and (m.get("effective_scope") or m.get("scope")) == "space"
        and bool(m.get("pinned"))
    ][:10]
    used_ids.update(m["memory_id"] for m in pinned_raw)

    # Lane 4 (Volatile tail): Per-turn hybrid-ranked push for remaining safe-to-push memories.
    remaining_safe = [m for m in eligible if m["memory_id"] not in used_ids and _safe_for_auto_push(m)]
    recalled_raw = (
        rank_memories_hybrid(conn, remaining_safe, prompt, limit=MAX_RECALLED_ITEMS, min_score=MIN_RECALL_RRF_SCORE)
        if prompt.strip() and remaining_safe
        else []
    )
    recalled_ids = {m["memory_id"] for m in recalled_raw}

    # Lane 2 (Stable, cached): Eligible Memory Directory (compact index of remaining non-label-raising memories,
    # deterministically sorted so prompt cache stays warm across turns!).
    directory_raw = sorted(
        [m for m in remaining_safe if m["memory_id"] not in recalled_ids],
        key=lambda m: (m.get("effective_scope") or m.get("scope") or "", m["memory_id"]),
    )[:MAX_DIRECTORY_ITEMS]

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
        "eligible_count": len(eligible),
        "has_restricted_discoverable": any(not _safe_for_auto_push(m) for m in eligible if m["memory_id"] not in used_ids),
        "autonomous_memory_enabled": True,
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

    clean_title = clean_memory_title(title)
    clean_body = clean_memory_body(body)
    if not clean_body:
        raise HTTPException(400, "memory body cannot be empty")
    if not clean_title:
        clean_title = clean_memory_title(clean_body.splitlines()[0])[:90] or "Saved memory"
    assert_no_secrets(clean_title, clean_body, quote)

    subj = normalize_subject_key(subject_key)
    kws = clean_keywords(keywords)

    # Deterministic quote verification against requester's own non-bridged message/steer within visible epoch bounds.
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
            source_message_id=source_message_id,
            source_steer_id=source_steer_id,
            min_epoch=quote_min_epoch,
            max_epoch=int(task["epoch"]),
        )
        if quote.strip()
        else None
    )

    task_untrusted = task_has_untrusted_reads(conn, task["root_task_id"], exempt_history=True)
    if verified_msg is not None:
        # Quote-verified: eligible for `directive` authority, inherits ONLY the source message's labels!
        labels = list(verified_msg.get("label_ids") or [])
        mem_untrusted = False
        authority = "directive" if kind in ("correction", "preference", "procedure") else "data"
    else:
        # Unverified / paraphrased: STRICTLY `data` authority, inherits full task read_log labels & untrusted flag!
        labels = sorted(set(_context_label_set(conn, task)))
        mem_untrusted = bool(task_untrusted)
        authority = "data"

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
    if scope == "session":
        # Same-session corrections activate immediately if verified; unverified session notes stay data/active.
        status = "active"
    elif explicit_permanent and verified_msg is not None:
        # Explicit "always / remember / from now on" verified from requester activates immediately (with Undo).
        status = "active"
    else:
        # Inferred preference or unverified personal heuristic stages in candidate reinforcement buffer.
        status = "candidate"
        authority = "data"

    act_as(conn, requester)

    # Candidate reinforcement across distinct sessions (`N = 2` -> graduation_ready).
    if status == "candidate" and subj:
        existing_cand = conn.execute(
            """
            select * from memory
            where scope = 'personal' and owner_id = %s and subject_key = %s and status = 'candidate'
            order by updated_at desc limit 1
            """,
            (requester, subj),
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
                message_id=verified_msg["message_id"] if verified_msg else source_message_id,
                task_id=task["task_id"],
                steer_id=source_steer_id,
                speaker_id=requester if verified_msg else None,
                quote=quote.strip() if verified_msg else "",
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
                    body=f"\"{clean_title}\" came up in {distinct_sessions} separate sessions. Confirm it in Memories to apply it automatically.",
                    severity="action",
                    space_id=space["space_id"],
                    label_ids=labels,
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

    # Check for exact-content dedup or subject_key contradiction superseding on active memories.
    superseded_id: str | None = None
    if status == "active" and subj:
        if scope == "session":
            prior = conn.execute(
                """
                select * from memory
                where scope = 'session' and space_id = %s and owner_id = %s
                  and subject_key = %s and status = 'active'
                  and coalesce(thread_root_id, '') = coalesce(%s, '')
                order by updated_at desc limit 1
                """,
                (space["space_id"], requester, subj, task.get("thread_root_id")),
            ).fetchone()
        else:
            prior = conn.execute(
                """
                select * from memory
                where scope = 'personal' and owner_id = %s
                  and subject_key = %s and status = 'active'
                order by updated_at desc limit 1
                """,
                (requester, subj),
            ).fetchone()
        if prior:
            new_sha = compute_memory_sha256(clean_title, clean_body)
            if prior["body_sha256"] == new_sha:
                # Identical memory already active — just record reinforcement evidence.
                add_memory_evidence(
                    conn,
                    memory_id=prior["memory_id"],
                    kind="reinforcement",
                    space_id=space["space_id"],
                    message_id=verified_msg["message_id"] if verified_msg else source_message_id,
                    task_id=task["task_id"],
                    steer_id=source_steer_id,
                    speaker_id=requester if verified_msg else None,
                    quote=quote.strip() if verified_msg else "",
                    label_ids=labels,
                )
                return {
                    **dict(prior),
                    "action": "deduplicated",
                    "quote_verified": verified_msg is not None,
                    "distinct_sessions": count_distinct_evidence_sessions(conn, prior["memory_id"]),
                    "graduation_ready": False,
                }
            if supersede_existing and verified_msg is not None:
                superseded_id = prior["memory_id"]
                conn.execute(
                    "update memory set status = 'superseded', updated_at = now(), updated_by = %s where memory_id = %s",
                    (requester, superseded_id),
                )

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
            verified_msg["message_id"] if verified_msg else source_message_id,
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
        kind="quote" if verified_msg is not None else "agent_note",
        space_id=space["space_id"],
        message_id=verified_msg["message_id"] if verified_msg else source_message_id,
        task_id=task["task_id"],
        steer_id=source_steer_id,
        speaker_id=requester if verified_msg else None,
        quote=quote.strip() if verified_msg else "",
        label_ids=labels,
    )
    if scope == "session":
        hub.publish_space_event(
            space["space_id"], "memory", epoch=int(task["epoch"]), vis_epoch=int(task["epoch"]), vis_labels=labels, conn=conn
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


def _redact_declined_snapshot(conn, request_id: str) -> None:
    """Erase frozen memory body on decline/cancel/expiry while keeping snapshot_sha256 for audit."""
    conn.execute(
        """
        update memory_change_request
        set snapshot_title = '',
            snapshot_body = '',
            snapshot_keywords = '{}'::text[],
            updated_at = now()
        where request_id = %s
        """,
        (request_id,),
    )


def can_decide_memory_change_stage(conn, req_row: dict[str, Any], principal_id: str) -> tuple[bool, str | None]:
    return can_decide_staged_request(
        conn,
        req_row,
        principal_id,
        allow_self_approve=bool(req_row.get("allow_self_approve", False)),
        division_id=req_row.get("target_division_id"),
        space_id=req_row.get("target_space_id"),
        scoped_roles=True,
        self_deny_msg="separation of duties: requester cannot approve their own memory change request",
    )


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
          snapshot_sha256, snapshot_version, rationale, requested_by,
          source_task_id, untrusted_source, stages, current_stage,
          allow_self_approve, reminder_hours, ttl_hours, status
        )
        values (
          %s, 'remove_active', %s, %s,
          %s, %s, %s, %s,
          %s, %s, %s, %s,
          %s, %s, %s, %s,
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

    assert_no_secrets(mem["title"], mem["body"])
    mine = set(viewer_permitted(conn, actor))
    if mem.get("label_ids") and not label_set_readable(mem["label_ids"], mine):
        raise HTTPException(403, "actor lacks required label entitlements")

    t_scope: str | None = None
    t_space: str | None = None
    t_div: str | None = None
    stages: list[dict[str, Any]] = []
    allow_self = False

    if request_kind == "upgrade_room_directive":
        if mem["scope"] != "space" or not mem.get("space_id"):
            raise HTTPException(400, "only room-scoped notes can be upgraded to a room directive")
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
            # Solo room: no second member exists; apply immediately.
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
        sp = _space(conn, target_space_id, for_update=False)
        if sp.get("closed_by"):
            raise HTTPException(409, "target room is closed")
        is_member = conn.execute(
            "select 1 from space_member where space_id = %s and principal_id = %s",
            (target_space_id, actor),
        ).fetchone()
        if not is_member:
            raise HTTPException(403, "not a member of target room")
        # Full DLP & epoch label check against target room!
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
            # Publishing plain data note (or into a solo room) applies immediately as a room memory!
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
                    bool(mem.get("untrusted", False)),
                    mem["kind"],
                    target_authority,
                    mem.get("subject_key") or "",
                    list(mem.get("keywords") or []),
                    actor,
                ),
            ).fetchone()
            _record_version(conn, dict(inserted), edited_by=actor, change_note=f"Published from {memory_id}")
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
        # Locked Decision #9: Refuse ANY labelled memory (or DLP-matched sensitive text) for division publication!
        if mem.get("label_ids"):
            raise HTTPException(
                403,
                "Labelled or restricted memories cannot be published to a division. Create an unlabelled version first.",
            )
        if mem.get("untrusted"):
            raise HTTPException(
                403,
                "Untrusted memories derived from external data cannot be published to a division.",
            )
        # Screen against firm/group DLP rules so sensitive deal names cannot sneak into a division memory.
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
          snapshot_sha256, snapshot_version, rationale, requested_by,
          untrusted_source, stages, current_stage, allow_self_approve,
          reminder_hours, ttl_hours, status
        )
        values (
          %s, %s, %s, %s,
          %s, %s, %s,
          %s, %s,
          %s, %s, %s, %s,
          %s, %s, %s, %s,
          false, %s::jsonb, 0, %s,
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
            (rationale or "").strip()[:500],
            actor,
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
    targets = resolve_target_principals(
        conn,
        stage,
        division_id=req_row.get("target_division_id"),
        space_id=req_row.get("target_space_id"),
        scoped_roles=True,
    )
    if not req_row.get("allow_self_approve"):
        targets = [p for p in targets if p != req_row["requested_by"]]
    if not targets:
        return []
    kind = req_row["request_kind"]
    prefix = "Reminder: " if reminder else ""
    if kind == "remove_active":
        title = f"{prefix}Approve agent memory removal"
        warn = " (Flagged: run read untrusted external data)" if req_row.get("untrusted_source") else ""
        body = f"An agent proposed removing \"{req_row.get('snapshot_title') or 'a memory'}\"{warn}."
    elif kind == "upgrade_room_directive":
        title = f"{prefix}Confirm room-wide memory directive"
        body = f"Confirm promoting \"{req_row.get('snapshot_title') or 'room note'}\" into a shared room directive."
    elif kind == "publish_division":
        title = f"{prefix}Approve division memory publication"
        body = f"Review and approve publishing \"{req_row.get('snapshot_title') or 'memory'}\" to the division."
    else:
        title = f"{prefix}Approve room memory publication"
        body = f"Review and approve publishing \"{req_row.get('snapshot_title') or 'memory'}\" to the room."
    notify(
        conn,
        targets,
        kind="memory_change_request",
        title=title,
        body=body,
        severity="action",
        space_id=req_row.get("target_space_id"),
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

    # Require SHA-256 attestation when approving publication or room directive upgrade.
    if allow and req["request_kind"] in ("publish_division", "publish_space", "upgrade_room_directive"):
        if not reviewed_sha256 or reviewed_sha256.strip() != req["snapshot_sha256"]:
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
        updated = conn.execute(
            """
            update memory_change_request
            set stages = %s::jsonb,
                status = 'declined',
                decision_reason = %s,
                updated_at = now()
            where request_id = %s
            returning *
            """,
            (json.dumps(stages), (reason or "").strip()[:500], request_id),
        ).fetchone()
        _redact_declined_snapshot(conn, request_id)
        return dict(updated)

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

    # All stages approved: mark approved and apply atomically!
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
    kind = cur["request_kind"]
    applied_mid: str | None = None

    if kind == "remove_active":
        mid = cur.get("source_memory_id")
        if mid:
            mem = conn.execute("select * from memory where memory_id = %s for update", (mid,)).fetchone()
            if mem:
                conn.execute(
                    "update memory set status = 'removed', updated_at = now(), updated_by = %s where memory_id = %s",
                    (actor, mid),
                )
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

    elif kind == "upgrade_room_directive":
        mid = cur.get("source_memory_id")
        mem = conn.execute("select * from memory where memory_id = %s for update", (mid,)).fetchone() if mid else None
        if not mem or mem["status"] != "active" or mem["body_sha256"] != cur["snapshot_sha256"]:
            # Memory changed or was deleted after request creation — cancel cleanly so stale approval never applies!
            updated = conn.execute(
                "update memory_change_request set status = 'cancelled', decision_reason = 'source memory changed before approval', updated_at = now() where request_id = %s returning *",
                (request_id,),
            ).fetchone()
            _redact_declined_snapshot(conn, request_id)
            return dict(updated)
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
            updated = conn.execute(
                "update memory_change_request set status = 'cancelled', decision_reason = 'target room unavailable or closed', updated_at = now() where request_id = %s returning *",
                (request_id,),
            ).fetchone()
            _redact_declined_snapshot(conn, request_id)
            return dict(updated)
        src_labels: list[int] = []
        if cur.get("source_memory_id"):
            src_row = conn.execute(
                "select label_ids from memory where memory_id = %s",
                (cur["source_memory_id"],),
            ).fetchone()
            if src_row:
                src_labels = list(src_row.get("label_ids") or [])
        try:
            pub_labels = classify_and_check_room_content(
                conn,
                space=sp,
                actor=None,
                texts=[cur["snapshot_title"], cur["snapshot_body"], *list(cur.get("snapshot_keywords") or [])],
                existing_label_ids=src_labels,
                epoch=int(sp["current_epoch"]),
                enforce_actor=False,
                enforce_epoch=True,
                enforce_epoch_on_existing=True,
                include_space_admission=True,
            )
        except HTTPException:
            updated = conn.execute(
                "update memory_change_request set status = 'cancelled', decision_reason = 'memory labels exceed target room scope on apply', updated_at = now() where request_id = %s returning *",
                (request_id,),
            ).fetchone()
            _redact_declined_snapshot(conn, request_id)
            return dict(updated)
        ep = epoch_info(conn, sp_id, int(sp["current_epoch"]))
        if not ep or not label_set_readable(pub_labels, set(ep["permitted_label_ids"])):
            updated = conn.execute(
                "update memory_change_request set status = 'cancelled', decision_reason = 'memory labels exceed target room scope on apply', updated_at = now() where request_id = %s returning *",
                (request_id,),
            ).fetchone()
            _redact_declined_snapshot(conn, request_id)
            return dict(updated)
        applied_mid = new_id("mem")
        inserted = conn.execute(
            """
            insert into memory (
              memory_id, space_id, epoch, label_ids, title, body, created_by, pinned, untrusted,
              scope, owner_id, division_id, kind, authority, status, subject_key, keywords,
              version, origin, updated_by
            )
            values (%s, %s, %s, %s, %s, %s, %s, true, false, 'space', null, null, %s, %s, 'active', %s, %s, 1, 'published', %s)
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
                cur["target_kind"],
                cur["target_authority"],
                cur["snapshot_subject_key"],
                list(cur.get("snapshot_keywords") or []),
                actor,
            ),
        ).fetchone()
        _record_version(conn, dict(inserted), edited_by=actor, change_note=f"Published to room ({request_id})")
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
            updated = conn.execute(
                "update memory_change_request set status = 'cancelled', decision_reason = 'target division no longer exists', updated_at = now() where request_id = %s returning *",
                (request_id,),
            ).fetchone()
            _redact_declined_snapshot(conn, request_id)
            return dict(updated)
        # Re-check DLP before final write (defense in depth).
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
            updated = conn.execute(
                "update memory_change_request set status = 'cancelled', decision_reason = 'DLP detected restricted content on apply', updated_at = now() where request_id = %s returning *",
                (request_id,),
            ).fetchone()
            _redact_declined_snapshot(conn, request_id)
            return dict(updated)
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
    updated = conn.execute(
        """
        update memory_change_request
        set status = 'expired',
            decision_reason = 'expired before decision',
            updated_at = now()
        where request_id = %s
        returning *
        """,
        (request_id,),
    ).fetchone()
    _redact_declined_snapshot(conn, request_id)
    return dict(updated)


def cancel_memory_change_in_tx(conn, request_id: str, *, actor: str, reason: str = "") -> dict[str, Any]:
    row = conn.execute(
        "select * from memory_change_request where request_id = %s for update",
        (request_id,),
    ).fetchone()
    if not row:
        raise HTTPException(404, "unknown memory change request")
    if row["status"] != "pending":
        raise HTTPException(409, f"cannot cancel request in status {row['status']}")
    if row["requested_by"] != actor and not can(conn, actor, "memory.manage", row.get("target_division_id")):
        raise HTTPException(403, "only the requester or a memory manager can cancel this request")
    act_as(conn, actor)
    updated = conn.execute(
        """
        update memory_change_request
        set status = 'cancelled',
            decision_reason = %s,
            updated_at = now()
        where request_id = %s
        returning *
        """,
        ((reason or "cancelled by requester").strip()[:500], request_id),
    ).fetchone()
    _redact_declined_snapshot(conn, request_id)
    return dict(updated)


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
    and timed-out memory_change_requests."""
    changed = 0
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

    # Retire session memories whose space has had no message/task activity for SESSION_MEMORY_IDLE_DAYS.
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
        expire_memory_change_in_tx(conn, sr["request_id"])
        changed += 1

    return changed


@periodic("memory-embeddings", seconds=30)
def run_memory_embeddings_backfill(conn) -> int:
    """Asynchronously embed newly created or updated active/candidate memories."""
    return embed_pending_memories(conn, batch_size=24)
