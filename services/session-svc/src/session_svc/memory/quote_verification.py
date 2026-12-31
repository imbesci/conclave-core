from __future__ import annotations

from typing import Any

from conclave_labels import Label
from conclave_policy import intern_label

from session_svc.governance.content_guard.admission import space_admission_labels
from session_svc.memory.memory_rules import _EXPLICIT_PERMANENT_RE
from session_svc.memory.quote_extraction import _extract_verbatim_quote_with_clauses
from session_svc.memory.text_safety import _norm_quote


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
        where {" and ".join(clauses)}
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
