from __future__ import annotations

from typing import Any

from conclave_service import new_id
from fastapi import HTTPException

from session_svc.features.evaluation import is_feature_enabled
from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.memory.memory_rules import REPETITION_GRADUATION_SESSIONS, VALID_KINDS
from session_svc.memory.quote_verification import (
    _task_has_shared_or_teammate_exposure,
)
from session_svc.memory.reinforcement.confirming import (
    _find_same_candidate,
    _notify_memory_saved,
    _notify_ready_for_review,
    _refuse_removal_request,
    _reinforce_candidate,
    _verified_quote,
)
from session_svc.memory.reinforcement.replacing import ReplaceExisting
from session_svc.memory.reinforcement.row_checks import RowChecks
from session_svc.memory.reinforcement.source import Source
from session_svc.memory.reinforcement.wording import Wording, choose_wording
from session_svc.memory.text_safety import (
    assert_no_secrets,
    clean_keywords,
    clean_memory_body,
    clean_memory_title,
    normalize_subject_key,
)
from session_svc.memory.versions import _record_version, count_distinct_evidence_sessions
from session_svc.spaces.membership.acting_for import act_as
from session_svc.spaces.membership.untrusted_reads import task_has_untrusted_reads


def _reinforce_same_candidate(
    conn,
    task: dict[str, Any],
    requester: str,
    wording: Wording,
    source: Source,
    *,
    kind: str,
    subject_key: str,
    keywords: list[str],
) -> dict[str, Any] | None:
    existing = _find_same_candidate(conn, kind, requester, wording.body, subject_key, wording.title)
    if not existing:
        return None
    merged_labels = sorted(set(existing["label_ids"] or []) | set(wording.labels))
    merged_keywords = clean_keywords(list(existing.get("keywords") or []) + keywords)
    updated = _reinforce_candidate(
        conn,
        requester,
        wording.body,
        wording.title,
        wording.untrusted,
        existing,
        merged_labels,
        merged_keywords,
    )
    source.record_evidence(
        conn,
        existing["memory_id"],
        "reinforcement",
        task=task,
        requester=requester,
        label_ids=wording.labels,
    )
    distinct_sessions = count_distinct_evidence_sessions(conn, existing["memory_id"])
    graduation_ready = distinct_sessions >= REPETITION_GRADUATION_SESSIONS
    if graduation_ready:
        _notify_ready_for_review(conn, requester, wording.title, existing, merged_labels, distinct_sessions)
    return {
        **dict(updated),
        "action": "reinforced",
        "quote_verified": source.verified_message is not None,
        "distinct_sessions": distinct_sessions,
        "graduation_ready": graduation_ready,
    }


def _check_capture_is_allowed(conn, requester: str, space: dict[str, Any], scope: str, kind: str) -> None:
    if str(requester).startswith("svc:"):
        raise HTTPException(403, "service tasks cannot create personal or session memories")
    if not is_feature_enabled(conn, "memory", requester, space_id=space["space_id"]):
        raise HTTPException(403, "Autonomous memory is disabled by feature flag policy.")
    if scope not in ("session", "personal"):
        raise HTTPException(400, "agents may only save 'session' or 'personal' memories")
    if kind not in VALID_KINDS:
        raise HTTPException(400, f"invalid memory kind: {kind!r}")


def _insert_memory(
    conn,
    task: dict[str, Any],
    requester: str,
    wording: Wording,
    source: Source,
    *,
    scope: str,
    kind: str,
    status: str,
    subject_key: str,
    keywords: list[str],
    supersedes_id: str | None,
    origin: str,
) -> dict[str, Any]:
    in_session = scope == "session"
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
            new_id("mem"),
            task["space_id"] if in_session else None,
            int(task["epoch"]) if in_session else None,
            task["task_id"],
            source.message_id,
            wording.labels,
            wording.title,
            wording.body,
            requester,
            wording.untrusted,
            scope,
            requester,
            task.get("thread_root_id") if in_session else None,
            kind,
            wording.authority,
            status,
            subject_key,
            keywords,
            supersedes_id,
            origin,
            source.steer_id,
            requester,
        ),
    ).fetchone()
    memory = dict(row)
    _record_version(conn, memory, edited_by=requester, change_note=f"Captured by {origin}")
    is_quote = source.verified_message is not None and wording.is_verbatim
    source.record_evidence(
        conn,
        memory["memory_id"],
        "quote" if is_quote else "agent_note",
        task=task,
        requester=requester,
        label_ids=wording.labels,
    )
    return memory


def _row_checks(
    conn,
    task: dict[str, Any],
    space: dict[str, Any],
    scope: str,
    requester,
    quote_min_epoch,
    can_grant_trusted,
    wording,
):
    checks = RowChecks(
        conn,
        task,
        space,
        scope,
        requester,
        quote_min_epoch,
        has_proof=can_grant_trusted and wording.is_verbatim,
        authority=wording.authority,
    )
    return checks


def _existing_to_replace(
    conn,
    task: dict[str, Any],
    space: dict[str, Any],
    scope: str,
    supersede_existing: bool,
    requester,
    source,
    wording,
    checks,
):
    existing = ReplaceExisting(
        conn,
        task,
        space,
        scope,
        requester,
        wording,
        checks,
        source,
        supersede_existing=supersede_existing,
    )
    return existing


def _announce_and_answer(
    conn,
    scope: str,
    origin: str,
    requester,
    verified_message,
    wording,
    is_active,
    superseded_id: str | None,
    memory,
) -> dict[str, Any]:
    memory_id = memory["memory_id"]
    worth_telling = scope == "personal" or superseded_id is not None
    if is_active and worth_telling and origin in ("agent", "extractor"):
        _notify_memory_saved(conn, scope, requester, wording.title, wording.labels, superseded_id, memory_id)
    return {
        **memory,
        "action": "superseded" if superseded_id else "created",
        "superseded_memory_id": superseded_id,
        "quote_verified": verified_message is not None,
        "distinct_sessions": count_distinct_evidence_sessions(conn, memory_id),
        "graduation_ready": False,
    }


def _check_memory_content(
    conn,
    task: dict[str, Any],
    space: dict[str, Any],
    scope: str,
    keywords: list[str] | None,
    requester,
    wording,
) -> None:
    wording.labels = classify_and_check_room_content(
        conn,
        space=space,
        actor=requester,
        texts=[wording.title, wording.body, *keywords],
        existing_label_ids=wording.labels,
        epoch=int(task["epoch"]),
        enforce_actor=True,
        enforce_epoch=True,
        enforce_epoch_on_existing=False,
        include_space_admission=(scope == "session"),
    )


def _clean_wording(
    title: str, body: str, subject_key: str, keywords: list[str] | None, quote: str
) -> tuple[str, str, str, list[str]]:
    clean_title = clean_memory_title(title)
    clean_body = clean_memory_body(body)
    if not clean_body:
        raise HTTPException(400, "memory body cannot be empty")
    subject_key = normalize_subject_key(subject_key)
    keywords = clean_keywords(keywords)
    assert_no_secrets(clean_title, clean_body, quote, *keywords)
    return clean_title, clean_body, subject_key, keywords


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
    _check_capture_is_allowed(conn, requester, space, scope, kind)
    clean_title, clean_body, subject_key, keywords = _clean_wording(title, body, subject_key, keywords, quote)

    quote_min_epoch, verified_message = _verified_quote(
        conn, task, space, quote, source_message_id, source_steer_id, requester
    )
    task_untrusted = task_has_untrusted_reads(conn, task["root_task_id"], exempt_history=True)
    teammate_exposed = _task_has_shared_or_teammate_exposure(conn, task, space, requester)
    can_grant_trusted = verified_message is not None and (
        origin == "extractor" or not (task_untrusted or teammate_exposed)
    )
    source = Source(
        verified_message,
        quote=_refuse_removal_request(quote, origin, clean_body, verified_message),
        steer_id=source_steer_id,
    )
    wording, asked_to_keep = choose_wording(
        conn,
        task,
        scope=scope,
        kind=kind,
        title=clean_title,
        body=clean_body,
        verified_msg=verified_message,
        matched_verbatim=source.quote,
        can_grant_trusted=can_grant_trusted,
        paraphrase_untrusted=bool(task_untrusted or (origin == "agent" and teammate_exposed)),
    )
    _check_memory_content(conn, task, space, scope, keywords, requester, wording)
    is_active = scope == "session" or (asked_to_keep and wording.is_verbatim)
    if not is_active:
        wording.authority = "data"
    source.find_message(conn, space, source_message_id)
    act_as(conn, requester)

    superseded_id: str | None = None
    if is_active:
        checks = _row_checks(conn, task, space, scope, requester, quote_min_epoch, can_grant_trusted, wording)
        existing = _existing_to_replace(
            conn, task, space, scope, supersede_existing, requester, source, wording, checks
        )
        kept = existing.run(subject_key)
        superseded_id = existing.retirements.supersedes_id
    else:
        kept = _reinforce_same_candidate(
            conn, task, requester, wording, source, kind=kind, subject_key=subject_key, keywords=keywords
        )
    if kept is not None:
        return kept

    memory = _insert_memory(
        conn,
        task,
        requester,
        wording,
        source,
        scope=scope,
        kind=kind,
        status="active" if is_active else "candidate",
        subject_key=subject_key,
        keywords=keywords,
        supersedes_id=superseded_id,
        origin=origin,
    )
    return _announce_and_answer(
        conn, scope, origin, requester, verified_message, wording, is_active, superseded_id, memory
    )
