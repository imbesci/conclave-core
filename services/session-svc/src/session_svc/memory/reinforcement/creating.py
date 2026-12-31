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
from session_svc.memory.reinforcement.wording import Wording, choose_wording
from session_svc.memory.text_safety import (
    assert_no_secrets,
    clean_keywords,
    clean_memory_body,
    clean_memory_title,
    normalize_subject_key,
)
from session_svc.memory.versions import _record_version, add_memory_evidence, count_distinct_evidence_sessions
from session_svc.spaces.membership.acting_for import act_as
from session_svc.spaces.membership.untrusted_reads import task_has_untrusted_reads


def _reinforce_same_candidate(
    conn,
    task: dict[str, Any],
    space: dict[str, Any],
    requester: str,
    wording: Wording,
    *,
    kind: str,
    subject_key: str,
    keywords: list[str],
    verified_msg,
    matched_verbatim: str,
    source_steer_id: str | None,
    source_message_id: str | None,
) -> dict[str, Any] | None:
    existing_cand = _find_same_candidate(conn, kind, requester, wording.body, subject_key, wording.title)
    if not existing_cand:
        return None
    merged_labels = sorted(set(existing_cand["label_ids"] or []) | set(wording.labels))
    merged_kw = clean_keywords(list(existing_cand.get("keywords") or []) + keywords)
    updated = _reinforce_candidate(
        conn,
        requester,
        wording.body,
        wording.title,
        wording.untrusted,
        existing_cand,
        merged_labels,
        merged_kw,
    )
    add_memory_evidence(
        conn,
        memory_id=existing_cand["memory_id"],
        kind="reinforcement",
        space_id=space["space_id"],
        message_id=source_message_id,
        task_id=task["task_id"],
        steer_id=source_steer_id,
        speaker_id=requester if verified_msg else None,
        quote=matched_verbatim if verified_msg else "",
        label_ids=wording.labels,
    )
    distinct_sessions = count_distinct_evidence_sessions(conn, existing_cand["memory_id"])
    graduation_ready = distinct_sessions >= REPETITION_GRADUATION_SESSIONS
    if graduation_ready:
        _notify_ready_for_review(
            conn, requester, wording.title, existing_cand, merged_labels, distinct_sessions
        )
    return {
        **dict(updated),
        "action": "reinforced",
        "quote_verified": verified_msg is not None,
        "distinct_sessions": distinct_sessions,
        "graduation_ready": graduation_ready,
    }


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
    if not is_feature_enabled(conn, "memory", requester, space_id=space["space_id"]):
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

    quote_min_epoch, verified_msg = _verified_quote(
        conn, task, space, quote, source_message_id, source_steer_id, requester
    )

    task_untrusted = task_has_untrusted_reads(conn, task["root_task_id"], exempt_history=True)
    teammate_exposed = _task_has_shared_or_teammate_exposure(conn, task, space, requester)
    agent_tainted = task_untrusted or teammate_exposed
    can_grant_trusted = (verified_msg is not None) and (origin == "extractor" or not agent_tainted)
    matched_verbatim = _refuse_removal_request(quote, origin, clean_body, verified_msg)

    wording, explicitly_permanent = choose_wording(
        conn,
        task,
        scope=scope,
        kind=kind,
        title=raw_clean_title,
        body=clean_body,
        verified_msg=verified_msg,
        matched_verbatim=matched_verbatim,
        can_grant_trusted=can_grant_trusted,
        paraphrase_untrusted=bool(task_untrusted or (origin == "agent" and teammate_exposed)),
    )

    wording.labels = classify_and_check_room_content(
        conn,
        space=space,
        actor=requester,
        texts=[wording.title, wording.body, *kws],
        existing_label_ids=wording.labels,
        epoch=int(task["epoch"]),
        enforce_actor=True,
        enforce_epoch=True,
        enforce_epoch_on_existing=False,
        include_space_admission=(scope == "session"),
    )

    if scope == "session" or explicitly_permanent and wording.is_verbatim:
        status = "active"
    else:
        status = "candidate"
        wording.authority = "data"

    eff_source_msg_id: str | None = verified_msg["message_id"] if verified_msg else None
    if eff_source_msg_id is None and source_message_id:
        valid_msg = conn.execute(
            "select 1 from message where message_id = %s and space_id = %s",
            (source_message_id, space["space_id"]),
        ).fetchone()
        if valid_msg:
            eff_source_msg_id = source_message_id

    act_as(conn, requester)

    if status == "candidate":
        reinforced = _reinforce_same_candidate(
            conn,
            task,
            space,
            requester,
            wording,
            kind=kind,
            subject_key=subj,
            keywords=kws,
            verified_msg=verified_msg,
            matched_verbatim=matched_verbatim,
            source_steer_id=source_steer_id,
            source_message_id=eff_source_msg_id,
        )
        if reinforced:
            return reinforced

    superseded_id: str | None = None
    if status == "active":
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
        existing = ReplaceExisting(
            conn,
            task,
            space,
            scope,
            requester,
            wording,
            checks,
            verified_msg=verified_msg,
            matched_verbatim=matched_verbatim,
            source_steer_id=source_steer_id,
            source_message_id=eff_source_msg_id,
            supersede_existing=supersede_existing,
        )
        kept = existing.run(subj)
        if kept is not None:
            return kept
        superseded_id = existing.retirements.supersedes_id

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
            wording.labels,
            wording.title,
            wording.body,
            requester,
            wording.untrusted,
            scope,
            requester,
            mem_thread,
            kind,
            wording.authority,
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
        kind="quote" if (verified_msg is not None and wording.is_verbatim) else "agent_note",
        space_id=space["space_id"],
        message_id=eff_source_msg_id,
        task_id=task["task_id"],
        steer_id=source_steer_id,
        speaker_id=requester if verified_msg else None,
        quote=matched_verbatim if verified_msg else "",
        label_ids=wording.labels,
    )
    if (
        status == "active"
        and origin in ("agent", "extractor")
        and (scope == "personal" or superseded_id is not None)
    ):
        _notify_memory_saved(conn, scope, requester, wording.title, wording.labels, superseded_id, memory_id)
    return {
        **mem,
        "action": "superseded" if superseded_id else "created",
        "superseded_memory_id": superseded_id,
        "quote_verified": verified_msg is not None,
        "distinct_sessions": count_distinct_evidence_sessions(conn, memory_id),
        "graduation_ready": False,
    }
