from __future__ import annotations

from typing import Any

from fastapi import HTTPException

from session_svc.files.uploads.room_files import _room_file_min_epoch
from session_svc.memory.quote_verification import verify_requester_quote
from session_svc.memory.reading_rights import _personal_min_non_revoked_epoch
from session_svc.memory.removal_commands import is_memory_removal_command
from session_svc.memory.text_safety import clean_memory_body
from session_svc.memory.versions import add_memory_evidence, count_distinct_evidence_sessions
from session_svc.notifications.notify import notify


def _notify_memory_saved(
    conn, scope: str, requester, clean_title, labels, superseded_id: str | None, memory_id
) -> None:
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
        body=f'Saved "{clean_title}". Open Memories to review or undo.',
        severity="info",
        space_id=None,
        label_ids=labels,
        source={"kind": "memory", "id": memory_id},
        dedupe_key=f"mem_saved:{memory_id}",
        link=f"/memories/{memory_id}",
    )


def _verified_quote(
    conn,
    task: dict[str, Any],
    space: dict[str, Any],
    quote: str,
    source_message_id: str | None,
    source_steer_id: str | None,
    requester,
):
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
    return quote_min_epoch, verified_msg


def _refuse_removal_request(quote: str, origin: str, clean_body, verified_msg):
    matched_verbatim = clean_memory_body(verified_msg["matched_quote"]) if verified_msg else ""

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
    return matched_verbatim


def _find_same_candidate(conn, kind: str, requester, clean_body, subj, clean_title):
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
    return existing_cand


def _reinforce_candidate(
    conn, requester, clean_body, clean_title, mem_untrusted, existing_cand, merged_labels, merged_kw
):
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
        (
            clean_title,
            clean_body,
            merged_kw,
            merged_labels,
            mem_untrusted,
            requester,
            existing_cand["memory_id"],
        ),
    ).fetchone()
    return updated


def _notify_ready_for_review(
    conn, requester, clean_title, existing_cand, merged_labels, distinct_sessions
) -> None:
    notify(
        conn,
        [requester],
        kind="memory_graduation_ready",
        title="Save recurring preference across sessions?",
        safe_title="Save recurring preference across sessions?",
        body=f'"{clean_title}" came up in {distinct_sessions} separate sessions. Confirm it in Memories to apply it automatically.',
        severity="action",
        space_id=None,
        label_ids=merged_labels,
        source={"kind": "memory", "id": existing_cand["memory_id"]},
        dedupe_key=f"mem_grad:{existing_cand['memory_id']}:{distinct_sessions}",
        link="/memories?tab=candidates",
    )


def _confirm_same_memory(
    conn,
    task: dict[str, Any],
    space: dict[str, Any],
    source_steer_id: str | None,
    requester,
    verified_msg,
    matched_verbatim,
    labels,
    eff_source_msg_id: str | None,
    existing_same,
) -> dict[str, Any]:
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


def _confirm_prior_memory(
    conn,
    task: dict[str, Any],
    space: dict[str, Any],
    source_steer_id: str | None,
    requester,
    verified_msg,
    matched_verbatim,
    labels,
    eff_source_msg_id: str | None,
    prior,
) -> dict[str, Any]:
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
