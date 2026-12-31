from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import new_id
from fastapi import HTTPException

from session_svc.features.evaluation import is_feature_enabled
from session_svc.files.uploads.room_files import _room_file_min_epoch
from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.memory.memory_rules import REPETITION_GRADUATION_SESSIONS, VALID_KINDS
from session_svc.memory.quote_verification import (
    _quote_is_explicit_permanent,
    _task_has_shared_or_teammate_exposure,
    verify_requester_quote,
)
from session_svc.memory.reading_rights import _personal_min_non_revoked_epoch
from session_svc.memory.removal_commands import is_memory_removal_command
from session_svc.memory.text_safety import (
    _norm_quote,
    assert_no_secrets,
    clean_keywords,
    clean_memory_body,
    clean_memory_title,
    compute_memory_sha256,
    normalize_subject_key,
)
from session_svc.memory.versions import _record_version, add_memory_evidence, count_distinct_evidence_sessions
from session_svc.notifications.notify import notify
from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership.acting_for import act_as
from session_svc.spaces.membership.task_context import _context_label_set
from session_svc.spaces.membership.untrusted_reads import task_has_untrusted_reads


def _load_similar_candidates(conn, task: dict[str, Any], space: dict[str, Any], scope: str, requester):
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
    return body_pool


def _load_prior_on_subject(conn, task: dict[str, Any], space: dict[str, Any], scope: str, requester, subj):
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
    return prior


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

    if can_grant_trusted and matched_verbatim and kind in ("correction", "preference", "procedure"):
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
        clean_title = raw_clean_title or clean_memory_title(clean_body.splitlines()[0])[:90] or "Saved memory"
        labels = sorted(
            set(_context_label_set(conn, task))
            | (set(verified_msg.get("label_ids") or []) if verified_msg else set())
        )
        mem_untrusted = bool(task_untrusted or (origin == "agent" and teammate_exposed))
        authority = "data"
        body_is_verbatim = False

    core_explicit_permanent = bool(
        can_grant_trusted and matched_verbatim and _quote_is_explicit_permanent(matched_verbatim)
    )
    if scope == "personal" and core_explicit_permanent and not body_is_verbatim and matched_verbatim:
        clean_body = matched_verbatim
        clean_title = clean_memory_title(matched_verbatim)[:90] or "Saved memory"
        labels = list(verified_msg.get("label_ids") or [])
        mem_untrusted = False
        body_is_verbatim = True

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

    if status == "candidate":
        existing_cand = _find_same_candidate(conn, kind, requester, clean_body, subj, clean_title)
        if existing_cand:
            merged_labels = sorted(set(existing_cand["label_ids"] or []) | set(labels))
            merged_kw = clean_keywords(list(existing_cand.get("keywords") or []) + kws)
            updated = _reinforce_candidate(
                conn,
                requester,
                clean_body,
                clean_title,
                mem_untrusted,
                existing_cand,
                merged_labels,
                merged_kw,
            )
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
                _notify_ready_for_review(
                    conn, requester, clean_title, existing_cand, merged_labels, distinct_sessions
                )
            return {
                **dict(updated),
                "action": "reinforced",
                "quote_verified": verified_msg is not None,
                "distinct_sessions": distinct_sessions,
                "graduation_ready": graduation_ready,
            }

    superseded_id: str | None = None
    if status == "active":
        now_ts = datetime.now(UTC)
        viewer_perm = set(viewer_permitted(conn, requester))
        ep_info_now = epoch_info(conn, space["space_id"], int(task["epoch"]))
        eff_permitted = (set(ep_info_now["permitted_label_ids"]) if ep_info_now else set()) & viewer_perm
        task_ep = int(task["epoch"])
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
        body_pool = _load_similar_candidates(conn, task, space, scope, requester)

        for existing_same in body_pool:
            if _norm_quote(existing_same["body"]) != norm_new_body:
                continue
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
                return _confirm_same_memory(
                    conn,
                    task,
                    space,
                    source_steer_id,
                    requester,
                    verified_msg,
                    matched_verbatim,
                    labels,
                    eff_source_msg_id,
                    existing_same,
                )

        if subj:
            prior = _load_prior_on_subject(conn, task, space, scope, requester, subj)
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
                    return _confirm_prior_memory(
                        conn,
                        task,
                        space,
                        source_steer_id,
                        requester,
                        verified_msg,
                        matched_verbatim,
                        labels,
                        eff_source_msg_id,
                        prior,
                    )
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
    if (
        status == "active"
        and origin in ("agent", "extractor")
        and (scope == "personal" or superseded_id is not None)
    ):
        _notify_memory_saved(conn, scope, requester, clean_title, labels, superseded_id, memory_id)
    return {
        **mem,
        "action": "superseded" if superseded_id else "created",
        "superseded_memory_id": superseded_id,
        "quote_verified": verified_msg is not None,
        "distinct_sessions": count_distinct_evidence_sessions(conn, memory_id),
        "graduation_ready": False,
    }
