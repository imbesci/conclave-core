from __future__ import annotations

from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from fastapi import APIRouter

from session_svc.calculators.house.delivery import text_with_notes
from session_svc.config.tool_policy import check_tool_policy_allowed
from session_svc.files.room_files import log_reads
from session_svc.governance.content_guard.admission import space_admission_labels
from session_svc.messages.history.taint import _active_task_for_context, _record_history_taint
from session_svc.questions.wording import question_turn
from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership.acting_for import rooms_behind
from session_svc.spaces.membership.barriers import _AgentsOrCoreCaller
from session_svc.spaces.membership.untrusted_reads import task_has_untrusted_reads


def _load_thread_history(
    conn,
    task,
    space,
    permitted,
    min_hist_epoch,
    epoch_clause,
    epoch_params: tuple[Any, ...],
    thread_root,
    earlier_hidden,
):
    root_meta = conn.execute(
        f"""
                    select message_id, created_at, label_ids
                    from message m
                    where m.message_id = %s
                      and m.space_id = %s
                      and {epoch_clause}
                      and m.created_at <= %s
                    """,
        (thread_root, space["space_id"], *epoch_params, task["created_at"]),
    ).fetchone()
    if root_meta is None:
        hidden_row = conn.execute(
            """
                        select exists (
                          select 1
                          from message
                          where space_id = %s
                            and (message_id = %s or thread_root_id = %s)
                            and created_at <= %s
                            and epoch < %s
                        ) as hidden
                        """,
            (space["space_id"], thread_root, thread_root, task["created_at"], min_hist_epoch),
        ).fetchone()
        earlier_hidden = bool(hidden_row and hidden_row["hidden"])
    elif not label_set_readable(root_meta["label_ids"], permitted):
        earlier_hidden = True
    if root_meta:
        rows = conn.execute(
            f"""
                        select m.message_id, m.kind, m.author, m.body, m.label_ids, m.task_id, m.created_at,
                               coalesce(p.display_name, m.author) as author_name,
                               ht.status as msg_task_status
                        from message m
                        left join principal p on p.principal_id = m.author
                        left join task ht on ht.task_id = m.task_id
                        where m.space_id = %s
                          and {epoch_clause}
                          and m.kind in ('chat', 'task', 'agent', 'question', 'steer')
                          and (
                            m.thread_root_id = %s
                            or (
                              m.thread_root_id is null
                              and (
                                m.created_at < %s
                                or (m.created_at = %s and m.message_id <= %s)
                              )
                            )
                          )
                          and coalesce(m.task_id, '') not in (%s, %s)
                          and m.created_at <= %s
                        order by coalesce(m.thread_root_id = %s, false) desc, m.created_at desc, m.message_id desc
                        limit 96
                        """,
            (
                space["space_id"],
                *epoch_params,
                thread_root,
                root_meta["created_at"],
                root_meta["created_at"],
                root_meta["message_id"],
                task["task_id"],
                task["root_task_id"],
                task["created_at"],
                thread_root,
            ),
        ).fetchall()
    else:
        rows = conn.execute(
            f"""
                        select m.message_id, m.kind, m.author, m.body, m.label_ids, m.task_id, m.created_at,
                               coalesce(p.display_name, m.author) as author_name,
                               ht.status as msg_task_status
                        from message m
                        left join principal p on p.principal_id = m.author
                        left join task ht on ht.task_id = m.task_id
                        where m.space_id = %s
                          and {epoch_clause}
                          and m.kind in ('chat', 'task', 'agent', 'question', 'steer')
                          and (m.message_id = %s or m.thread_root_id = %s)
                          and coalesce(m.task_id, '') not in (%s, %s)
                          and m.created_at <= %s
                        order by m.created_at desc
                        limit 80
                        """,
            (
                space["space_id"],
                *epoch_params,
                thread_root,
                thread_root,
                task["task_id"],
                task["root_task_id"],
                task["created_at"],
            ),
        ).fetchall()
    return earlier_hidden, rows


def _load_room_history(conn, task, space, epoch_clause, epoch_params: tuple[Any, ...]):
    rows = conn.execute(
        f"""
                    select m.message_id, m.kind, m.author, m.body, m.label_ids, m.task_id, m.created_at,
                           coalesce(p.display_name, m.author) as author_name,
                           ht.status as msg_task_status
                    from message m
                    left join principal p on p.principal_id = m.author
                    left join task ht on ht.task_id = m.task_id
                    where m.space_id = %s
                      and {epoch_clause}
                      and m.kind in ('chat', 'task', 'agent', 'question', 'steer')
                      and m.thread_root_id is null
                      and coalesce(m.task_id, '') not in (%s, %s)
                      and m.created_at <= %s
                    order by m.created_at desc
                    limit 80
                    """,
        (
            space["space_id"],
            *epoch_params,
            task["task_id"],
            task["root_task_id"],
            task["created_at"],
        ),
    ).fetchall()
    return rows


def _find_removed_scenarios(conn, space, rows) -> set[str]:
    scenario_att_ids = {
        str(att["artifact_id"])
        for r in rows
        if r["kind"] == "chat" and isinstance(r.get("body"), dict)
        for att in (r["body"].get("attachments") or [])
        if isinstance(att, dict) and att.get("kind") == "scenario" and att.get("artifact_id")
    }
    removed_scenario_ids: set[str] = (
        {
            row["artifact_id"]
            for row in conn.execute(
                "select artifact_id from artifact where space_id = %s and artifact_id = any(%s) and deleted_at is not null",
                (space["space_id"], sorted(scenario_att_ids)),
            ).fetchall()
        }
        if scenario_att_ids
        else set()
    )
    return removed_scenario_ids


def _keep_thread_root(
    conn,
    task,
    space,
    epoch_clause,
    epoch_params: tuple[Any, ...],
    thread_root,
    chosen: list[tuple[dict, str]],
    _extract_turn,
) -> None:
    if thread_root and not any(r["message_id"] == thread_root for r, _ in chosen):
        root_row = conn.execute(
            f"""
                    select m.message_id, m.kind, m.author, m.body, m.label_ids, m.task_id, m.created_at,
                           coalesce(p.display_name, m.author) as author_name,
                           ht.status as msg_task_status
                    from message m
                    left join principal p on p.principal_id = m.author
                    left join task ht on ht.task_id = m.task_id
                    where m.message_id = %s
                      and m.space_id = %s
                      and {epoch_clause}
                      and m.kind in ('chat', 'task', 'agent', 'question', 'steer')
                      and m.created_at <= %s
                    """,
            (thread_root, space["space_id"], *epoch_params, task["created_at"]),
        ).fetchone()
        if root_row:
            root_text = _extract_turn(root_row)
            if root_text:
                root_clipped = root_text[:1200] + ("…" if len(root_text) > 1200 else "")
                chosen.append((root_row, root_clipped))


def _history_answer(
    conn,
    task,
    space,
    div_labels,
    earlier_hidden,
    chosen: list[tuple[dict, str]],
    truncated,
    _is_trusted_requester_turn,
) -> dict:
    chosen.reverse()
    rooms = set(rooms_behind(conn, things=[r["message_id"] for r, _ in chosen])) - {space["space_id"]}
    log_reads(
        conn,
        task,
        "history",
        [(f"room:{x}", [], {"kind": "history", "from_space": x}) for x in sorted(rooms)],
    )
    turns: list[dict[str, Any]] = []
    for r, clipped in chosen:
        body = r["body"] if isinstance(r["body"], dict) else {}
        is_untrusted = False
        if body.get("via_bridge"):
            is_untrusted = True
        elif r["kind"] not in ("agent", "question"):
            if r["author"] != task["requested_by"]:
                is_untrusted = True
        else:
            answered_by = body.get("answered_by") if r["kind"] == "question" else None
            from_another = bool(answered_by) and answered_by != task["requested_by"]
            if body.get("untrusted") or body.get("shared_from") or not r.get("task_id") or from_another:
                is_untrusted = True
            else:
                ht_row = conn.execute(
                    "select root_task_id from task where task_id = %s",
                    (r["task_id"],),
                ).fetchone()
                is_untrusted = bool(
                    ht_row and task_has_untrusted_reads(conn, ht_row["root_task_id"], exempt_history=True)
                )
        _record_history_taint(conn, task, r, untrusted=is_untrusted, extra_label_ids=div_labels)
        trusted_req = _is_trusted_requester_turn(r)
        turns.append(
            {
                "message_id": r["message_id"],
                "role": "assistant" if r["kind"] in ("agent", "question") else "user",
                "author": r["author"],
                "author_name": r["author_name"],
                "text": clipped,
                "created_at": r["created_at"],
                **({"trusted_requester": True} if trusted_req else {}),
                **({"is_steer": True} if r["kind"] == "steer" else {}),
                **({"to_people": True} if r["kind"] == "chat" and space["kind"] != "personal" else {}),
            }
        )
    out: dict[str, Any] = {"turns": turns, "truncated": truncated}
    if earlier_hidden:
        out["earlier_messages_hidden"] = True
    return out


def add_task_history_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/tasks/{task_id}/history")
    def list_task_history(task_id: str, limit: int = 24, _=_AgentsOrCoreCaller) -> dict:
        """Return recent conversation turns for multi-turn chat, propagating IFC labels and FIDES taint.

        Phase 0 guarantees:
        - Includes persisted mid-run ``steer`` messages alongside ``chat``, ``task``, ``agent``, and ``question``.
        - Reserves a protected character budget for the requester's own non-bridged turns so verbose assistant
          replies cannot evict corrections.
        - Carries personal-session history across non-revocation epoch rotations (still enforcing current labels).
        - Marks verified non-bridged requester turns with ``trusted_requester: True``.
        """
        cap = max(1, min(limit, 32))
        max_turn_chars = 2_400
        max_requester_chars = 6_000
        max_other_chars = 8_000
        with db.tx() as conn:
            task, space, info = _active_task_for_context(conn, task_id)
            if (task.get("purpose") or "chat") != "chat":
                return {"turns": [], "truncated": False}
            if str(task.get("requested_by") or "").startswith("svc:"):
                return {"turns": [], "truncated": False}
            if conn.execute(
                "select 1 from playbook_run where task_id in (%s, %s) limit 1",
                (task["task_id"], task["root_task_id"]),
            ).fetchone():
                return {"turns": [], "truncated": False}
            if (
                check_tool_policy_allowed(
                    conn, task, space, "history.read", check_scope=False, enforce_promoted_approval=False
                )
                is not None
            ):
                return {"turns": [], "truncated": False}

            permitted = set(info["permitted_label_ids"]) if info else set()
            div_labels = space_admission_labels(conn, space)
            if div_labels:
                info = epoch_info(conn, space["space_id"], task["epoch"])
                permitted = set(info["permitted_label_ids"]) if info else set()
                if not label_set_readable(div_labels, permitted):
                    return {"turns": [], "truncated": False}

            if space["kind"] == "personal":
                rev_row = conn.execute(
                    """select max(epoch) as rev_ep from epoch
                       where space_id = %s and epoch < %s and end_reason = 'revocation'""",
                    (space["space_id"], int(task["epoch"])),
                ).fetchone()
                min_hist_epoch = (
                    (int(rev_row["rev_ep"]) + 1) if (rev_row and rev_row["rev_ep"] is not None) else 1
                )
                epoch_clause = "m.epoch >= %s and m.epoch <= %s"
                epoch_params: tuple[Any, ...] = (min_hist_epoch, int(task["epoch"]))
            else:
                min_hist_epoch = int(task["epoch"])
                epoch_clause = "m.epoch = %s"
                epoch_params = (int(task["epoch"]),)

            thread_root = task.get("thread_root_id")
            earlier_hidden = False
            if thread_root:
                earlier_hidden, rows = _load_thread_history(
                    conn,
                    task,
                    space,
                    permitted,
                    min_hist_epoch,
                    epoch_clause,
                    epoch_params,
                    thread_root,
                    earlier_hidden,
                )
            else:
                rows = _load_room_history(conn, task, space, epoch_clause, epoch_params)

            removed_scenario_ids = _find_removed_scenarios(conn, space, rows)

            def _extract_turn(r: dict) -> str | None:
                if not label_set_readable(r["label_ids"], permitted):
                    return None
                body = r["body"] if isinstance(r["body"], dict) else {}
                if body.get("released") or body.get("no_reshare"):
                    return None
                if r["kind"] == "agent" and r.get("msg_task_status") == "failed":
                    return None
                if r["kind"] == "chat":
                    if body.get("removed_scenario_card"):
                        return None
                    if removed_scenario_ids:
                        atts = [a for a in (body.get("attachments") or []) if isinstance(a, dict)]
                        if atts and all(
                            a.get("kind") == "scenario"
                            and str(a.get("artifact_id") or "") in removed_scenario_ids
                            for a in atts
                        ):
                            return None
                if r["kind"] == "task":
                    raw_text = str(body.get("prompt") or "").strip()
                elif r["kind"] == "question":
                    raw_text = question_turn(body)
                elif r["kind"] == "steer":
                    raw_text = str(body.get("text") or "").strip()
                else:
                    raw_text = text_with_notes(body).strip()
                return raw_text or None

            def _is_trusted_requester_turn(r: dict) -> bool:
                body = r["body"] if isinstance(r["body"], dict) else {}
                if (
                    body.get("via_bridge")
                    or body.get("shared_from")
                    or body.get("untrusted")
                    or body.get("by_agent")
                ):
                    return False
                if r["author"] != task["requested_by"]:
                    return False
                if r["kind"] in ("task", "steer"):
                    return True
                return r["kind"] == "chat" and space["kind"] == "personal"

            chosen: list[tuple[dict, str]] = []
            requester_chars = 0
            other_chars = 0
            truncated = False
            for r in rows:
                raw_text = _extract_turn(r)
                if not raw_text:
                    continue
                if len(chosen) >= cap:
                    truncated = True
                    break
                clipped = raw_text[:max_turn_chars] + ("…" if len(raw_text) > max_turn_chars else "")
                if _is_trusted_requester_turn(r):
                    if requester_chars + len(clipped) > max_requester_chars and any(
                        _is_trusted_requester_turn(x) for x, _ in chosen
                    ):
                        truncated = True
                        continue
                    requester_chars += len(clipped)
                else:
                    if other_chars + len(clipped) > max_other_chars and chosen:
                        truncated = True
                        continue
                    other_chars += len(clipped)
                chosen.append((r, clipped))

            _keep_thread_root(
                conn, task, space, epoch_clause, epoch_params, thread_root, chosen, _extract_turn
            )

            return _history_answer(
                conn, task, space, div_labels, earlier_hidden, chosen, truncated, _is_trusted_requester_turn
            )
