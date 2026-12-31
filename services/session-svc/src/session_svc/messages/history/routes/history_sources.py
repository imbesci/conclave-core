from __future__ import annotations

from typing import Any

from conclave_labels import label_set_readable

from session_svc.files.room_files import log_reads
from session_svc.messages.history.taint import _record_history_taint
from session_svc.spaces.membership.acting_for import rooms_behind
from session_svc.spaces.membership.untrusted_reads import task_has_untrusted_reads


def _load_thread_rows(conn, task, space, epoch_clause, epoch_params: tuple[Any, ...], thread_root, root_meta):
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
    return rows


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
    rows = _load_thread_rows(conn, task, space, epoch_clause, epoch_params, thread_root, root_meta)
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
