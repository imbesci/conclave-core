from __future__ import annotations

from typing import Literal

from session_svc.approvals.confirmations import FOR_THE_PERSON
from session_svc.notifications.preferences import public_url
from session_svc.teams.bridge.cards import approval_names, build_agent_answer_card, build_approval_card
from session_svc.teams.bridge.deliveries import _check_bridge_egress, _record_delivery, outgoing_problem
from session_svc.teams.bridge.webhook_hosts import webhook_hosts_pinned
from session_svc.verification.send_gate.provenance import message_egress_block


def publish_space_answer_to_bridges(
    conn,
    *,
    space: dict,
    epoch: int,
    message_id: str,
    text: str,
    sources: list[dict],
    label_ids: list[int],
    permitted_label_ids: list[int],
    diff: dict | None = None,
) -> list[dict]:
    """Publish a delivered agent answer to every enabled channel binding on `space`, enforcing flow & freeze checks."""
    bindings = conn.execute(
        """select * from channel_binding
           where space_id = %s and provider = 'teams' and enabled = true and deleted_at is null and post_agent_answers = true
           order by binding_id""",
        (space["space_id"],),
    ).fetchall()
    if not bindings:
        return []
    msg_row = conn.execute("select * from message where message_id = %s", (message_id,)).fetchone()
    verify_block = (
        message_egress_block(conn, msg_row, start_if_missing=True)
        if msg_row
        else message_egress_block(
            conn,
            {
                "message_id": message_id,
                "space_id": space["space_id"],
                "kind": "agent",
                "body": {"text": text},
                "task_id": None,
            },
        )
    )
    from session_svc.files.uploads.room_files import _room_file_min_epoch

    private_thread_floor = _room_file_min_epoch(conn, space) if space["kind"] == "private" else 0
    out: list[dict] = []
    for b in bindings:
        blocked_reason = _check_bridge_egress(
            conn, binding=b, space=space, label_ids=label_ids, permitted_label_ids=permitted_label_ids
        )
        if not blocked_reason and space["kind"] == "private" and epoch < private_thread_floor:
            blocked_reason = "pre-join thread answer cannot be posted to a room channel"
        if not blocked_reason and verify_block:
            blocked_reason = f"verification required before posting outside: {verify_block[1]}"
        unpinned_webhook = bool(b.get("webhook_url")) and not webhook_hosts_pinned()
        card = build_agent_answer_card(
            space,
            message_id=message_id,
            text=text,
            sources=sources,
            diff=diff,
            omit_text=unpinned_webhook,
        )
        if not blocked_reason:
            blocked_reason = outgoing_problem(
                conn, b, card, text if (space["kind"] != "private" and not unpinned_webhook) else ""
            )
        if blocked_reason:
            out.append(
                _record_delivery(
                    conn,
                    binding=b,
                    space_id=space["space_id"],
                    epoch=epoch,
                    kind="agent_answer",
                    reference_id=message_id,
                    card_payload={},
                    status="blocked",
                    error=blocked_reason,
                )
            )
            continue
        kind: Literal["agent_answer", "playbook_alert"] = (
            "playbook_alert" if (diff and diff.get("material")) else "agent_answer"
        )
        rec = _record_delivery(
            conn,
            binding=b,
            space_id=space["space_id"],
            epoch=epoch,
            kind=kind,
            reference_id=message_id,
            card_payload=card,
            status="recorded",
        )
        out.append(rec)
    return out


def _publish_to_bindings(
    conn, space: dict, epoch: int, approval: dict, is_update: bool, task_label_ids: list[int] | None
) -> list[dict]:
    from session_svc.features.evaluation import is_firm_feature_enabled

    if approval["tool"] in FOR_THE_PERSON or not is_firm_feature_enabled(conn, "microsoft_teams"):
        return []
    bindings = conn.execute(
        """select * from channel_binding
           where space_id = %s and provider = 'teams' and enabled = true and deleted_at is null and post_approvals = true
           order by binding_id""",
        (space["space_id"],),
    ).fetchall()
    if not bindings:
        return []
    if task_label_ids is None and approval.get("task_id"):
        row = conn.execute(
            """select array_agg(distinct r.label_id) as ls
               from read_log r join task t on t.root_task_id = r.root_task_id
               where t.task_id = %s""",
            (approval["task_id"],),
        ).fetchone()
        task_label_ids = sorted(row["ls"] or []) if row else []
    from session_svc.access.viewer_access.threads import effective_thread_visibility
    from session_svc.files.uploads.room_files import _room_file_min_epoch
    from session_svc.notifications.event_notices.settling import load_approval
    from session_svc.teams.chat.visibility import outside_block

    if approval.get("task_id"):
        apr_task = conn.execute(
            "select task_id, root_task_id, thread_root_id from task where task_id = %s",
            (approval["task_id"],),
        ).fetchone()
        epoch, task_label_ids, _rid = effective_thread_visibility(
            conn, space, epoch=int(epoch), label_ids=task_label_ids or [], task=apr_task
        )
    private_thread_floor = _room_file_min_epoch(conn, space) if space["kind"] == "private" else 0

    kind: Literal["approval_card", "approval_update"] = "approval_update" if is_update else "approval_card"
    loaded_apr = load_approval(conn, approval["approval_id"]) or {
        **approval,
        "space_id": space["space_id"],
        "space_kind": space["kind"],
    }
    out: list[dict] = []
    for b in bindings:
        blocked_reason = _check_bridge_egress(
            conn,
            binding=b,
            space=space,
            label_ids=task_label_ids or [],
            permitted_label_ids=None,
            is_approval=True,
        )
        if not blocked_reason and space["kind"] == "private" and epoch < private_thread_floor:
            blocked_reason = "pre-join thread approval cannot be posted to a room channel"
        card = build_approval_card(
            b,
            space,
            approval,
            names=approval_names(conn, approval),
            link=public_url(f"/inbox/{approval['approval_id']}"),
            buttons=not outside_block(conn, b["provider"], loaded_apr, in_channel=True),
        )
        if not blocked_reason:
            blocked_reason = outgoing_problem(conn, b, card)
        if blocked_reason:
            out.append(
                _record_delivery(
                    conn,
                    binding=b,
                    space_id=space["space_id"],
                    epoch=epoch,
                    kind=kind,
                    reference_id=approval["approval_id"],
                    card_payload={},
                    status="blocked",
                    error=blocked_reason,
                )
            )
            continue
        rec = _record_delivery(
            conn,
            binding=b,
            space_id=space["space_id"],
            epoch=epoch,
            kind=kind,
            reference_id=approval["approval_id"],
            card_payload=card,
            status="recorded",
        )
        out.append(rec)
    return out


def publish_approval_to_bridges(
    conn,
    *,
    space: dict,
    epoch: int,
    approval: dict,
    is_update: bool = False,
    task_label_ids: list[int] | None = None,
) -> list[dict]:
    """Emit an interactive Adaptive Card for an approval to every enabled bridge on `space`."""

    return _publish_to_bindings(conn, space, epoch, approval, is_update, task_label_ids)
