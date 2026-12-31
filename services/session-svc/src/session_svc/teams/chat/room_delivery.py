from __future__ import annotations

from session_svc.notifications.event_notices.common import action_words
from session_svc.notifications.event_notices.settling import load_approval
from session_svc.notifications.preferences import firm_channels, public_url
from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership.task_context import _context_label_set
from session_svc.teams.bridge.cards import approval_names, build_agent_answer_card, build_approval_card
from session_svc.teams.bridge.deliveries import _check_bridge_egress, outgoing_problem
from session_svc.teams.chat.service_urls import teams_service_url_ok
from session_svc.teams.chat.visibility import outside_block
from session_svc.verification.send_gate.provenance import message_egress_block


def _prepare_room(conn, r: dict) -> tuple[dict | None, str]:
    """A room post recorded by ``bridge.py``, checked again against the room, the channel and the labels as they are now."""
    d = conn.execute(
        "select * from channel_delivery where delivery_id = %s", (r["room_delivery_id"],)
    ).fetchone()
    b = conn.execute("select * from channel_binding where binding_id = %s", (d["binding_id"],)).fetchone()
    space = conn.execute("select * from space where space_id = %s", (d["space_id"],)).fetchone()

    def stop(why: str) -> tuple[None, str]:
        conn.execute(
            "update channel_delivery set status = 'blocked', error = %s where delivery_id = %s",
            (why, d["delivery_id"]),
        )
        return None, why

    if not b["enabled"] or b["deleted_at"]:
        return stop("the channel is no longer connected")
    if not firm_channels(conn)[d["provider"]]["enabled"]:
        return stop("this channel type is switched off")
    approval = d["kind"] in ("approval_card", "approval_update")
    card, thread_ref, update_ref = d["card_payload"], "", ""
    if approval:
        a = load_approval(conn, d["reference_id"])
        if not a:
            return stop("the approval no longer exists")
        labels = _context_label_set(
            conn, conn.execute("select * from task where task_id = %s", (a["task_id"],)).fetchone()
        )
        why = _check_bridge_egress(
            conn, binding=b, space=space, label_ids=labels, permitted_label_ids=None, is_approval=True
        )
        card = build_approval_card(
            b,
            space,
            a,
            names=approval_names(conn, a),
            link=public_url(f"/inbox/{a['approval_id']}"),
            buttons=not outside_block(conn, d["provider"], a, in_channel=True),
        )
        task_id = a["root_task_id"]
        first = conn.execute(
            """select nd.provider_ref from notification_delivery nd join channel_delivery cd on cd.delivery_id = nd.room_delivery_id
               where cd.binding_id = %s and cd.reference_id = %s and nd.status = 'sent' and nd.provider_ref <> ''
               order by nd.sent_at limit 1""",
            (b["binding_id"], a["approval_id"]),
        ).fetchone()
        update_ref = first["provider_ref"] if first else ""
        fallback = f"Approval: {action_words(a['tool'])}"
    else:
        m = conn.execute("select * from message where message_id = %s", (d["reference_id"],)).fetchone()
        if not m:
            return stop("the message no longer exists")
        info = epoch_info(conn, d["space_id"], d["epoch"])
        if not info or info["end_reason"] == "revocation":
            return stop("access to this room changed")
        why = _check_bridge_egress(
            conn,
            binding=b,
            space=space,
            label_ids=m["label_ids"],
            permitted_label_ids=set(info["permitted_label_ids"]),
        )
        if not why:
            vblock = message_egress_block(conn, m)
            if vblock:
                why = f"verification required before posting outside: {vblock[1]}"
        task_id, fallback = m["task_id"], f"New answer in {space['name']}"
        if space["kind"] == "private":
            card = build_agent_answer_card(space, message_id=m["message_id"], text="", sources=[])
    why = why or outgoing_problem(conn, b, card)
    if why:
        return stop(why)
    if r["channel"] == "webhook":
        return {"card": card, "webhook_url": b["webhook_url"]}, ""
    if task_id:
        t = conn.execute(
            "select chat_thread_ref as thread_ref from task where task_id = %s and chat_binding_id = %s",
            (task_id, b["binding_id"]),
        ).fetchone()
        thread_ref = t["thread_ref"] if t else ""
    where = conn.execute(
        "select service_url from chat_conversation where provider = %s and conversation_id = %s",
        (d["provider"], b["external_channel_id"]),
    ).fetchone()
    service_url = where["service_url"] if where else ""
    if d["provider"] == "teams" and service_url and not teams_service_url_ok(service_url):
        return stop("disallowed Teams service address")
    return {
        "card": card,
        "title": fallback,
        "to": {
            "conversation_id": b["external_channel_id"],
            "service_url": service_url,
            "thread_ref": thread_ref,
            "update_ref": update_ref,
            "scope": "channel",
        },
    }, ""


def room_sent(conn, room_delivery_id: str | None, status: str | None, error: str = "") -> None:
    """Show the outcome of a room post where the room's channel history is read."""
    if room_delivery_id and status in ("sent", "failed"):
        conn.execute(
            "update channel_delivery set status = %s, error = %s where delivery_id = %s",
            (
                "delivered" if status == "sent" else "failed",
                None if status == "sent" else error[:300],
                room_delivery_id,
            ),
        )


def _personal_target(conn, provider: str, c: dict) -> dict | None:
    acc = conn.execute(
        "select * from chat_account where provider = %s and principal_id = %s and unlinked_at is null",
        (provider, c["principal_id"]),
    ).fetchone()
    if not acc:
        return None
    conv = conn.execute(
        """select * from chat_conversation where provider = %s and workspace_id = %s and external_user_id = %s
             and scope = 'personal' order by updated_at desc limit 1""",
        (provider, acc["workspace_id"], acc["external_user_id"]),
    ).fetchone()
    service_url = conv["service_url"] if conv else ""
    if provider == "teams" and (not service_url or not teams_service_url_ok(service_url)):
        return None
    came_from = (c["message"].get("source") or {}).get("chat") or {}
    same = conv and came_from.get("conversation_id") == conv["conversation_id"]
    return {
        "user_id": acc["external_user_id"],
        "conversation_id": conv["conversation_id"] if conv else "",
        "service_url": service_url,
        "thread_ref": came_from.get("thread_ref", "") if same else "",
        "update_ref": "",
        "scope": "personal",
    }
