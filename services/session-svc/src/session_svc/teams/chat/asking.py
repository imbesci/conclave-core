from __future__ import annotations

from fastapi import HTTPException

from session_svc.notifications.notify import notify
from session_svc.spaces.membership.lookups import _ensure_personal_space
from session_svc.tasks.creation.chat_run import start_chat_run
from session_svc.tasks.launches.outcomes import Outcome, on_result
from session_svc.teams.bridge.deliveries import _check_bridge_egress
from session_svc.teams.chat.linking import _open, _reply, _unlink
from session_svc.teams.chat.schemas import ChatEventIn
from session_svc.teams.chat.service_urls import MAX_ASK
from session_svc.verification.checks.settings import room_modes


def _ask(conn, provider: str, e: ChatEventIn, pid: str, space_id: str, binding: dict | None) -> None:
    """Start an agent run exactly as if the person had asked in the room, and remember where the answer goes."""
    text = e.text.strip()
    if not text or len(text) > MAX_ASK:
        raise HTTPException(400, f"Send me a question of up to {MAX_ASK} characters.")
    task = start_chat_run(
        conn,
        space_id,
        pid,
        text,
        {"via_bridge": provider, **({"channel": binding["external_channel_name"]} if binding else {})},
    )
    conn.execute(
        """update task set chat_provider = %s, chat_conversation_id = %s, chat_thread_ref = %s, chat_binding_id = %s
           where task_id = %s""",
        (
            provider,
            e.conversation_id,
            e.thread_ref,
            binding["binding_id"] if binding else None,
            task["task_id"],
        ),
    )


@on_result("chat")
def _could_not_start(conn, o: Outcome) -> None:
    """A question asked without the web app, from Teams or by an agent, that never became a run."""
    chat = conn.execute(
        """select chat_provider as provider, chat_conversation_id as conversation_id, chat_thread_ref as thread_ref
           from task where task_id = %s and chat_provider is not null""",
        (o.task_id or "",),
    ).fetchone()
    source = {"task_id": o.task_id}
    if chat:
        source["chat"] = {
            "provider": chat["provider"],
            "conversation_id": chat["conversation_id"],
            "thread_ref": chat["thread_ref"],
        }
    notify(
        conn,
        [o.requested_by],
        kind="task.failed",
        title="The agent couldn’t start on your question. Please ask again.",
        link=f"/spaces/{o.space_id}",
        space_id=o.space_id,
        dedupe_key=f"task:{o.purpose_ref}",
        source=source,
    )


def _explain(exc: HTTPException) -> str:
    if exc.status_code == 429:
        return "Too much is already running in that room. Try again in a few minutes."
    if exc.status_code == 400 and isinstance(exc.detail, str) and exc.detail.startswith("Send me"):
        return exc.detail
    return "I couldn’t start on that. Open Conclave to see why."


def _personal(conn, provider: str, e: ChatEventIn, pid: str) -> list[dict]:
    words = " ".join(e.text.lower().split()).strip("?!. ")
    if words in ("", "help", "hi", "hello"):
        return [
            _reply(
                "Ask me a question and I’ll answer in your Conclave workspace. Send “waiting” to see what needs you, or “disconnect” to disconnect this account."
            )
        ]
    if words in ("waiting", "inbox", "approvals", "brief", "morning brief"):
        from session_svc.notifications.morning_brief.building import build_brief, outside_brief

        b = outside_brief(conn, build_brief(conn, pid), False)
        return [
            _reply(
                b["title"],
                links=[{"text": i["title"], "url": i["link"]} for i in b["items"] if i["link"]]
                or b["link"]
                and [{"text": "Open in Conclave", "url": b["link"]}],
            )
        ]
    if words in ("disconnect", "unlink"):
        _unlink(conn, provider, pid)
        return [_reply("Disconnected. Send me a message whenever you want to connect again.")]
    space_id = _ensure_personal_space(conn, pid)
    conn.execute("update space set archived_at = null where space_id = %s", (space_id,))
    try:
        with conn.transaction():
            _ask(conn, provider, e, pid, space_id, None)
    except HTTPException as exc:
        return [_reply(_explain(exc))]
    return [
        _reply(
            "On it. I’ll send you a link here when the answer is ready in Conclave.",
            links=_open(f"/spaces/{space_id}"),
        )
    ]


def _channel(conn, provider: str, e: ChatEventIn, pid: str) -> list[dict]:
    """A mention in a channel is a question to the room the channel is connected to, if the person is in that room."""
    from session_svc.governance.compliance.wall_crossings import expire_wall_crossings

    expire_wall_crossings(conn, principal_id=pid)
    b = conn.execute(
        """select b.*, s.kind as space_kind from channel_binding b join space s using (space_id)
           join space_member m on m.space_id = b.space_id and m.principal_id = %s
           where b.provider = %s and b.external_channel_id = %s and b.enabled and b.deleted_at is null""",
        (pid, provider, e.conversation_id),
    ).fetchone()
    if not b or b["space_kind"] == "personal":
        return [
            _reply(
                "This channel isn’t connected to a room you’re in. Send me a direct message instead.",
                private=True,
            )
        ]
    space = conn.execute("select * from space where space_id = %s", (b["space_id"],)).fetchone()
    if not b["post_agent_answers"] or _check_bridge_egress(
        conn, binding=b, space=space, label_ids=[], permitted_label_ids=None
    ):
        return [
            _reply(
                "Answers from this room can’t be posted here. Ask in Conclave instead.",
                private=True,
                links=_open(f"/spaces/{b['space_id']}"),
            )
        ]
    if room_modes(conn, b["space_id"])["effective"] == "required":
        return [
            _reply(
                "Answers from this room must be checked in Conclave before they can be posted here. Ask in Conclave instead.",
                private=True,
                links=_open(f"/spaces/{b['space_id']}"),
            )
        ]
    try:
        with conn.transaction():
            _ask(conn, provider, e, pid, b["space_id"], b)
    except HTTPException as exc:
        return [_reply(_explain(exc), private=True)]
    return [_reply("On it. The answer will be posted here and in Conclave.")]
