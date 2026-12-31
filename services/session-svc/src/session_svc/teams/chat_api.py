"""Core's side of the Teams adapter (``conclave-edge/services/chat-adapter``).

The adapter checks that a message really comes from Teams and speaks its formats; everything that decides
anything happens here. It may only call ``/v1/chat/*``: it says which chat account did something, never which person, and
gets back only what may be shown there.

- Only accounts a person linked themselves act. Linking takes the link from the chat *and* a code from the web page, so a
  link passed on to somebody else links nothing.
- Room content leaves only through ``bridge.py``'s checks, repeated right before sending.
- Approvals can be decided from a chat only where the firm and the policy's owner both allow it.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import secrets
from typing import Any, Literal
from urllib.parse import urlparse

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, new_id, require_caller_roles
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from session_svc.approvals.approvals_api import _decide_approval_in_tx
from session_svc.config.common import _require_active
from session_svc.notifications.delivery import claim, frozen, record_result
from session_svc.notifications.event_notices import action_words, load_approval
from session_svc.notifications.notify import notify
from session_svc.notifications.preferences import firm_channels, public_url
from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership import _context_label_set, _ensure_personal_space, first_time
from session_svc.tasks.launches import Outcome, on_result
from session_svc.tasks.tasks_api import start_chat_run
from session_svc.teams.bridge import (
    _check_bridge_egress,
    approval_names,
    approval_outcome,
    build_agent_answer_card,
    build_approval_card,
    outgoing_problem,
    publish_approval_to_bridges,
    reply_binding,
)
from session_svc.verification.send_gate import approval_requires_in_app_check, message_egress_block
from session_svc.verification.verification import room_modes

log = logging.getLogger("conclave.chat")

ChatAdapter = require_caller_roles("edge:conclave-chat-adapter", "core:conclave-core")
Provider = Literal["teams"]
NAMES = {"teams": "Teams"}
LINK_MINUTES = 10
MAX_TRIES = 5
MAX_ASK = 4000
_TEAMS_SERVICE_HOSTS = frozenset(
    {
        "smba.trafficmanager.net",
        "smba.infra.gcc.teams.microsoft.com",
        "smba.infra.gov.teams.microsoft.us",
        "smba.infra.dod.teams.microsoft.us",
    }
)
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def teams_service_url_ok(url: str) -> bool:
    """True only for Microsoft's documented Teams Bot Framework connector hosts over https on port 443."""
    cleaned = (url or "").strip()
    if not cleaned or any(ord(c) < 32 or c.isspace() for c in cleaned):
        return False
    try:
        u = urlparse(cleaned)
        port = u.port
    except ValueError:
        return False
    if u.username or u.password or not u.hostname or u.query or u.fragment:
        return False
    host = u.hostname.lower().rstrip(".")
    extra = {
        h.strip().lower().rstrip(".")
        for h in os.environ.get("CONCLAVE_TEAMS_ALLOWED_SERVICE_HOSTS", "").split(",")
        if h.strip()
    }
    if host in extra:
        if host in _LOOPBACK_HOSTS:
            return u.scheme in ("http", "https")
        return u.scheme == "https" and port in (None, 443)
    return u.scheme == "https" and port in (None, 443) and host in _TEAMS_SERVICE_HOSTS


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


class ConnectionIn(BaseModel):
    workspace_id: str = Field(default="", max_length=200)
    workspace_name: str = Field(default="", max_length=200)
    bot_name: str = Field(default="", max_length=200)
    state: Literal["ok", "error"] = "ok"
    detail: str = Field(default="", max_length=300)


class ChatEventIn(BaseModel):
    event_id: str = Field(min_length=1, max_length=300)
    type: Literal["message", "decide", "installed"]
    workspace_id: str = Field(min_length=1, max_length=200)
    user_id: str = Field(default="", max_length=200)
    user_name: str = Field(default="", max_length=200)
    scope: Literal["personal", "channel"]
    conversation_id: str = Field(min_length=1, max_length=400)
    thread_ref: str = Field(default="", max_length=400)
    service_url: str = Field(default="", max_length=300)
    service_url_verified: bool | None = None
    text: str = Field(default="", max_length=12_000)
    approval_id: str = Field(default="", max_length=100)
    allow: bool | None = None


class ClaimIn(BaseModel):
    limit: int = Field(default=10, ge=1, le=25)


class SentIn(BaseModel):
    attempt: int = Field(ge=1, le=100)
    ok: bool
    error: str = Field(default="", max_length=300)
    retry_after: float | None = Field(default=None, ge=0, le=86_400)
    gone: bool = False
    ref: str = Field(default="", max_length=200)


class LinkIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=200)
    token: str = Field(min_length=20, max_length=100)


class UnlinkIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=200)


def _reply(
    text: str, *, private: bool = False, replace: bool = False, links: list[dict] | None = None
) -> dict:
    """``private``: only this person may see it. ``replace``: in place of the message whose button was pressed."""
    return {"text": text, "private": private, "replace": replace, "links": links or []}


def _open(path: str, text: str = "Open in Conclave") -> list[dict]:
    url = public_url(path)
    return [{"text": text, "url": url}] if url else []


def linked_person(conn, provider: str, workspace_id: str, user_id: str) -> str | None:
    row = conn.execute(
        """select a.principal_id from chat_account a join principal p using (principal_id)
           where a.provider = %s and a.workspace_id = %s and a.external_user_id = %s and a.unlinked_at is null
             and p.active and not p.is_service""",
        (provider, workspace_id, user_id),
    ).fetchone()
    return row["principal_id"] if row else None


def _invite(conn, provider: str, e: ChatEventIn) -> dict:
    """The one thing a person who hasn't linked their account gets."""
    if e.scope == "channel" and provider == "teams":
        return _reply("To use Conclave here, first send me a direct message to connect your account.")
    token = secrets.token_urlsafe(32)
    whose = _link_key(provider, e.workspace_id, e.user_id)
    conn.execute("delete from ephemeral_token where kind = 'chat_link' and lookup_key = %s", (whose,))
    conn.execute(
        """insert into ephemeral_token (kind, token_key, lookup_key, payload, expires_at)
           values ('chat_link', %s, %s, %s, now() + make_interval(mins => %s))""",
        (
            _hash(token),
            whose,
            json.dumps(
                {
                    "provider": provider,
                    "workspace_id": e.workspace_id,
                    "external_user_id": e.user_id,
                    "external_name": e.user_name,
                    "code_hash": None,
                }
            ),
            LINK_MINUTES,
        ),
    )
    return _reply(
        f"Connect your Conclave account to continue. The link works once, for {LINK_MINUTES} minutes, and only for you.",
        private=True,
        links=_open(f"/connect/{provider}#{token}", "Connect my account"),
    )


def _link_key(provider: str, workspace_id: str, user_id: str) -> str:
    return f"{provider}\n{workspace_id}\n{user_id}"


def _link_request(row: dict | None) -> dict | None:
    """The request as the code here reads it: one flat dict, with the token's hash under its old name."""
    if not row:
        return None
    return {**row, **row["payload"], "token_hash": row["token_key"]}


def _drop_link_request(conn, req: dict) -> None:
    conn.execute(
        "delete from ephemeral_token where kind = 'chat_link' and token_key = %s", (req["token_hash"],)
    )


def _finish_link(conn, provider: str, e: ChatEventIn) -> dict | None:
    """A six-digit code from somebody with an open request: the last step of linking. ``None`` when it isn't one."""
    code = "".join(c for c in e.text if c.isalnum())
    if e.scope != "personal" or len(code) != 6 or not code.isdigit() or not code.isascii():
        return None
    req = _link_request(
        conn.execute(
            """select * from ephemeral_token where kind = 'chat_link' and lookup_key = %s
                 and payload ->> 'code_hash' is not null and expires_at > now() for update""",
            (_link_key(provider, e.workspace_id, e.user_id),),
        ).fetchone()
    )
    if not req:
        return None
    if not secrets.compare_digest(req["code_hash"], _hash(f"{req['token_hash']}:{code}")):
        if req["tries"] + 1 >= MAX_TRIES:
            _drop_link_request(conn, req)
            return _reply("That code is wrong too often. Send me any message to start again.", private=True)
        conn.execute(
            "update ephemeral_token set tries = tries + 1 where kind = 'chat_link' and token_key = %s",
            (req["token_hash"],),
        )
        return _reply("That code isn’t right. Check the page in Conclave and try again.", private=True)
    pid = req["principal_id"]
    _drop_link_request(conn, req)
    person = conn.execute(
        "select active, is_service, display_name from principal where principal_id = %s", (pid,)
    ).fetchone()
    if not person or not person["active"] or person["is_service"]:
        return _reply("That Conclave account can’t be connected.", private=True)
    conn.execute(
        """update chat_account set unlinked_at = now() where provider = %s and unlinked_at is null
             and (principal_id = %s or (workspace_id = %s and external_user_id = %s))""",
        (provider, pid, e.workspace_id, e.user_id),
    )
    conn.execute(
        """insert into chat_account (account_id, provider, workspace_id, external_user_id, external_name, principal_id)
           values (%s, %s, %s, %s, %s, %s)""",
        (new_id("cha"), provider, e.workspace_id, e.user_id, e.user_name or req["external_name"], pid),
    )
    notify(
        conn,
        [pid],
        kind="account.connected",
        title=f"{NAMES[provider]} is now connected to your Conclave account",
        body="If this wasn’t you, disconnect it in your notification settings.",
        link="/notifications/settings",
    )
    return _reply(
        f"Connected as {person['display_name']}. Ask me something here, or send “waiting” to see what needs you.",
        private=True,
    )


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
        from session_svc.notifications.morning_brief import build_brief, outside_brief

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
    from session_svc.governance.compliance import expire_wall_crossings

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


def outside_block_reason(
    conn, provider: str, a: dict, *, in_channel: bool, firm: dict | None = None
) -> tuple[int, Any] | None:
    """Why this approval must be decided in Conclave, or ``None`` if it may be decided from ``provider``.

    Shared by the chat adapter and the legacy bridge callback; fails closed unless the channel is enabled,
    outside decisions are turned on, verification does not require in-app review, and every governing policy
    explicitly opted in.
    """
    ch = (firm or firm_channels(conn)).get(provider) or {}
    if not ch.get("enabled") or frozen(conn):
        return 403, "outside-app decisions are switched off for this channel"
    if approval_requires_in_app_check(conn, a, a["space_id"]):
        return 409, {
            "error": "check_required",
            "reason": "This must be checked in Conclave before it can be approved.",
        }
    if not ch.get("allow_decisions"):
        return 403, "outside-app decisions are not enabled for this channel"
    stages, i = a.get("stages") or [], int(a.get("current_stage") or 0)
    role = stages[i].get("role", "requester") if i < len(stages) else "requester"
    if in_channel and a.get("space_kind") == "private" and role != "requester":
        return 403, "non-requester policy stages on private rooms must be decided in Conclave"
    names = [str(n) for n in (a.get("summary") or {}).get("matched_policies") or []]
    policy_id = a.get("policy_id")
    if not policy_id and not names:
        return 403, "approvals without an opted-in policy must be decided in Conclave"
    rows = conn.execute(
        "select policy_id, name, enabled, decide_outside_app from approval_policy where policy_id = %s or name = any(%s)",
        (policy_id, names),
    ).fetchall()
    if not rows:
        return 403, "governing approval policy no longer permits outside-app decisions"
    if policy_id and not any(r["policy_id"] == policy_id for r in rows):
        return 403, "governing approval policy no longer permits outside-app decisions"
    if not set(names) <= {r["name"] for r in rows}:
        return 403, "governing approval policy no longer permits outside-app decisions"
    if not all(r["enabled"] and r["decide_outside_app"] for r in rows):
        return 403, "governing approval policy requires deciding in Conclave"
    return None


def outside_block(conn, provider: str, a: dict, *, in_channel: bool, firm: dict | None = None) -> bool:
    """True when this approval has to be decided in the app."""
    return outside_block_reason(conn, provider, a, in_channel=in_channel, firm=firm) is not None


def _can_view_approval(conn, a: dict, pid: str) -> bool:
    """True only when ``pid`` is a live authorized party to ``a`` (via the shared ``viewer_access`` rule)."""
    from session_svc.access.viewer_access import viewer_may_read_approval

    return viewer_may_read_approval(conn, a, pid, include_future_stages=True, allow_division_compliance=False)


def _decide(conn, db: Database, provider: str, e: ChatEventIn, pid: str) -> list[dict]:
    a = load_approval(conn, e.approval_id) if e.approval_id and e.allow is not None else None
    gone = [_reply("This approval isn’t available to you.", private=True)]
    if not a:
        return gone
    if e.scope == "channel" and not reply_binding(conn, provider, e.conversation_id, a["space_id"]):
        return gone
    if not _can_view_approval(conn, a, pid):
        return gone
    if a["status"] != "pending":
        return [_reply(approval_outcome(conn, a), replace=True, links=_open(f"/inbox/{a['approval_id']}"))]
    if outside_block(conn, provider, a, in_channel=e.scope == "channel"):
        return [
            _reply(
                "This one has to be decided in Conclave.",
                private=True,
                links=_open(f"/inbox/{a['approval_id']}"),
            )
        ]
    conn.execute("select set_config('conclave.actor', %s, true)", (f"{pid} (via {NAMES[provider]})",))
    before = int(a["current_stage"] or 0)
    try:
        with conn.transaction():
            done = _decide_approval_in_tx(conn, a["approval_id"], pid, bool(e.allow))
    except HTTPException as exc:
        if exc.status_code == 403:
            return [_reply("You can’t decide this approval.", private=True)]
        if (
            exc.status_code == 409
            and isinstance(exc.detail, dict)
            and exc.detail.get("error") == "check_required"
        ):
            return [
                _reply(
                    str(exc.detail.get("reason") or "This must be checked in Conclave first."),
                    private=True,
                    links=_open(f"/inbox/{a['approval_id']}"),
                )
            ]
        return [
            _reply(
                "This approval is no longer waiting.", private=True, links=_open(f"/inbox/{a['approval_id']}")
            )
        ]
    if done["status"] != "pending" or int(done["current_stage"] or 0) != before:
        space = conn.execute("select * from space where space_id = %s", (a["space_id"],)).fetchone()
        publish_approval_to_bridges(conn, space=space, epoch=a["epoch"], approval=done, is_update=True)
    if done["status"] != "pending":
        conn.execute(
            "insert into run_wake (kind, ref_id) values ('approval', %s) on conflict do nothing",
            (a["approval_id"],),
        )
    return [
        _reply(approval_outcome(conn, {**a, **done}), replace=True, links=_open(f"/inbox/{a['approval_id']}"))
    ]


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


def _unlink(conn, provider: str, pid: str) -> bool:
    return bool(
        conn.execute(
            "update chat_account set unlinked_at = now() where provider = %s and principal_id = %s and unlinked_at is null",
            (provider, pid),
        ).rowcount
    )


def build_chat_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/chat/{provider}/connection")
    def report_connection(provider: Provider, body: ConnectionIn, _=ChatAdapter) -> dict:
        """The adapter says, about once a minute, whether its credentials work. Silence counts as not connected."""
        with db.tx() as conn:
            conn.execute(
                """update notification_channel set workspace_id = %s, workspace_name = %s, bot_name = %s,
                          conn_state = %s, conn_detail = %s, conn_seen_at = now() where channel = %s""",
                (body.workspace_id, body.workspace_name, body.bot_name, body.state, body.detail, provider),
            )
            return {"enabled": firm_channels(conn)[provider]["enabled"]}

    @router.post("/v1/chat/{provider}/events")
    def chat_event(provider: Provider, e: ChatEventIn, _=ChatAdapter) -> dict:
        """One message or button press, already proven to come from the provider. Repeats do nothing."""
        with db.tx() as conn:
            conn_row = conn.execute(
                "select workspace_id from notification_channel where channel = %s", (provider,)
            ).fetchone()
            if conn_row and conn_row["workspace_id"] and e.workspace_id != conn_row["workspace_id"]:
                raise HTTPException(403, "event workspace does not match connected workspace")
            if not first_time(conn, f"chat:{provider}", e.event_id, keep_seconds=2 * 86400):
                return {"duplicate": True, "replies": []}
            safe_service_url = (
                e.service_url.strip()
                if provider == "teams"
                and e.service_url_verified is not False
                and teams_service_url_ok(e.service_url)
                else ""
            )
            pid = linked_person(conn, provider, e.workspace_id, e.user_id) if e.user_id else None
            can_update_channel_url = bool(
                safe_service_url
                and e.type != "installed"
                and pid is not None
                and e.service_url_verified is not False
            )
            if e.scope == "channel":
                conn.execute(
                    """insert into chat_conversation (provider, conversation_id, workspace_id, scope, external_user_id, service_url)
                       values (%s, %s, %s, 'channel', '', %s)
                       on conflict (provider, conversation_id) do update
                         set service_url = case
                               when chat_conversation.service_url = '' and excluded.service_url <> '' then excluded.service_url
                               when %s and excluded.service_url <> '' then excluded.service_url
                               else chat_conversation.service_url
                             end,
                             updated_at = now()
                       where chat_conversation.scope = 'channel' and chat_conversation.workspace_id = excluded.workspace_id""",
                    (provider, e.conversation_id, e.workspace_id, safe_service_url, can_update_channel_url),
                )
            else:
                conn.execute(
                    """insert into chat_conversation (provider, conversation_id, workspace_id, scope, external_user_id, service_url)
                       values (%s, %s, %s, 'personal', %s, %s)
                       on conflict (provider, conversation_id) do update
                         set service_url = case
                               when excluded.service_url <> '' then excluded.service_url
                               else chat_conversation.service_url
                             end,
                             updated_at = now(),
                             external_user_id = excluded.external_user_id
                       where chat_conversation.scope = 'personal' and chat_conversation.workspace_id = excluded.workspace_id
                         and chat_conversation.external_user_id in ('', excluded.external_user_id)""",
                    (provider, e.conversation_id, e.workspace_id, e.user_id, safe_service_url),
                )
            if e.type == "installed":
                return {"replies": []}
            if not e.user_id:
                raise HTTPException(400, "user_id is required")
            from session_svc.features.features import is_feature_enabled, is_firm_feature_enabled

            if not is_firm_feature_enabled(conn, "microsoft_teams") or (
                pid and not is_feature_enabled(conn, "microsoft_teams", pid)
            ):
                return {"replies": [_reply(f"Conclave is switched off for {NAMES[provider]}.", private=True)]}
            if not firm_channels(conn)[provider]["enabled"]:
                return {"replies": [_reply(f"Conclave is switched off for {NAMES[provider]}.", private=True)]}
            if frozen(conn):
                return {
                    "replies": [
                        _reply("Conclave is paused here for now. Please use the web app.", private=True)
                    ]
                }
            done = _finish_link(conn, provider, e) if e.type == "message" else None
            if done:
                return {"replies": [done]}
            if not pid:
                return {"replies": [_invite(conn, provider, e)]}
            if e.type == "decide":
                replies = _decide(conn, db, provider, e, pid)
            elif e.scope == "personal":
                replies = _personal(conn, provider, e, pid)
            else:
                replies = _channel(conn, provider, e, pid)
        return {"replies": replies}

    @router.post("/v1/chat/{provider}/outbox")
    def chat_outbox(provider: Provider, body: ClaimIn, _=ChatAdapter) -> list[dict]:
        """What to send now. Every item was checked just before this returned; report each one back."""
        out: list[dict] = []
        with db.tx() as conn:
            from session_svc.features.features import is_firm_feature_enabled

            if not is_firm_feature_enabled(conn, "microsoft_teams"):
                return []
            firm = firm_channels(conn)
            for c in claim(conn, [provider], body.limit, prepare_room=_prepare_room):
                m = c["message"]
                item: dict[str, Any] = {
                    "delivery_id": c["delivery_id"],
                    "attempt": c["attempt"],
                    "kind": c["kind"],
                }
                if c.get("traceparent"):
                    item["traceparent"] = c["traceparent"]
                if c["kind"] == "room":
                    out.append({**item, "to": m["to"], "card": m["card"], "title": m["title"]})
                    continue
                to = _personal_target(conn, provider, c)
                if not to:
                    record_result(
                        conn, c["delivery_id"], c["attempt"], ok=False, gone=True, error="no address"
                    )
                    continue
                decide = None
                if m["kind"] == "approval.waiting":
                    a = load_approval(conn, str(m["source"].get("approval_id") or ""))
                    if (
                        a
                        and a["status"] == "pending"
                        and not outside_block(conn, provider, a, in_channel=False, firm=firm)
                    ):
                        decide = a["approval_id"]
                out.append(
                    {
                        **item,
                        "to": to,
                        "title": m["title"],
                        "body": m["body"],
                        "label": m["label"],
                        "link": m["link"],
                        "urgent": m["urgent"],
                        "items": m["items"],
                        "approval_id": decide,
                    }
                )
        return out

    @router.post("/v1/chat/{provider}/outbox/{delivery_id}")
    def chat_sent(provider: Provider, delivery_id: str, body: SentIn, _=ChatAdapter) -> dict:
        with db.tx() as conn:
            row = conn.execute(
                "select channel, room_delivery_id from notification_delivery where delivery_id = %s",
                (delivery_id,),
            ).fetchone()
            if not row or row["channel"] != provider:
                raise HTTPException(404, "unknown delivery")
            status = record_result(
                conn,
                delivery_id,
                body.attempt,
                ok=body.ok,
                error=body.error,
                retry_after=body.retry_after,
                gone=body.gone,
                provider_ref=body.ref,
            )
            room_sent(conn, row["room_delivery_id"], status, body.error)
        return {"status": status}

    def _request(conn, body: LinkIn) -> dict:
        person = _require_active(conn, body.principal_id)
        if person.get("is_service"):
            raise HTTPException(403, "service accounts cannot connect a chat account")
        from session_svc.features.features import is_feature_enabled

        if not is_feature_enabled(conn, "microsoft_teams", body.principal_id):
            raise HTTPException(403, "Microsoft Teams integration is disabled by feature flag policy.")
        row = _link_request(
            conn.execute(
                """select r.*, c.workspace_name from ephemeral_token r
                   left join notification_channel c on c.channel = r.payload ->> 'provider'
                   where r.kind = 'chat_link' and r.token_key = %s and r.expires_at > now() for update of r""",
                (_hash(body.token),),
            ).fetchone()
        )
        if not row or row["principal_id"] not in (None, body.principal_id):
            raise HTTPException(404, "this link has expired or was already used")
        return row

    @router.post("/v1/chat-accounts/link")
    def open_link(body: LinkIn, _=EdgeOrCoreCaller) -> dict:
        """What the page shows before the person agrees: whose chat account this is."""
        with db.tx() as conn:
            r = _request(conn, body)
            return {
                "provider": r["provider"],
                "external_name": r["external_name"],
                "workspace_name": r["workspace_name"] or "",
            }

    @router.post("/v1/chat-accounts/confirm")
    def confirm_link(body: LinkIn, _=EdgeOrCoreCaller) -> dict:
        """The signed-in person agrees. They get a code to type into the chat, which proves it is theirs."""
        code = f"{secrets.randbelow(1_000_000):06d}"
        with db.tx() as conn:
            r = _request(conn, body)
            conn.execute(
                """update ephemeral_token set principal_id = %s, tries = 0,
                          payload = payload || jsonb_build_object('code_hash', %s::text)
                   where kind = 'chat_link' and token_key = %s""",
                (body.principal_id, _hash(f"{r['token_hash']}:{code}"), r["token_hash"]),
            )
        return {"provider": r["provider"], "code": code, "expires_at": r["expires_at"]}

    @router.post("/v1/chat-accounts/{provider}/unlink")
    def unlink(provider: Provider, body: UnlinkIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            _require_active(conn, body.principal_id)
            return {"unlinked": _unlink(conn, provider, body.principal_id)}

    from session_svc.tasks.launches import AgentsCaller

    @router.post("/v1/approval-wakes/claim")
    def claim_wakes(_=AgentsCaller) -> list[str]:
        """Approvals whose waiting run should be woken. Each comes back until it is confirmed or has been tried enough."""
        with db.tx() as conn:
            rows = conn.execute(
                """update run_wake set attempts = attempts + 1, not_before = now() + interval '30 seconds'
                   where kind = 'approval'
                     and ref_id in (select ref_id from run_wake
                                    where kind = 'approval' and not_before <= now() and attempts < 10
                                    order by created_at limit 20 for update skip locked)
                   returning ref_id"""
            ).fetchall()
        return [r["ref_id"] for r in rows]

    @router.post("/v1/approval-wakes/{approval_id}/done")
    def wake_done(approval_id: str, _=AgentsCaller) -> dict:
        with db.tx() as conn:
            conn.execute("delete from run_wake where kind = 'approval' and ref_id = %s", (approval_id,))
        return {"ok": True}

    return router


def connection_summary(conn) -> list[dict[str, Any]]:
    """For the admin page: which channels are set up, whether they work, and what is stuck."""
    firm = firm_channels(conn)
    stuck = {
        r["channel"]: r
        for r in conn.execute(
            """select channel, count(*) filter (where status = 'queued' and attempts > 0)::int as retrying,
                      count(*) filter (where status = 'failed')::int as failed,
                      max(sent_at) as last_sent_at
               from notification_delivery where created_at > now() - interval '1 day' group by channel"""
        ).fetchall()
    }
    linked = {
        r["provider"]: r["n"]
        for r in conn.execute(
            "select provider, count(*)::int as n from chat_account where unlinked_at is null group by provider"
        ).fetchall()
    }
    out = []
    for ch, f in firm.items():
        chat, s = f["chat"], stuck.get(ch) or {}
        state = "ready" if f["configured"] else "off"
        detail = ""
        if ch in NAMES and chat and not f["configured"]:
            state = "problem"
            detail = chat["detail"] or (
                "The adapter has stopped reporting."
                if not chat["fresh"]
                else "Set the web address of Conclave."
            )
        out.append(
            {
                "channel": ch,
                "state": state,
                "detail": detail,
                "enabled": f["enabled"],
                "allow_body": f["allow_body"],
                "allow_decisions": f["allow_decisions"],
                "workspace_name": chat["workspace_name"] if chat else "",
                "bot_name": chat["bot_name"] if chat else "",
                "linked_people": linked.get(ch, 0),
                "retrying": s.get("retrying", 0),
                "failed": s.get("failed", 0),
                "last_sent_at": s.get("last_sent_at"),
            }
        )
    return out
