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

import secrets
from typing import Any

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.config.roles import _require_active
from session_svc.notifications.delivery.claiming import claim, frozen
from session_svc.notifications.delivery.results import record_result
from session_svc.notifications.event_notices.settling import load_approval
from session_svc.notifications.preferences import firm_channels
from session_svc.spaces.membership.task_context import first_time
from session_svc.teams.chat.asking import _channel, _personal
from session_svc.teams.chat.deciding import _decide
from session_svc.teams.chat.linking import (
    _finish_link,
    _invite,
    _link_request,
    _reply,
    _unlink,
    linked_person,
)
from session_svc.teams.chat.room_delivery import _personal_target, _prepare_room, room_sent
from session_svc.teams.chat.schemas import ChatEventIn, ClaimIn, ConnectionIn, LinkIn, SentIn, UnlinkIn
from session_svc.teams.chat.service_urls import NAMES, ChatAdapter, Provider, _hash, teams_service_url_ok
from session_svc.teams.chat.visibility import outside_block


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
            from session_svc.features.evaluation import is_feature_enabled, is_firm_feature_enabled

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
            from session_svc.features.evaluation import is_firm_feature_enabled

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
        from session_svc.features.evaluation import is_feature_enabled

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

    from session_svc.tasks.launches.outcomes import AgentsCaller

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
