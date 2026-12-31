from __future__ import annotations

import json
import secrets

from conclave_service import new_id

from session_svc.notifications.notify import notify
from session_svc.notifications.preferences import public_url
from session_svc.teams.chat.schemas import ChatEventIn
from session_svc.teams.chat.service_urls import LINK_MINUTES, MAX_TRIES, NAMES, _hash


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


def _unlink(conn, provider: str, pid: str) -> bool:
    return bool(
        conn.execute(
            "update chat_account set unlinked_at = now() where provider = %s and principal_id = %s and unlinked_at is null",
            (provider, pid),
        ).rowcount
    )
