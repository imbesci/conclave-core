"""broker-svc: the only place task tokens are minted.

The agent never decides its own privileges. Every tool call's activity asks for a token just before the call;
the broker intersects three things and signs a token for one task, one MCP server and five minutes:

  1. the data ceiling: the task's epoch must still be live (the token carries its permitted-set hash)
  2. the agent's job: the tool must be in the task's scope (its role's tools, narrowed by any parent task)
  3. the requester: Cedar must allow this person to use this tool

Revocation is a refusal to mint: an ended epoch or a cancelled task gets nothing.
"""

from __future__ import annotations

import json
import os
import time
import uuid

from conclave_contracts import TaskTokenRequest, TaskTokenResponse, server_of_tool, tool_matches
from conclave_db import Database
from conclave_policy import authorize_tool, compute_scope, may_stay
from conclave_service import AppCaller, create_app
from fastapi import HTTPException

from .signer import make_signer

app = create_app("broker-svc", ready=lambda: db.check())
db = Database()
signer = make_signer()

ISSUER = os.environ.get("CONCLAVE_BROKER_ISSUER", "https://broker.conclave.internal")
AUDIENCE_BASE = os.environ.get("CONCLAVE_MCP_AUDIENCE_BASE", "https://mcp.conclave.internal/")
TTL_SECONDS = int(os.environ.get("CONCLAVE_TASK_TOKEN_TTL", "300"))


def audience_for(server: str) -> str:
    return f"{AUDIENCE_BASE.rstrip('/')}/{server}"


@app.get("/.well-known/jwks.json")
def jwks() -> dict:
    return signer.jwks()


def _deny(conn, jti: str, req: TaskTokenRequest, audience: str, reason: str) -> None:
    conn.execute(
        "insert into token_mint_log (jti, task_id, audience, tool, decision, reason) values (%s, %s, %s, %s, 'denied', %s)",
        (jti, req.task_id, audience, req.tool, reason),
    )


@app.post("/v1/task-tokens", response_model=TaskTokenResponse)
def mint(req: TaskTokenRequest, _=AppCaller) -> TaskTokenResponse:
    try:
        server = server_of_tool(req.tool)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    audience = audience_for(server)
    jti = uuid.uuid4().hex
    denial: str | None = None
    with db.tx() as conn:
        task = conn.execute("select * from task where task_id = %s", (req.task_id,)).fetchone()
        if not task:
            raise HTTPException(404, "unknown task")
        epoch = conn.execute(
            "select * from epoch where space_id = %s and epoch = %s", (task["space_id"], task["epoch"])
        ).fetchone()
        requester = conn.execute(
            "select * from principal where principal_id = %s", (task["requested_by"],)
        ).fetchone()
        if task["status"] == "running":
            # Enforce real-time wall-crossing expiry for ANY member of this space (not only requested_by — M9/N7).
            expired_wcs = conn.execute(
                """update wall_crossing set status = 'expired', revoked_at = now()
                   where space_id = %s and status = 'approved' and expires_at <= now()
                   returning crossing_id, principal_id""",
                (task["space_id"],),
            ).fetchall()
            if expired_wcs:
                space = conn.execute(
                    "select * from space where space_id = %s for update", (task["space_id"],)
                ).fetchone()
                removed_any = False
                for wc in expired_wcs:
                    still_active = conn.execute(
                        """select 1 from wall_crossing
                           where principal_id = %s and space_id = %s and status = 'approved' and expires_at > now()
                           limit 1""",
                        (wc["principal_id"], task["space_id"]),
                    ).fetchone()
                    if still_active or (space and may_stay(conn, wc["principal_id"], space)):
                        continue  # another crossing, or they belong here without one
                    del_row = conn.execute(
                        "delete from space_member where space_id = %s and principal_id = %s returning principal_id",
                        (task["space_id"], wc["principal_id"]),
                    ).fetchone()
                    conn.execute(
                        "update task set status = 'cancelled', ended_at = now() where space_id = %s and requested_by = %s and status = 'running'",
                        (task["space_id"], wc["principal_id"]),
                    )
                    if del_row:
                        removed_any = True
                        conn.execute(
                            "update channel_binding set enabled = false, updated_at = now() where space_id = %s and created_by = %s and deleted_at is null",
                            (task["space_id"], wc["principal_id"]),
                        )
                if removed_any and space and space["kind"] == "private":
                    # Rotate epoch cleanly with end_reason='revocation' and post notice (N7).
                    cur_ep = space["current_epoch"]
                    conn.execute(
                        "update epoch set ended_at = now(), end_reason = 'revocation' where space_id = %s and epoch = %s and ended_at is null",
                        (space["space_id"], cur_ep),
                    )
                    conn.execute(
                        """update epoch set end_reason = 'revocation' where space_id = %s and epoch in (
                             select epoch from task where space_id = %s and status = 'running') and ended_at is not null""",
                        (space["space_id"], space["space_id"]),
                    )
                    conn.execute(
                        "update task set status = 'cancelled', ended_at = now() where space_id = %s and status = 'running'",
                        (space["space_id"],),
                    )
                    mems = [
                        r["principal_id"]
                        for r in conn.execute(
                            "select principal_id from space_member where space_id = %s order by principal_id",
                            (space["space_id"],),
                        ).fetchall()
                    ]
                    scope = compute_scope(conn, space, mems)
                    nxt = cur_ep + 1
                    conn.execute(
                        """insert into epoch (space_id, epoch, participants, audience, permitted_label_ids, plabels_hash)
                           values (%s, %s, %s, %s, %s, %s)""",
                        (
                            space["space_id"],
                            nxt,
                            scope.participants,
                            json.dumps(scope.audience),
                            scope.permitted_label_ids,
                            scope.plabels_hash,
                        ),
                    )
                    conn.execute(
                        "update space set current_epoch = %s where space_id = %s", (nxt, space["space_id"])
                    )
                    conn.execute(
                        """insert into message (message_id, space_id, epoch, author, kind, body)
                           values (%s, %s, %s, 'system', 'event', %s)""",
                        (
                            f"msg_{uuid.uuid4().hex[:20]}",
                            space["space_id"],
                            nxt,
                            json.dumps(
                                {
                                    "text": "A wall-crossing window expired · running tasks stopped and agents restarted",
                                    "kind_detail": "wall_crossing_ended",
                                }
                            ),
                        ),
                    )
                    conn.execute(
                        "select pg_notify('conclave_live', %s)",
                        (
                            json.dumps(
                                {
                                    "type": "space_event",
                                    "kind": "epoch_rotated",
                                    "space_id": space["space_id"],
                                    "epoch": nxt,
                                    "origin": "broker-svc",
                                },
                                separators=(",", ":"),
                            ),
                        ),
                    )
                task = conn.execute("select * from task where task_id = %s", (req.task_id,)).fetchone()
                epoch = conn.execute(
                    "select * from epoch where space_id = %s and epoch = %s",
                    (task["space_id"], task["epoch"]),
                ).fetchone()
        cc = conn.execute("select * from connector_config where server_id = %s", (server,)).fetchone()
        is_write_connector = bool(cc and cc.get("access_mode") == "read_write") or server == "actions"
        if task["status"] != "running":
            denial = f"task is {task['status']}"
        elif not requester.get("active", True):
            denial = "requester account is inactive"
        elif epoch["end_reason"] == "revocation":
            denial = "epoch ended by an entitlement change"
        elif not any(tool_matches(p, req.tool) for p in task["scope"]):
            denial = f"{req.tool} is outside this agent's scope"
        elif not authorize_tool(requester, req.tool, writes=is_write_connector):
            denial = f"{task['requested_by']} may not use {req.tool}"
        eff_tools = [req.tool]
        if req.tool == "sandbox.snapshot":
            eff_tools.append("sandbox.export")
        if not denial:
            # Enforce live platform kill-switches, connector rollout scopes, and division tool ceilings.
            pc = conn.execute("select * from platform_config order by version desc limit 1").fetchone()
            if pc:
                if pc.get("actions_frozen") and is_write_connector:
                    denial = "outbound actions are frozen by platform policy"
                elif server in (pc.get("disabled_servers") or []):
                    denial = f"server {server} is disabled by platform policy"
                elif any(
                    tool_matches(p, t_name)
                    for p in (pc.get("disabled_tools") or [])
                    for t_name in eff_tools
                ):
                    denial = f"{req.tool} is disabled by platform policy"
        if not denial:
            space_row = conn.execute("select space_id, division_id from space where space_id = %s", (task["space_id"],)).fetchone()
            div_id = space_row.get("division_id") if space_row else None
            if cc:
                if not cc["enabled"]:
                    denial = f"connector {server} is disabled"
                elif cc["rollout_scope"] == "divisions" and div_id not in (cc["allowed_divisions"] or []):
                    denial = f"connector {server} is not enabled for this division"
                elif cc["rollout_scope"] == "spaces" and task["space_id"] not in (cc["allowed_spaces"] or []):
                    denial = f"connector {server} is not enabled for this space"
            is_custom_connector = bool(cc and server not in {"store1", "docs", "crm", "actions", "sandbox"})
            if not denial and div_id and not is_custom_connector:
                div = conn.execute("select enabled_tools from division where division_id = %s", (div_id,)).fetchone()
                if div and div["enabled_tools"] and not all(
                    any(tool_matches(p, t_name) for p in div["enabled_tools"]) for t_name in eff_tools
                ):
                    denial = f"{req.tool} is disabled for division {div_id}"
        if denial:
            _deny(conn, jti, req, audience, denial)
        else:
            now = int(time.time())
            claims = {
                "iss": ISSUER,
                "aud": audience,
                "sub": f"task:{task['task_id']}",
                "jti": jti,
                "iat": now,
                "exp": now + TTL_SECONDS,
                "space": task["space_id"],
                "epoch": task["epoch"],
                "requested_by": task["requested_by"],
                "agent": task["agent_role"],
                "root_task": task["root_task_id"],
                "scope": req.tool,
                "plabels_hash": epoch["plabels_hash"],
            }
            conn.execute(
                "insert into token_mint_log (jti, task_id, audience, tool, decision) values (%s, %s, %s, %s, 'allowed')",
                (jti, req.task_id, audience, req.tool),
            )
    if denial:
        # Committed above so the denial shows in the task's maze view; the caller gets a 403 it can report.
        raise HTTPException(403, {"error": "token_denied", "reason": denial})
    return TaskTokenResponse(token=signer.sign(claims), expires_at=claims["exp"], audience=audience)
