"""broker-svc: the only place task tokens are minted.

The agent never decides its own privileges. Every tool call's activity asks for a token just before the call;
the broker intersects three things and signs a token for one task, one MCP server and five minutes:

  1. the data ceiling: the task's epoch must still be live (the token carries its permitted-set hash)
  2. the agent's job: the tool must be in the task's scope (its role's tools, narrowed by any parent task)
  3. the requester: Cedar must allow this person to use this tool

Revocation is a refusal to mint: an ended epoch or a cancelled task gets nothing, nor does a subagent whose run is over.
"""

from __future__ import annotations

import logging
import time
import uuid

from conclave_contracts import TaskTokenRequest, TaskTokenResponse, server_of_tool
from conclave_db import Database
from conclave_service import AppCaller, create_app
from conclave_telemetry import bind_log_context, log_event
from fastapi import HTTPException

from broker_svc.checks.connector_rules import check_connector
from broker_svc.checks.exact_approval import ApprovedCall, use_exact_approval
from broker_svc.checks.task_checks import check_task
from broker_svc.denials import Denied, record_denial
from broker_svc.signing import ISSUER, TTL_SECONDS, audience_for, signer
from broker_svc.task_context import TaskContext, load_task_context, load_workflow_run
from broker_svc.tool_call import ToolCall, load_approval_mode

log = logging.getLogger("conclave.broker")


app = create_app("broker-svc", ready=lambda: db.check())


db = Database()


@app.get("/.well-known/jwks.json")
def jwks() -> dict:
    return signer.jwks()


@app.post("/v1/task-tokens", response_model=TaskTokenResponse)
def mint(req: TaskTokenRequest, _=AppCaller) -> TaskTokenResponse:
    try:
        server = server_of_tool(req.tool)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    audience = audience_for(server)
    jti = uuid.uuid4().hex
    bind_log_context(task_id=req.task_id, tool=req.tool, jti=jti)
    denial = ""
    with db.tx() as conn:
        context = load_task_context(conn, req.task_id, server)
        try:
            approved = _check_call(conn, req, server, context, jti)
        except Denied as denied:
            denial = str(denied)
            record_denial(conn, jti, req, audience, denial)
        else:
            claims = _claims(req, context, approved, audience, jti)
            conn.execute(
                "insert into token_mint_log (jti, task_id, audience, tool, decision) values (%s, %s, %s, %s, 'allowed')",
                (jti, req.task_id, audience, req.tool),
            )
    if denial:
        bind_log_context(decision="denied", reason=denial)
        log_event(log, logging.WARNING, "token.denied", f"denied token for {req.tool}: {denial}")
        raise HTTPException(403, {"error": "token_denied", "reason": denial})
    bind_log_context(decision="allowed")
    log_event(log, logging.INFO, "token.minted", f"minted token for {req.tool}")
    return TaskTokenResponse(token=signer.sign(claims), expires_at=claims["exp"], audience=audience)


def _check_call(conn, req: TaskTokenRequest, server: str, context: TaskContext, jti: str) -> ApprovedCall:
    call = ToolCall(req, server, context.connector, load_approval_mode(conn, req.tool))
    check_task(conn, call, context, load_workflow_run(conn, context))
    check_connector(conn, call, context)
    if call.checks_approval_here:
        return use_exact_approval(conn, req, context.task, jti)
    return ApprovedCall()


def _claims(
    req: TaskTokenRequest, context: TaskContext, approved: ApprovedCall, audience: str, jti: str
) -> dict:
    task, now = context.task, int(time.time())
    return {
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
        "plabels_hash": context.epoch["plabels_hash"],
        **approved.claims(),
    }
