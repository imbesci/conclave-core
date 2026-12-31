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

import psycopg
from conclave_contracts import (
    CHILD_DENIED_TOOLS,
    TaskTokenRequest,
    TaskTokenResponse,
    server_of_tool,
    tool_matches,
)
from conclave_db import Database
from conclave_policy import authorize_tool, expire_space_wall_crossings
from conclave_service import AppCaller, create_app
from conclave_telemetry import bind_log_context, log_event
from fastapi import HTTPException

from broker_svc.approval_checks import (
    _check_approved_write,
    _check_without_approval,
    _load_approval,
    _load_task_context,
)
from broker_svc.connector_rules import _check_connector_rules
from broker_svc.denials import _deny
from broker_svc.signing import ISSUER, TTL_SECONDS, audience_for, signer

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
    denial: str | None = None
    with db.tx() as conn:
        ctx = _load_task_context(req, server, conn)
        if not ctx:
            raise HTTPException(404, "unknown task")
        task = ctx["task_row"]
        bind_log_context(
            root_task_id=task["root_task_id"],
            space_id=task["space_id"],
            epoch=task["epoch"],
            principal_id=task["requested_by"],
            agent=task["agent_role"],
        )
        epoch = ctx["epoch_row"]
        requester = ctx["requester_row"]
        space_row = ctx["space_row"]
        if task["status"] == "running" and expire_space_wall_crossings(
            conn, task["space_id"], origin="broker-svc"
        ):
            task = conn.execute("select * from task where task_id = %s", (req.task_id,)).fetchone()
            epoch = conn.execute(
                "select * from epoch where space_id = %s and epoch = %s",
                (task["space_id"], task["epoch"]),
            ).fetchone()
        cc = ctx["connector_row"]
        _SERVER_GATED_MCP = frozenset(
            {
                "sandbox.export",
                "sandbox.snapshot",
                "sandbox.office_preview_slides",
                "sandbox.office_create",
                "sandbox.office_mutate",
                "sandbox.render_deliverable",
                "crm.create_note",
                "docs.publish",
            }
        )
        ov_mode: str | None = None
        try:
            ov_row = conn.execute(
                "select mode from tool_approval_override where tool = %s",
                (req.tool,),
            ).fetchone()
            ov_mode = ov_row["mode"] if ov_row else None
        except psycopg.errors.UndefinedTable:
            ov_mode = None
        except Exception:
            ov_mode = "required"
        tool_requires_approval = (
            ov_mode == "required"
            if ov_mode in ("required", "none")
            else (server == "actions" or req.tool in ("crm.create_note", "docs.publish"))
        )
        safe_tools = set((cc.get("replay_safe_tools") or []) if cc else [])
        leaf = req.tool.split(".", 1)[-1]
        is_write_connector = (
            server == "actions"
            or req.tool in ("crm.create_note", "docs.publish")
            or (
                bool(cc and cc.get("access_mode") == "read_write")
                and req.tool not in safe_tools
                and leaf not in safe_tools
            )
        )
        is_child = task["parent_task_id"] is not None or task["root_task_id"] != task["task_id"]
        root = (
            {"status": ctx["root_status"]}
            if (is_child and ctx["root_status"] is not None)
            else (None if is_child else task)
        )
        wf_row = None
        if task.get("purpose") == "workflow":
            run_ref = task.get("purpose_ref") or (ctx["root_purpose_ref"] if is_child else None)
            if run_ref:
                wf_row = conn.execute(
                    """select w.workflow_id, w.write_policy, w.approver_mode, r.untrusted_trigger
                       from workflow_run r join workflow_agent w using (workflow_id)
                       where r.run_id = %s""",
                    (run_ref,),
                ).fetchone()
        if task["status"] != "running":
            denial = f"task is {task['status']}"
        elif not root or root["status"] != "running":
            denial = f"root task is {root['status'] if root else 'missing'}"
        elif is_child and req.tool in CHILD_DENIED_TOOLS:
            denial = f"{req.tool} is not available to a delegated task"
        elif not requester.get("active", True):
            denial = "requester account is inactive"
        elif epoch["end_reason"] == "revocation":
            denial = "epoch ended by an entitlement change"
        elif not any(tool_matches(p, req.tool) for p in task["scope"]):
            denial = f"{req.tool} is outside this agent's scope"
        elif wf_row and wf_row.get("write_policy") == "read_only" and is_write_connector:
            denial = "workflow agent is configured as read-only"
        elif not authorize_tool(requester, req.tool, writes=is_write_connector):
            service_write_ok = False
            if (
                requester.get("is_service")
                and is_write_connector
                and wf_row is not None
                and wf_row.get("write_policy") in ("propose_writes", "auto_internal")
            ):
                space_meta = space_row
                approved_row = _load_approval(req, conn, task)
                service_write_ok = _check_approved_write(
                    req,
                    server,
                    conn,
                    task,
                    cc,
                    tool_requires_approval,
                    wf_row,
                    service_write_ok,
                    space_meta,
                    approved_row,
                )
            if not service_write_ok:
                denial = f"{task['requested_by']} may not use {req.tool}"
        denial = _check_connector_rules(
            req, server, denial, conn, task, space_row, cc, leaf, is_write_connector
        )
        promoted_args_digest: str | None = None
        promoted_call_id: str | None = None
        if not denial and ov_mode == "required" and server != "actions" and req.tool not in _SERVER_GATED_MCP:
            denial, promoted_args_digest, promoted_call_id = _check_without_approval(
                req, jti, denial, conn, task, promoted_args_digest, promoted_call_id
            )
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
                **({"args_digest": promoted_args_digest} if promoted_args_digest else {}),
                **({"call_id": promoted_call_id} if promoted_call_id else {}),
            }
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
