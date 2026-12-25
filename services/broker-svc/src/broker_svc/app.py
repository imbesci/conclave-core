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
        safe_tools = set((cc.get("replay_safe_tools") or []) if cc else [])
        leaf = req.tool.split(".", 1)[-1]
        is_write_connector = server == "actions" or (
            bool(cc and cc.get("access_mode") == "read_write") and req.tool not in safe_tools and leaf not in safe_tools
        )
        wf_row = None
        if task.get("purpose") == "workflow":
            run_ref = task.get("purpose_ref")
            if not run_ref and task.get("root_task_id") and task["root_task_id"] != task["task_id"]:
                rt = conn.execute("select purpose_ref from task where task_id = %s", (task["root_task_id"],)).fetchone()
                run_ref = rt["purpose_ref"] if rt else None
            if run_ref:
                wf_row = conn.execute(
                    """select w.workflow_id, w.write_policy, w.approver_mode, r.untrusted_trigger
                       from workflow_run r join workflow_agent w using (workflow_id)
                       where r.run_id = %s""",
                    (run_ref,),
                ).fetchone()
        if task["status"] != "running":
            denial = f"task is {task['status']}"
        elif not requester.get("active", True):
            denial = "requester account is inactive"
        elif epoch["end_reason"] == "revocation":
            denial = "epoch ended by an entitlement change"
        elif not any(tool_matches(p, req.tool) for p in task["scope"]):
            denial = f"{req.tool} is outside this agent's scope"
        elif wf_row and wf_row.get("write_policy") == "read_only" and is_write_connector:
            denial = "workflow agent is configured as read-only"
        elif not authorize_tool(requester, req.tool, writes=is_write_connector):
            # Service-principal workflow agents (svc:space:<id>, can_act=false) may ONLY mint write tokens when:
            # (a) Tier 2: an approved approval exists for (task_id, tool) (bound to req.approval_id when provided,
            #     with no pending approval when unpinned) whose active non-service human `authorized_by` still
            #     passes Cedar `authorize_tool(..., writes=True)` and whose stage deciders still hold live authority;
            # (b) Tier 1: write_policy='auto_internal', server!='actions', internal broker_jwt connector, strictly
            #     zero tainted reads in read_log (including history and untrusted workflow_state/triggers), and no
            #     enabled approval_policy matching this space/tool.
            service_write_ok = False
            if (
                requester.get("is_service")
                and is_write_connector
                and wf_row is not None
                and wf_row.get("write_policy") in ("propose_writes", "auto_internal")
            ):
                space_meta = conn.execute(
                    "select space_id, kind, division_id from space where space_id = %s", (task["space_id"],)
                ).fetchone()
                if req.approval_id:
                    approved_row = conn.execute(
                        """select approval_id, authorized_by, stages from approval
                           where approval_id = %s and task_id = %s and tool = %s
                             and status = 'approved' and authorized_by is not null""",
                        (req.approval_id, task["task_id"], req.tool),
                    ).fetchone()
                else:
                    has_pending = conn.execute(
                        "select 1 from approval where task_id = %s and tool = %s and status = 'pending' limit 1",
                        (task["task_id"], req.tool),
                    ).fetchone()
                    approved_row = (
                        None
                        if has_pending
                        else conn.execute(
                            """select approval_id, authorized_by, stages from approval
                               where task_id = %s and tool = %s and status = 'approved' and authorized_by is not null
                               order by decided_at desc limit 1""",
                            (task["task_id"], req.tool),
                        ).fetchone()
                    )
                if approved_row:
                    auth_p = conn.execute(
                        "select * from principal where principal_id = %s",
                        (approved_row["authorized_by"],),
                    ).fetchone()
                    stages_ok = bool(
                        auth_p
                        and auth_p.get("active", True)
                        and not auth_p.get("is_service")
                        and authorize_tool(auth_p, req.tool, writes=True)
                    )
                    if stages_ok:
                        for st in approved_row.get("stages") or []:
                            if not isinstance(st, dict) or st.get("status") != "approved":
                                continue
                            decider = st.get("decided_by")
                            if not decider:
                                continue
                            st_role = st.get("role", "requester")
                            dp = conn.execute(
                                "select active, is_service, is_compliance from principal where principal_id = %s",
                                (decider,),
                            ).fetchone()
                            if not dp or not dp.get("active", True) or dp.get("is_service"):
                                stages_ok = False
                                break
                            if st_role in ("space_member", "peer"):
                                mem = conn.execute(
                                    "select 1 from space_member where space_id = %s and principal_id = %s",
                                    (task["space_id"], decider),
                                ).fetchone()
                                if not mem:
                                    stages_ok = False
                                    break
                            elif st_role == "division_admin":
                                div_scope = str(st.get("division_id") or "*")
                                has_div = conn.execute(
                                    "select 1 from principal_role where principal_id = %s and role = 'division_admin' and scope_id in ('*', %s) limit 1",
                                    (decider, div_scope),
                                ).fetchone()
                                if not has_div:
                                    stages_ok = False
                                    break
                            elif st_role == "compliance":
                                has_comp = bool(dp.get("is_compliance")) or bool(
                                    conn.execute(
                                        "select 1 from principal_role where principal_id = %s and role = 'compliance_admin' limit 1",
                                        (decider,),
                                    ).fetchone()
                                )
                                if not has_comp:
                                    stages_ok = False
                                    break
                    service_write_ok = stages_ok
                elif (
                    not req.approval_id
                    and wf_row.get("write_policy") == "auto_internal"
                    and not wf_row.get("untrusted_trigger")
                    and server != "actions"
                    and cc is not None
                    and cc.get("auth_type") == "broker_jwt"
                    and space_meta is not None
                ):
                    tainted_row = conn.execute(
                        """select exists (
                             select 1 from read_log
                             where root_task_id = %s
                               and (server <> 'memory' or coalesce((evidence->>'untrusted')::boolean, false) = true)
                           ) as u""",
                        (task["root_task_id"],),
                    ).fetchone()
                    if not (tainted_row and tainted_row["u"]):
                        pols = conn.execute(
                            "select tool_pattern, space_kind, space_id, division_id, require_when_untrusted_only from approval_policy where enabled = true"
                        ).fetchall()
                        policy_blocks = any(
                            tool_matches(pol["tool_pattern"], req.tool)
                            and (not pol["space_kind"] or pol["space_kind"] == space_meta["kind"])
                            and (not pol["space_id"] or pol["space_id"] == space_meta["space_id"])
                            and (not pol["division_id"] or pol["division_id"] == space_meta.get("division_id"))
                            and not pol["require_when_untrusted_only"]
                            for pol in pols
                        )
                        service_write_ok = not policy_blocks
            if not service_write_ok:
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
            if not denial and div_id and server not in ("workflow_state", "digest", "events"):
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
