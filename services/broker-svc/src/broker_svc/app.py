"""broker-svc: the only place task tokens are minted.

The agent never decides its own privileges. Every tool call's activity asks for a token just before the call;
the broker intersects three things and signs a token for one task, one MCP server and five minutes:

  1. the data ceiling: the task's epoch must still be live (the token carries its permitted-set hash)
  2. the agent's job: the tool must be in the task's scope (its role's tools, narrowed by any parent task)
  3. the requester: Cedar must allow this person to use this tool

Revocation is a refusal to mint: an ended epoch or a cancelled task gets nothing, nor does a subagent whose run is over.
"""

from __future__ import annotations

from datetime import UTC, datetime
import hashlib
import json
import logging
import os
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
from conclave_labels import Label, Mode, label_set_readable
from conclave_policy import (
    authorize_tool,
    check_platform_connector_policy,
    effective_label_mode,
    expire_space_wall_crossings,
    intern_label,
)
from conclave_service import AppCaller, create_app
from conclave_telemetry import bind_log_context, log_event
from fastapi import HTTPException

from .signer import make_signer

log = logging.getLogger("conclave.broker")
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


_SCOPE_RANK = {"global": 0, "division": 1, "group": 2, "space": 3, "user": 4}
_SANDBOX_PYTHON_TOOLS = frozenset({"sandbox.python", "sandbox.exec", "sandbox.job_status"})
_OFFICE_TOOLS = frozenset(
    {
        "sandbox.office_create",
        "sandbox.office_mutate",
        "sandbox.render_deliverable",
        "sandbox.office_inspect",
        "sandbox.office_preview_slides",
        "sandbox.office_export_html",
        "sandbox.office_slide_packs",
        "sandbox.office_slide_pack_inspect",
    }
)


def _broker_feature_enabled(conn, feature_key: str, principal_id: str, space_row: dict | None) -> bool:
    flag = conn.execute(
        "select feature_key, default_enabled, kill_switched, private_room_policy from feature_flag where feature_key = %s",
        (feature_key,),
    ).fetchone()
    if not flag:
        return True
    if flag["kill_switched"]:
        return False
    rules = conn.execute(
        """select scope_kind, scope_id, effect from feature_flag_rule
           where feature_key = %s and (expires_at is null or expires_at > now())""",
        (feature_key,),
    ).fetchall()
    if not rules:
        return bool(flag["default_enabled"])

    space_id = space_row["space_id"] if space_row else None
    space_div = space_row.get("division_id") if (space_row and space_row.get("kind") == "division") else None

    def _eval_actor(pid: str) -> bool:
        groups = {
            r["group_id"]
            for r in conn.execute("select group_id from principal_group where principal_id = %s", (pid,)).fetchall()
        }
        divs = set()
        if groups:
            for d in conn.execute("select division_id, group_ids from division").fetchall():
                if set(d["group_ids"] or []) & groups:
                    divs.add(d["division_id"])
        eff_divs = {space_div} if space_div else divs
        best_rank = -1
        best_effects: list[str] = []
        for r in rules:
            sk, sid = r["scope_kind"], r["scope_id"]
            if (
                (sk == "global" and sid == "*")
                or (sk == "division" and sid in eff_divs)
                or (sk == "group" and sid in groups)
                or (sk == "space" and space_id is not None and sid == space_id)
                or (sk == "user" and sid == pid)
            ):
                rank = _SCOPE_RANK.get(sk, -1)
                if rank > best_rank:
                    best_rank = rank
                    best_effects = [r["effect"]]
                elif rank == best_rank:
                    best_effects.append(r["effect"])
        if best_rank >= 0:
            return "deny" not in best_effects and "allow" in best_effects
        return bool(flag["default_enabled"])

    if not _eval_actor(principal_id):
        return False
    if space_row and space_row.get("kind") == "private":
        prp = flag.get("private_room_policy")
        if not prp:
            pc_row = conn.execute(
                "select feature_private_room_policy from platform_config order by version desc limit 1"
            ).fetchone()
            prp = (pc_row.get("feature_private_room_policy") if pc_row else None) or "acting_user"
        if prp == "intersection":
            others = conn.execute(
                """select sm.principal_id from space_member sm join principal p on p.principal_id = sm.principal_id
                   where sm.space_id = %s and p.active and not p.is_service and sm.principal_id <> %s""",
                (space_id, principal_id),
            ).fetchall()
            for m in others:
                if not _eval_actor(m["principal_id"]):
                    return False
    return True


def _broker_feature_denial(conn, task: dict, space_row: dict | None, server: str, eff_tools: list[str]) -> str | None:
    pid = task["requested_by"]
    if server == "actions":
        if not _broker_feature_enabled(conn, "outbound_actions", pid, space_row):
            return f"{eff_tools[0]} is disabled by feature flag policy"
        if "actions.teams_send" in eff_tools and not _broker_feature_enabled(conn, "microsoft_teams", pid, space_row):
            return "actions.teams_send is disabled by feature flag policy"
    elif server == "sandbox":
        py_on = _broker_feature_enabled(conn, "sandbox_python", pid, space_row)
        off_on = _broker_feature_enabled(conn, "office_deliverables", pid, space_row)
        if not py_on and not off_on:
            return f"{eff_tools[0]} is disabled by feature flag policy"
        if any(t in _SANDBOX_PYTHON_TOOLS for t in eff_tools) and not py_on:
            return f"{eff_tools[0]} is disabled by feature flag policy"
        if any(t in _OFFICE_TOOLS for t in eff_tools) and not off_on:
            return f"{eff_tools[0]} is disabled by feature flag policy"
    elif server not in ("store1", "docs", "crm"):
        if not _broker_feature_enabled(conn, "custom_connectors", pid, space_row):
            return f"custom connector {server} is disabled by feature flag policy"
    return None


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
    bind_log_context(task_id=req.task_id, tool=req.tool, jti=jti)
    denial: str | None = None
    with db.tx() as conn:
        ctx = conn.execute(
            """
            select to_jsonb(t.*) as task_row,
                   to_jsonb(e.*) as epoch_row,
                   to_jsonb(p.*) as requester_row,
                   to_jsonb(cc.*) as connector_row,
                   to_jsonb(s.*) as space_row,
                   rt.status as root_status,
                   rt.purpose_ref as root_purpose_ref
            from task t
            join epoch e on e.space_id = t.space_id and e.epoch = t.epoch
            join principal p on p.principal_id = t.requested_by
            join space s on s.space_id = t.space_id
            left join task rt on rt.task_id = t.root_task_id
            left join connector_config cc on cc.server_id = %s
            where t.task_id = %s
            """,
            (server, req.task_id),
        ).fetchone()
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
        if task["status"] == "running" and expire_space_wall_crossings(conn, task["space_id"], origin="broker-svc"):
            task = conn.execute("select * from task where task_id = %s", (req.task_id,)).fetchone()
            epoch = conn.execute(
                "select * from epoch where space_id = %s and epoch = %s",
                (task["space_id"], task["epoch"]),
            ).fetchone()
        cc = ctx["connector_row"]
        _SERVER_GATED_MCP = frozenset({
            "sandbox.export",
            "sandbox.snapshot",
            "sandbox.office_preview_slides",
            "sandbox.office_create",
            "sandbox.office_mutate",
            "sandbox.render_deliverable",
            "crm.create_note",
            "docs.publish",
        })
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
            # M8: Fail closed on override lookup error.
            ov_mode = "required"
        tool_requires_approval = (
            ov_mode == "required"
            if ov_mode in ("required", "none")
            else (server == "actions" or req.tool in ("crm.create_note", "docs.publish"))
        )
        safe_tools = set((cc.get("replay_safe_tools") or []) if cc else [])
        leaf = req.tool.split(".", 1)[-1]
        is_write_connector = server == "actions" or req.tool in ("crm.create_note", "docs.publish") or (
            bool(cc and cc.get("access_mode") == "read_write") and req.tool not in safe_tools and leaf not in safe_tools
        )
        is_child = task["parent_task_id"] is not None or task["root_task_id"] != task["task_id"]
        root = {"status": ctx["root_status"]} if (is_child and ctx["root_status"] is not None) else (None if is_child else task)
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
                space_meta = space_row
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
                                "select active, is_service from principal where principal_id = %s",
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
                                    """select 1 from principal_permission where principal_id = %s
                                       and permission = 'approvals.division' and scope_id in ('*', %s) limit 1""",
                                    (decider, div_scope),
                                ).fetchone()
                                if not has_div:
                                    stages_ok = False
                                    break
                            elif st_role == "access_role":
                                holds = conn.execute(
                                    """select 1 from role_holder where principal_id = %s and role_id = %s
                                       and scope_id in ('*', %s) limit 1""",
                                    (decider, st.get("role_id"), str(st.get("division_id") or "*")),
                                ).fetchone()
                                if not holds:
                                    stages_ok = False
                                    break
                            elif st_role == "compliance":
                                has_comp = conn.execute(
                                    """select 1 from principal_permission where principal_id = %s
                                       and permission = 'approvals.compliance' limit 1""",
                                    (decider,),
                                ).fetchone()
                                if not has_comp:
                                    stages_ok = False
                                    break
                    service_write_ok = stages_ok
                elif (
                    not req.approval_id
                    and not tool_requires_approval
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
                               and (server not in ('memory', 'prompt') or coalesce((evidence->>'untrusted')::boolean, false) = true)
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
        eff_tools = [req.tool, "sandbox.export"] if req.tool == "sandbox.snapshot" else [req.tool]
        if not denial:
            pc = conn.execute("select * from platform_config order by version desc limit 1").fetchone()
            denial = check_platform_connector_policy(
                conn,
                space_id=task["space_id"],
                division_id=space_row.get("division_id") if space_row else None,
                server=server,
                tool=req.tool,
                eff_tools=eff_tools,
                is_write_connector=is_write_connector,
                pc=pc,
                cc=cc,
            )
        if not denial:
            denial = _broker_feature_denial(conn, task, space_row, server, eff_tools)
        _BUILTIN_SERVERS = frozenset({"store1", "docs", "crm", "actions", "sandbox"})
        if not denial and server not in _BUILTIN_SERVERS:
            if not cc:
                denial = "connector configuration is missing"
            elif cc.get("auth_type") != "user_oauth" and not cc.get("label_groups") and not cc.get("is_public_data"):
                # P2-C4 / P2-N11: Unclassified non-OAuth custom servers (including broker_jwt) fail closed!
                denial = "connector data classification is required"
            elif cc.get("access_mode") == "read_only":
                ro_tools = {t.split(".", 1)[-1] for t in (cc.get("read_only_tools") or []) if t}
                if ro_tools and leaf not in ro_tools and leaf != "list":
                    denial = f"{req.tool} is not on this read-only connector's allowlist"
        if not denial and cc and cc.get("label_groups"):
            conn_lid = intern_label(conn, Label.of(all_of=sorted(cc["label_groups"])))
            ep_latest = conn.execute(
                "select permitted_label_ids from epoch where space_id = %s and epoch = %s",
                (task["space_id"], task["epoch"]),
            ).fetchone()
            if not ep_latest or not label_set_readable([conn_lid], set(ep_latest["permitted_label_ids"] or [])):
                denial = "connector data label exceeds epoch scope"
        if not denial and cc and cc.get("auth_type") == "user_oauth" and space_row:
            if space_row["kind"] == "division":
                denial = "per-user OAuth connectors cannot be used in division spaces"
            elif space_row["kind"] == "private":
                if not cc.get("allow_shared_room_reads"):
                    denial = "per-user OAuth connector is restricted to personal spaces"
                else:
                    active_m = [
                        r["principal_id"]
                        for r in conn.execute(
                            """select m.principal_id from space_member m join principal p using (principal_id)
                               where m.space_id = %s and p.active and not p.is_service""",
                            (task["space_id"],),
                        ).fetchall()
                    ]
                    if len(active_m) > 1:
                        # P2-C1: Multi-member shared OAuth requires read_only + explicit non-empty admin read_only_tools!
                        ro_tools = {t.split(".", 1)[-1] for t in (cc.get("read_only_tools") or []) if t}
                        if cc.get("access_mode") != "read_only" or not ro_tools:
                            denial = "shared-room per-user OAuth requires access_mode='read_only' and an explicit read_only_tools allowlist"
                        elif leaf not in ro_tools and leaf != "list":
                            denial = f"{req.tool} is not on the approved read-only allowlist for shared rooms"
                        elif effective_label_mode(conn, space_row) == Mode.STRICT:
                            denial = "strict-mode shared rooms cannot use per-user OAuth connectors"
                    if not denial:
                        connected_n = conn.execute(
                            """select count(distinct principal_id)::int as n from encrypted_secret
                               where scope_kind = 'connector_user' and connector_id = %s
                                 and principal_id = any(%s)
                                 and (expires_at is null or expires_at > now())""",
                            (server, active_m),
                        ).fetchone()["n"]
                        if connected_n < len(active_m):
                            denial = "all private-room members must connect this OAuth connector before shared reads"
        promoted_args_digest: str | None = None
        promoted_call_id: str | None = None
        if not denial and ov_mode == "required" and server != "actions" and req.tool not in _SERVER_GATED_MCP:
            # H1 + H-7 + Pass 3 #5/#6: Admin explicitly promoted this MCP tool to "required" via tool_approval_override;
            # require a fresh, unused, human-approved approval row bound to this exact (task_id, tool, call_id, args_digest)
            # before minting, bind args_digest + call_id into the JWT claims, and consume the approval atomically.
            if not req.approval_id:
                denial = f"{req.tool} requires approval before running"
            else:
                apr = conn.execute(
                    """select approval_id, status, args_digest, stages, summary, decided_at, created_at from approval
                       where approval_id = %s and task_id = %s and tool = %s and status = 'approved'
                       for update""",
                    (req.approval_id, task["task_id"], req.tool),
                ).fetchone()
                apr_summary = (apr.get("summary") or {}) if apr else {}
                if not apr or apr_summary.get("auto_approved_unpromoted"):
                    denial = f"{req.tool} requires human approval before running"
                else:
                    max_age_s = max(60, int(os.environ.get("CONCLAVE_APPROVAL_MAX_AGE_SECONDS", "86400")))
                    ref_ts = apr.get("decided_at") or apr.get("created_at")
                    if ref_ts is not None and (datetime.now(UTC) - ref_ts).total_seconds() > max_age_s:
                        denial = f"{req.tool} approval has expired"
                    elif apr_summary.get("broker_minted_at") or apr_summary.get("consumed_at"):
                        denial = f"{req.tool} approval has already been used"
                    else:
                        stages = apr.get("stages") or []
                        if stages and any(s.get("status") != "approved" or not s.get("decided_by") for s in stages):
                            denial = f"{req.tool} has unapproved approval stages"
                        else:
                            # H-7: Bind approval strictly to call_id and args_digest so one approval cannot mint arbitrary calls.
                            approved_call_id = str(apr_summary.get("call_id") or "").strip()
                            given_call_id = str(req.call_id or "").strip()
                            if approved_call_id != given_call_id:
                                denial = f"{req.tool} approval call_id does not match this invocation"
                            elif req.args is None:
                                denial = f"{req.tool} requires exact approved arguments when promoted"
                            else:
                                def _bdigest(obj: dict) -> str:
                                    return "sha256:" + hashlib.sha256(
                                        json.dumps(obj, sort_keys=True, default=str, separators=(",", ":")).encode()
                                    ).hexdigest()
                                expected_digest = (
                                    _bdigest({"call_id": given_call_id, "args": req.args})
                                    if given_call_id
                                    else _bdigest(req.args)
                                )
                                if expected_digest != apr.get("args_digest"):
                                    denial = f"{req.tool} arguments do not match the approved call"
                                else:
                                    promoted_args_digest = str(apr["args_digest"])
                                    promoted_call_id = given_call_id or None
                                    conn.execute(
                                        """update approval
                                              set summary = coalesce(summary, '{}'::jsonb) || %s::jsonb
                                            where approval_id = %s""",
                                        (
                                            json.dumps(
                                                {
                                                    "broker_minted_at": datetime.now(UTC).isoformat(),
                                                    "broker_minted_jti": jti,
                                                }
                                            ),
                                            apr["approval_id"],
                                        ),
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
        # Committed above so the denial shows in the task's maze view; the caller gets a 403 it can report.
        raise HTTPException(403, {"error": "token_denied", "reason": denial})
    bind_log_context(decision="allowed")
    log_event(log, logging.INFO, "token.minted", f"minted token for {req.tool}")
    return TaskTokenResponse(token=signer.sign(claims), expires_at=claims["exp"], audience=audience)
