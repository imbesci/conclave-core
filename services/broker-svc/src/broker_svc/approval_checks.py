from __future__ import annotations

import hashlib
import json
import os
from datetime import UTC, datetime

from conclave_contracts import TaskTokenRequest, tool_matches
from conclave_policy import authorize_tool


def _load_task_context(req: TaskTokenRequest, server, conn):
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
    return ctx


def _load_approval(req: TaskTokenRequest, conn, task):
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
    return approved_row


def _check_approved_write(
    req: TaskTokenRequest,
    server,
    conn,
    task,
    cc,
    tool_requires_approval,
    wf_row,
    service_write_ok,
    space_meta,
    approved_row,
):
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
    return service_write_ok


def _check_without_approval(
    req: TaskTokenRequest,
    jti,
    denial: str | None,
    conn,
    task,
    promoted_args_digest: str | None,
    promoted_call_id: str | None,
):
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
                    approved_call_id = str(apr_summary.get("call_id") or "").strip()
                    given_call_id = str(req.call_id or "").strip()
                    if approved_call_id != given_call_id:
                        denial = f"{req.tool} approval call_id does not match this invocation"
                    elif req.args is None:
                        denial = f"{req.tool} requires exact approved arguments when promoted"
                    else:

                        def _bdigest(obj: dict) -> str:
                            return (
                                "sha256:"
                                + hashlib.sha256(
                                    json.dumps(
                                        obj, sort_keys=True, default=str, separators=(",", ":")
                                    ).encode()
                                ).hexdigest()
                            )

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
    return denial, promoted_args_digest, promoted_call_id
