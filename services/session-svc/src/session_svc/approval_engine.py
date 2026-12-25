"""Declarative multi-stage approval policy engine, policy simulator, and runtime tool approval gate."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from conclave_contracts import server_of_tool, tool_matches
from conclave_db import Database
from conclave_policy import flow_allowed
from conclave_service import EdgeOrCoreCaller, ServiceCaller, ServiceIdentity, new_id
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .config_common import (
    _BUILTIN_MCP_SERVERS,
    _TOOL_PATTERN_RE,
    _effective_policy_tools,
    _is_internal_system_caller,
    _require_active,
    _require_division_admin,
    _require_platform_admin,
    _validate_arg_rules,
    canonical_tool_args,
    check_tool_policy_allowed,
    has_role,
    is_connector_write_tool,
    workflow_for_task,
)
from .live import hub


def _groups_touched_by_labels(conn, label_ids: list[int]) -> set[str]:
    if not label_ids:
        return set()
    rows = conn.execute(
        "select distinct gid from label cross join lateral unnest(all_of || any_of) as gid where label_id = any(%s)",
        (label_ids,),
    ).fetchall()
    return {r["gid"] for r in rows}


def _arg_rules_match(arg_rules: dict[str, Any], args: dict[str, Any]) -> bool:
    if not arg_rules:
        return True
    if "min_recipients" in arg_rules:
        to = args.get("to")
        count = len(to) if isinstance(to, list) else 0
        try:
            min_rec = int(arg_rules["min_recipients"])
        except (TypeError, ValueError):
            return True
        if count < min_rec:
            return False
    if "min_bytes" in arg_rules:
        try:
            raw_size = args.get("bytes")
            if raw_size is None:
                raw_size = args.get("size_bytes")
            size = int(raw_size) if raw_size is not None else len(str(args.get("body", "")).encode())
            min_b = int(arg_rules["min_bytes"])
        except (TypeError, ValueError):
            return True
        if size < min_b:
            return False
    if arg_rules.get("external_domain"):
        ext = arg_rules["external_domain"]
        to = args.get("to") or []
        if isinstance(ext, str):
            target = ext.lower().lstrip("@")
            if not any(isinstance(r, str) and r.lower().endswith("@" + target) for r in to):
                return False
        elif not any(isinstance(r, str) and "@" in r for r in to):
            return False
    if arg_rules.get("subject_regex"):
        subj = str(args.get("subject", ""))
        try:
            if not re.search(str(arg_rules["subject_regex"]), subj, re.IGNORECASE):
                return False
        except re.error:
            return True  # fail-closed on malformed stored regex
    return True


def evaluate_approval_policies(
    conn,
    *,
    space: dict,
    tool: str,
    label_ids: list[int],
    untrusted_data_read: bool,
    args: dict[str, Any],
) -> dict[str, Any]:
    """Evaluate all enabled approval_policy rules against a tool call (or simulation).

    Matching rules are combined monotonically (strictest union of stages): a division policy can add extra
    approval stages on top of a platform or compliance rule, never remove one.
    """
    policies = conn.execute(
        """
        select * from approval_policy
        where enabled = true
        order by case owner_tier when 'compliance' then 0 when 'platform' then 1 else 2 end, policy_id
        """
    ).fetchall()
    touched_groups = _groups_touched_by_labels(conn, label_ids)
    effective_tools = _effective_policy_tools(tool, args)
    matched: list[dict[str, Any]] = []
    combined_stages: list[dict[str, Any]] = []
    seen_stage_keys: set[tuple[str, str]] = set()
    ttl_candidates: list[int] = []

    for pol in policies:
        if not any(tool_matches(pol["tool_pattern"], t_name) for t_name in effective_tools):
            continue
        if pol["space_kind"] and pol["space_kind"] != space["kind"]:
            continue
        if pol["space_id"] and pol["space_id"] != space["space_id"]:
            continue
        if pol["division_id"] and pol["division_id"] != space.get("division_id"):
            continue
        if pol["require_when_untrusted_only"] and not untrusted_data_read:
            continue
        if pol["label_groups"] and not (set(pol["label_groups"]) & touched_groups):
            continue
        if not _arg_rules_match(pol["arg_rules"] or {}, args):
            continue

        matched.append({"policy_id": pol["policy_id"], "name": pol["name"], "owner_tier": pol["owner_tier"]})
        if pol.get("ttl_minutes"):
            ttl_candidates.append(int(pol["ttl_minutes"]))
        for st in pol["stages"] or []:
            role = str(st.get("role") or "requester")
            div = str(st.get("division_id") or pol["division_id"] or space.get("division_id") or "*")
            key = (role, div if role == "division_admin" else "*")
            if key not in seen_stage_keys:
                seen_stage_keys.add(key)
                combined_stages.append(
                    {"role": role, **({"division_id": div} if role == "division_admin" else {})}
                )

    # Fail-closed defaults for custom MCP connectors (F3):
    # 1. If the task has read restricted labelled data, outbound calls to external (non-broker_jwt) custom
    #    connectors require human approval even on read_only/replay-safe tools (and Compliance stage if any
    #    touched group is non-releasable) to prevent silent prompt-injected exfiltration.
    # 2. Write-capable (read_write) custom connectors require requester approval on non-replay-safe calls.
    server = server_of_tool(tool)
    if server not in _BUILTIN_MCP_SERVERS:
        cc = conn.execute("select * from connector_config where server_id = %s", (server,)).fetchone()
        if cc:
            display = cc.get("display_name") or server
            if touched_groups and cc.get("auth_type") != "broker_jwt":
                matched.append(
                    {
                        "policy_id": None,
                        "name": f"{display} external data egress approval",
                        "owner_tier": "compliance",
                    }
                )
                if ("requester", "*") not in seen_stage_keys:
                    seen_stage_keys.add(("requester", "*"))
                    combined_stages.append({"role": "requester"})
                non_releasable = conn.execute(
                    "select 1 from acg_group where group_id = any(%s) and not allow_release limit 1",
                    (sorted(touched_groups),),
                ).fetchone()
                if non_releasable and ("compliance", "*") not in seen_stage_keys:
                    seen_stage_keys.add(("compliance", "*"))
                    combined_stages.append({"role": "compliance"})
            elif not combined_stages and cc.get("access_mode") == "read_write":
                leaf = tool.split(".", 1)[-1]
                safe_list = set(cc.get("replay_safe_tools") or [])
                if tool not in safe_list and leaf not in safe_list:
                    matched.append(
                        {
                            "policy_id": None,
                            "name": f"{display} write approval",
                            "owner_tier": "platform",
                        }
                    )
                    combined_stages.append({"role": "requester"})

    return {
        "required": len(combined_stages) > 0,
        "matched_policies": matched,
        "stages": combined_stages,
        "touched_groups": sorted(touched_groups),
        "ttl_minutes": min(ttl_candidates) if ttl_candidates else 4320,
    }


def expire_pending_approvals(
    conn, *, approval_id: str | None = None, space_id: str | None = None
) -> list[str]:
    """Transition any pending approvals whose ``expires_at`` has passed into ``status = 'expired'``."""
    if approval_id:
        rows = conn.execute(
            """update approval set status = 'expired', decided_at = now()
               where approval_id = %s and status = 'pending' and expires_at is not null and expires_at <= now()
               returning approval_id""",
            (approval_id,),
        ).fetchall()
    elif space_id:
        rows = conn.execute(
            """update approval a set status = 'expired', decided_at = now()
               from task t
               where a.task_id = t.task_id and t.space_id = %s
                 and a.status = 'pending' and a.expires_at is not null and a.expires_at <= now()
               returning a.approval_id""",
            (space_id,),
        ).fetchall()
    else:
        rows = conn.execute(
            """update approval set status = 'expired', decided_at = now()
               where status = 'pending' and expires_at is not null and expires_at <= now()
               returning approval_id"""
        ).fetchall()
    return [r["approval_id"] for r in rows]


def _args_digest(args: dict[str, Any]) -> str:
    return (
        "sha256:"
        + hashlib.sha256(
            json.dumps(args, sort_keys=True, default=str, separators=(",", ":")).encode()
        ).hexdigest()
    )


def ensure_approval_satisfies_stages(
    conn,
    row: dict,
    *,
    required_stages: list[dict[str, Any]],
    policy_id: str | None,
    summary_doc: dict[str, Any],
) -> dict:
    """Upgrade an existing pending or approved approval row if newly matched policies require additional stages.

    Prevents a stale 1-stage approval from being reused after reading restricted labels or activating a stricter
    multi-stage Compliance/Platform/Division policy (H4).
    """
    if row["status"] in ("declined", "cancelled", "expired") or not required_stages:
        return row
    cur_stages: list[dict[str, Any]] = list(row.get("stages") or [])
    if not cur_stages:
        cur_stages = [
            {
                "stage": 1,
                "role": "requester",
                "status": "approved" if row["status"] == "approved" else "pending",
                "decided_by": row["approver"] if row["status"] == "approved" else None,
                "decided_at": row["decided_at"].isoformat() if row.get("decided_at") else None,
            }
        ]

    existing_keys = {
        (
            str(s.get("role") or "requester"),
            str(s.get("division_id") or "*") if s.get("role") == "division_admin" else "*",
        )
        for s in cur_stages
    }
    added = False
    for st in required_stages:
        role = str(st.get("role") or "requester")
        div = str(st.get("division_id") or "*") if role == "division_admin" else "*"
        key = (role, div)
        if key not in existing_keys:
            existing_keys.add(key)
            cur_stages.append(
                {
                    "stage": len(cur_stages) + 1,
                    "role": role,
                    **({"division_id": div} if role == "division_admin" else {}),
                    "status": "pending",
                    "decided_by": None,
                    "decided_at": None,
                }
            )
            added = True

    if not added:
        return row

    first_pending = next(
        (i for i, s in enumerate(cur_stages) if s.get("status") != "approved"),
        len(cur_stages),
    )
    new_status = "pending" if first_pending < len(cur_stages) else "approved"
    merged_summary = {**dict(row.get("summary") or {}), **summary_doc, "stages": cur_stages}
    return conn.execute(
        """
        update approval
        set status = %s,
            stages = %s,
            current_stage = %s,
            decided_at = case when %s = 'pending' then null else decided_at end,
            policy_id = coalesce(%s, policy_id),
            summary = %s
        where approval_id = %s
        returning *
        """,
        (
            new_status,
            json.dumps(cur_stages),
            first_pending,
            new_status,
            policy_id,
            json.dumps(merged_summary, default=str),
            row["approval_id"],
        ),
    ).fetchone()


def rewrite_stages_for_service_workflow(
    stages: list[dict[str, Any]],
    space: dict,
    wf: dict,
    *,
    require_human_stage: bool = False,
) -> list[dict[str, Any]]:
    """Replace any unactionable ``requester`` stage on a service-principal workflow with a real human stage.

    Guarantees (M6):
    - Multi-stage separation of duties is preserved: rewriting ``requester`` never collapses a 2-stage
      ``[requester, division_admin]`` policy into 1 stage.
    - Every write approval always has an action-authorizing human stage (``division_admin`` or ``space_member``)
      ahead of ``compliance`` so ``authorized_by`` is always stamped.
    """
    mode = wf.get("approver_mode") or "division_admin"
    div_id = space.get("division_id") or "*"
    primary: dict[str, Any] = (
        {"role": "space_member"} if mode == "space_member" else {"role": "division_admin", "division_id": div_id}
    )
    alt: dict[str, Any] = (
        {"role": "division_admin", "division_id": div_id} if mode == "space_member" else {"role": "space_member"}
    )
    has_explicit_div = any(
        str(st.get("role") or "") == "division_admin" and str(st.get("division_id") or "*") == div_id
        for st in stages
    )
    has_explicit_member = any(str(st.get("role") or "") in ("space_member", "peer") for st in stages)

    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for st in stages:
        role = str(st.get("role") or "requester")
        if role == "requester":
            # Avoid collapsing `[requester, division_admin]` into a single stage when approver_mode == 'division_admin'.
            if (primary["role"] == "division_admin" and has_explicit_div and not has_explicit_member) or (
                primary["role"] == "space_member" and has_explicit_member and not has_explicit_div
            ):
                cand = alt
            else:
                cand = primary
        else:
            cand = dict(st)
        c_role = str(cand.get("role") or "division_admin")
        c_div = str(cand.get("division_id") or "*") if c_role == "division_admin" else "*"
        key = (c_role, c_div)
        if key not in seen:
            seen.add(key)
            out.append({"role": c_role, **({"division_id": c_div} if c_role == "division_admin" else {})})

    # Ensure at least one human action-authorizing stage precedes any compliance-only policy stage (M6).
    has_action_stage = any(
        s["role"] in ("space_member", "division_admin", "peer") for s in out
    )
    if require_human_stage and not has_action_stage:
        out.insert(0, primary)
    return out


def can_decide_approval_stage(conn, approval: dict, principal_id: str) -> tuple[bool, str | None]:
    """Check whether ``principal_id`` may decide the current stage of ``approval`` (enforcing separation of duties)."""
    from conclave_policy import barrier_conflicts

    from .viewer_access import is_active_compliance, visible_task

    p = conn.execute(
        "select active, is_compliance, is_service, can_act, barrier from principal where principal_id = %s",
        (principal_id,),
    ).fetchone()
    if not p or not p.get("active", True) or p.get("is_service"):
        return False, "account is inactive"
    task_row = conn.execute(
        """select t.requested_by, t.space_id, pr.is_service as req_is_service, s.barriers as space_barriers
           from task t
           join principal pr on pr.principal_id = t.requested_by
           join space s on s.space_id = t.space_id
           where t.task_id = %s""",
        (approval["task_id"],),
    ).fetchone()
    is_service_task = bool(task_row and task_row.get("req_is_service"))
    stages = approval.get("stages") or []
    idx = int(approval.get("current_stage") or 0)
    if not stages:
        # Legacy single-stage approval: requester only, with live room visibility.
        if approval["approver"] != principal_id:
            return False, "only the person who asked can approve this"
        try:
            visible_task(conn, approval["task_id"], principal_id)
        except HTTPException:
            return False, "requester no longer has access to this space"
        return True, None
    if idx >= len(stages):
        return False, "approval already finalized"
    stage = stages[idx]
    prior_deciders = {s.get("decided_by") for s in stages[:idx] if s.get("decided_by")}
    role = stage.get("role", "requester")
    if role == "requester":
        if approval["approver"] != principal_id:
            return False, "stage requires the task requester's approval"
        try:
            visible_task(conn, approval["task_id"], principal_id)
        except HTTPException:
            return False, "requester no longer has access to this space"
        return True, None
    # Separation of duties for non-requester stages: cannot be a prior stage decider or the requester.
    if principal_id in prior_deciders or principal_id == approval["approver"]:
        return (
            False,
            "separation of duties: second-stage approver must differ from requester and prior approvers",
        )
    if role == "space_member":
        if not p.get("can_act", False):
            return False, "your account does not have permission to authorize actions"
        try:
            visible_task(conn, approval["task_id"], principal_id)
        except HTTPException:
            return False, "stage requires approval from a current member of this space"
        return True, None
    if role == "peer":
        if is_service_task and not p.get("can_act", False):
            return False, "your account does not have permission to authorize actions"
        try:
            visible_task(conn, approval["task_id"], principal_id)
        except HTTPException:
            return False, "stage requires 4-eyes approval from another member of this space"
        return True, None
    if role == "compliance":
        if not is_active_compliance(conn, principal_id, person=p):
            return False, "stage requires Compliance officer authority"
        return True, None
    if role == "division_admin":
        div = str(stage.get("division_id") or "*")
        if not has_role(conn, principal_id, "division_admin", div):
            return False, f"stage requires division_admin authority for {div}"
        if is_service_task:
            if not approval.get("authorized_by") and not p.get("can_act", False):
                return False, "your account does not have permission to authorize actions"
            # Enforce barrier separation for division_admin deciding a service-workflow approval (M6).
            p_barrier = (p.get("barrier") or "").strip().lower()
            sp_barriers = [str(b).strip().lower() for b in (task_row.get("space_barriers") or []) if b]
            if p_barrier and sp_barriers:
                conflicts = barrier_conflicts(conn)
                for sb in sp_barriers:
                    if (p_barrier, sb) in conflicts or (sb, p_barrier) in conflicts:
                        return False, "ethical barrier conflict prevents deciding this approval"
        return True, None
    return False, f"unknown approval stage role {role!r}"


class ApprovalStageSpec(BaseModel):
    role: Literal["requester", "peer", "space_member", "division_admin", "compliance"]
    division_id: str | None = None


class ApprovalPolicyIn(BaseModel):
    actor: str
    policy_id: str | None = None
    name: str = Field(min_length=2, max_length=120)
    description: str = ""
    owner_tier: Literal["platform", "compliance", "division"] = "division"
    division_id: str | None = None
    space_kind: Literal["personal", "private", "division"] | None = None
    space_id: str | None = None
    tool_pattern: str = Field(min_length=3, max_length=120)
    require_when_untrusted_only: bool = False
    label_groups: list[str] = Field(default_factory=list)
    arg_rules: dict[str, Any] = Field(default_factory=dict)
    stages: list[ApprovalStageSpec] = Field(min_length=1, max_length=4)
    ttl_minutes: int = Field(default=4320, ge=1, le=43200)
    enabled: bool = True


class ApprovalPolicyToggleIn(BaseModel):
    actor: str
    enabled: bool


class SimulateApprovalIn(BaseModel):
    actor: str = Field(min_length=1)
    space_id: str
    tool: str
    label_ids: list[int] = Field(default_factory=list)
    untrusted_data_read: bool = True
    args: dict[str, Any] = Field(default_factory=dict)


class ToolGateCheckIn(BaseModel):
    task_id: str
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    call_id: str | None = None


def build_approval_policy_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/approval-policies")
    def list_approval_policies(viewer: str | None = None, _=EdgeOrCoreCaller) -> list[dict]:
        with db.tx() as conn:
            rows = conn.execute("select * from approval_policy order by owner_tier, name").fetchall()
            if not viewer:
                return rows
            p = conn.execute("select active from principal where principal_id = %s", (viewer,)).fetchone()
            if not p or not p.get("active", True):
                return []
            is_comp = has_role(conn, viewer, "compliance_admin")
            is_plat = has_role(conn, viewer, "platform_admin")
            if is_comp:
                return rows
            if is_plat:
                return [
                    {**r, "label_groups": []} if r["owner_tier"] == "compliance" else r
                    for r in rows
                ]
            my_divs = {
                r["scope_id"]
                for r in conn.execute(
                    "select scope_id from principal_role where principal_id = %s and role = 'division_admin'",
                    (viewer,),
                ).fetchall()
            }
            if not my_divs:
                return []
            my_div_spaces = {
                r["space_id"]
                for r in conn.execute(
                    "select space_id from space where division_id = any(%s)", (sorted(my_divs),)
                ).fetchall()
            }
            visible = []
            for r in rows:
                if r["owner_tier"] == "division":
                    if r["division_id"] in my_divs:
                        visible.append(r)
                else:
                    if r["division_id"] and r["division_id"] not in my_divs:
                        continue
                    if r["space_id"] and r["space_id"] not in my_div_spaces:
                        continue
                    visible.append({**r, "label_groups": []} if r["owner_tier"] == "compliance" else r)
            return visible

    @router.post("/v1/approval-policies")
    def upsert_approval_policy(body: ApprovalPolicyIn, caller: ServiceIdentity = EdgeOrCoreCaller) -> dict:
        if not _TOOL_PATTERN_RE.fullmatch(body.tool_pattern):
            raise HTTPException(400, "tool_pattern must be '<server>.<tool>' or '<server>.*'")
        _validate_arg_rules(body.arg_rules)
        with db.tx() as conn:
            internal = _is_internal_system_caller(caller, body.actor)
            if not internal:
                _require_active(conn, body.actor)
                if body.owner_tier == "compliance":
                    if not has_role(conn, body.actor, "compliance_admin"):
                        raise HTTPException(403, "compliance_admin role required")
                elif body.owner_tier == "platform":
                    _require_platform_admin(conn, body.actor)
                else:
                    if not body.division_id:
                        raise HTTPException(400, "division-tier approval policy requires division_id")
                    _require_division_admin(conn, body.actor, body.division_id)

            # Scope integrity checks: validate division_id, space_id, and stage division_ids.
            if body.division_id and not conn.execute(
                "select 1 from division where division_id = %s", (body.division_id,)
            ).fetchone():
                raise HTTPException(404, f"unknown division {body.division_id!r}")
            if body.space_id:
                sp = conn.execute(
                    "select space_id, kind, division_id from space where space_id = %s", (body.space_id,)
                ).fetchone()
                if not sp:
                    raise HTTPException(404, "unknown space")
                if body.owner_tier == "division" and (
                    sp["kind"] != "division" or sp.get("division_id") != body.division_id
                ):
                    raise HTTPException(404, "unknown space")
                if body.owner_tier == "platform" and sp["kind"] != "division":
                    raise HTTPException(404, "unknown space")
            for st in body.stages:
                if st.role == "division_admin":
                    if st.division_id is None and not body.division_id and body.space_kind != "division":
                        raise HTTPException(
                            400,
                            "division_admin approval stage requires division_id or space_kind='division'",
                        )
                    if body.owner_tier == "division" and st.division_id not in (None, body.division_id):
                        raise HTTPException(
                            403, "division policy stage cannot assign another division's admin"
                        )
                    if (
                        st.division_id
                        and st.division_id != "*"
                        and not conn.execute(
                            "select 1 from division where division_id = %s", (st.division_id,)
                        ).fetchone()
                    ):
                        raise HTTPException(404, f"unknown stage division {st.division_id!r}")

            pid = body.policy_id or new_id("apol")
            # Prevent cross-tier / cross-division overwrites when policy_id already exists!
            existing = conn.execute(
                "select * from approval_policy where policy_id = %s for update", (pid,)
            ).fetchone()
            if existing and not internal:
                if existing["owner_tier"] != body.owner_tier or existing["division_id"] != body.division_id:
                    raise HTTPException(403, "cannot overwrite an approval policy owned by another tier or division")
                if existing["owner_tier"] == "compliance" and not has_role(conn, body.actor, "compliance_admin"):
                    raise HTTPException(403, "compliance_admin role required")
                if existing["owner_tier"] == "platform" and not has_role(conn, body.actor, "platform_admin"):
                    raise HTTPException(403, "platform_admin role required")
                if existing["owner_tier"] == "division" and not has_role(
                    conn, body.actor, "division_admin", existing["division_id"] or "*"
                ):
                    raise HTTPException(403, "division_admin role for policy's division required")

            stages_json = json.dumps([s.model_dump(exclude_none=True) for s in body.stages])
            row = conn.execute(
                """
                insert into approval_policy (
                  policy_id, name, description, owner_tier, division_id, space_kind, space_id,
                  tool_pattern, require_when_untrusted_only, label_groups, arg_rules, stages, ttl_minutes, enabled, created_by
                )
                values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                on conflict (policy_id) do update
                  set name = excluded.name, description = excluded.description, space_kind = excluded.space_kind,
                      space_id = excluded.space_id, tool_pattern = excluded.tool_pattern,
                      require_when_untrusted_only = excluded.require_when_untrusted_only,
                      label_groups = excluded.label_groups, arg_rules = excluded.arg_rules,
                      stages = excluded.stages, ttl_minutes = excluded.ttl_minutes, enabled = excluded.enabled,
                      version = approval_policy.version + 1, updated_at = now()
                returning *
                """,
                (
                    pid,
                    body.name,
                    body.description,
                    body.owner_tier,
                    body.division_id,
                    body.space_kind,
                    body.space_id,
                    body.tool_pattern,
                    body.require_when_untrusted_only,
                    body.label_groups,
                    json.dumps(body.arg_rules),
                    stages_json,
                    body.ttl_minutes,
                    body.enabled,
                    body.actor,
                ),
            ).fetchone()
        return row

    @router.patch("/v1/approval-policies/{policy_id}")
    def toggle_approval_policy(policy_id: str, body: ApprovalPolicyToggleIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            _require_active(conn, body.actor)
            pol = conn.execute(
                "select * from approval_policy where policy_id = %s for update", (policy_id,)
            ).fetchone()
            if not pol:
                raise HTTPException(404, "unknown approval policy")
            if pol["owner_tier"] == "compliance":
                if not has_role(conn, body.actor, "compliance_admin"):
                    raise HTTPException(403, "only compliance_admin may toggle a compliance policy")
            elif pol["owner_tier"] == "platform":
                _require_platform_admin(conn, body.actor)
            else:
                if not (
                    has_role(conn, body.actor, "division_admin", pol["division_id"] or "*")
                    or has_role(conn, body.actor, "compliance_admin")
                ):
                    raise HTTPException(403, "division_admin or compliance_admin required")
            return conn.execute(
                "update approval_policy set enabled = %s, version = version + 1, updated_at = now() where policy_id = %s returning *",
                (body.enabled, policy_id),
            ).fetchone()

    @router.delete("/v1/approval-policies/{policy_id}")
    def delete_approval_policy(policy_id: str, actor: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            _require_active(conn, actor)
            pol = conn.execute(
                "select * from approval_policy where policy_id = %s for update", (policy_id,)
            ).fetchone()
            if not pol:
                raise HTTPException(404, "unknown approval policy")
            if pol["owner_tier"] == "compliance":
                if not has_role(conn, actor, "compliance_admin"):
                    raise HTTPException(403, "only compliance_admin may delete a compliance policy")
            elif pol["owner_tier"] == "platform":
                _require_platform_admin(conn, actor)
            else:
                if not (
                    has_role(conn, actor, "division_admin", pol["division_id"] or "*")
                    or has_role(conn, actor, "compliance_admin")
                ):
                    raise HTTPException(403, "division_admin or compliance_admin required")
            conn.execute("delete from approval_policy where policy_id = %s", (policy_id,))
        return {"deleted": True, "policy_id": policy_id}

    @router.post("/v1/policies/simulate-approval")
    def simulate_approval(body: SimulateApprovalIn, _=EdgeOrCoreCaller) -> dict:
        """Dry-run simulator: test which declarative approval policies & stages fire for a given call."""
        with db.tx() as conn:
            _require_active(conn, body.actor)
            is_comp = has_role(conn, body.actor, "compliance_admin")
            is_plat = has_role(conn, body.actor, "platform_admin")
            space = conn.execute("select * from space where space_id = %s", (body.space_id,)).fetchone()
            if not space:
                raise HTTPException(404, "unknown space")
            label_ids = list(body.label_ids)
            hide_groups = False
            if not is_comp:
                hide_groups = True
                if is_plat:
                    if space["kind"] != "division":
                        raise HTTPException(404, "unknown space")
                else:
                    div_id = space.get("division_id")
                    if not div_id or not has_role(conn, body.actor, "division_admin", div_id):
                        raise HTTPException(404, "unknown space")
                # Restrict simulated label_ids to this space's current epoch so non-compliance cannot probe arbitrary labels.
                ep = conn.execute(
                    "select permitted_label_ids from epoch where space_id = %s and epoch = %s",
                    (space["space_id"], space["current_epoch"]),
                ).fetchone()
                allowed_lids = set(ep["permitted_label_ids"]) if ep else set()
                label_ids = [lid for lid in label_ids if lid in allowed_lids]
            res = evaluate_approval_policies(
                conn,
                space=space,
                tool=body.tool,
                label_ids=label_ids,
                untrusted_data_read=body.untrusted_data_read,
                args=canonical_tool_args(body.tool, body.args),
            )
            if hide_groups:
                res.pop("touched_groups", None)
            return res

    @router.post("/v1/tasks/check-tool-approval")
    def check_tool_approval(body: ToolGateCheckIn, _=ServiceCaller) -> dict:
        """Runtime gate called before executing an MCP tool.

        Enforces live kill-switches, recipient flow checks (for actions.*), declarative approval policies,
        and per-call / content-bound digests so approvals cannot be replayed across different arguments or calls.
        """
        try:
            server = server_of_tool(body.tool)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        res_out: dict | None = None
        with db.tx() as conn:
            task = conn.execute("select * from task where task_id = %s", (body.task_id,)).fetchone()
            if not task:
                raise HTTPException(404, "unknown task")
            if task["status"] != "running":
                raise HTTPException(409, f"task is {task['status']}")
            space = conn.execute("select * from space where space_id = %s", (task["space_id"],)).fetchone()
            canon = canonical_tool_args(body.tool, body.args)
            blocked_reason = check_tool_policy_allowed(
                conn, task, space, body.tool, args=canon, for_approval_gate=True
            )
            if blocked_reason:
                return {"status": "blocked", "reason": blocked_reason}
            requester = conn.execute(
                "select * from principal where principal_id = %s", (task["requested_by"],)
            ).fetchone()
            wf = workflow_for_task(conn, task)
            cc = conn.execute("select * from connector_config where server_id = %s", (server,)).fetchone()
            is_write_connector = is_connector_write_tool(cc, server, body.tool)

            reads = conn.execute(
                "select distinct label_id from read_log where root_task_id = %s order by label_id",
                (task["root_task_id"],),
            ).fetchall()
            label_ids = [r["label_id"] for r in reads]
            untrusted_row = conn.execute(
                """select exists (
                     select 1 from read_log
                     where root_task_id = %s
                       and (server not in ('memory', 'history') or coalesce((evidence->>'untrusted')::boolean, false) = true)
                   ) as u""",
                (task["root_task_id"],),
            ).fetchone()
            untrusted = bool(untrusted_row and untrusted_row["u"])
            # Tier 1 `auto_internal` is stricter (H1): history and any untrusted workflow_state/event/manual input count as tainted!
            tier1_tainted_row = conn.execute(
                """select exists (
                     select 1 from read_log
                     where root_task_id = %s
                       and (server <> 'memory' or coalesce((evidence->>'untrusted')::boolean, false) = true)
                   ) as u""",
                (task["root_task_id"],),
            ).fetchone()
            tier1_tainted = bool(
                untrusted
                or (tier1_tainted_row and tier1_tainted_row["u"])
                or (wf and wf.get("untrusted_trigger"))
            )

            # For outbound actions with recipients, run recipient existence + flow check BEFORE creating any approval!
            if server == "actions" and isinstance(canon.get("to"), list):
                recipients = canon["to"]
                if not recipients:
                    return {"status": "declined", "reason": "no recipients"}
                known = {
                    r["principal_id"]
                    for r in conn.execute(
                        "select principal_id from principal where principal_id = any(%s)", (recipients,)
                    ).fetchall()
                }
                unknown = sorted(set(recipients) - known)
                if unknown:
                    return {"status": "declined", "reason": f"unknown recipients: {', '.join(unknown)}"}
                if not flow_allowed(conn, label_ids, recipients):
                    return {
                        "status": "declined",
                        "reason": "This work includes information that can't go to all of these recipients.",
                    }

            ev = evaluate_approval_policies(
                conn,
                space=space,
                tool=body.tool,
                label_ids=label_ids,
                untrusted_data_read=untrusted,
                args=canon,
            )
            if requester.get("is_service"):
                if not wf:
                    if not ev["required"]:
                        return {"status": "ok", "matched_policies": []}
                    return {
                        "status": "blocked",
                        "reason": "scheduled service runs cannot request interactive approvals",
                    }
                # Division/service workflow: Tier 1 (auto_internal) is permitted ONLY when the workflow is
                # explicitly auto_internal, the task has NOT read untrusted data, the target is a clean internal
                # broker_jwt connector (never actions.*), and no explicit approval_policy or compliance egress rule matched.
                explicit_policy_matched = any(
                    p.get("policy_id") is not None or p.get("owner_tier") == "compliance"
                    for p in ev["matched_policies"]
                )
                auto_internal_ok = (
                    wf.get("write_policy") == "auto_internal"
                    and not tier1_tainted
                    and server != "actions"
                    and cc is not None
                    and cc.get("auth_type") == "broker_jwt"
                    and not explicit_policy_matched
                )
                if not is_write_connector and not ev["required"]:
                    return {"status": "ok", "matched_policies": []}
                if is_write_connector and auto_internal_ok:
                    return {"status": "ok", "matched_policies": []}
                # Tier 2: park an approval card with real human stages (division_admin or space_member).
                ev = {
                    **ev,
                    "required": True,
                    "stages": rewrite_stages_for_service_workflow(
                        ev["stages"], space, wf, require_human_stage=True
                    ),
                }
                if not ev["matched_policies"]:
                    ev["matched_policies"] = [
                        {
                            "policy_id": None,
                            "name": f"Workflow write approval ({wf['name']})",
                            "owner_tier": "platform",
                        }
                    ]
            else:
                if wf and is_write_connector and server == "actions" and not ev["required"]:
                    ev = {
                        **ev,
                        "required": True,
                        "stages": [{"role": "requester"}],
                        "matched_policies": [
                            {
                                "policy_id": None,
                                "name": f"Workflow outbound action approval ({wf['name']})",
                                "owner_tier": "platform",
                            }
                        ],
                    }
                if not ev["required"]:
                    return {"status": "ok", "matched_policies": []}

            # Bind actions.* to canonical args (shared with actions-mcp outbox); bind other tools to call_id when given
            # so a second invocation of the same tool in the same task cannot replay an earlier approval.
            if server == "actions" or not body.call_id:
                digest = _args_digest(canon)
            else:
                digest = _args_digest({"call_id": body.call_id, "args": canon})
            root = conn.execute(
                "select requested_by from task where task_id = %s", (task["root_task_id"],)
            ).fetchone()
            approver = root["requested_by"]
            stages_init = [
                {
                    "stage": i + 1,
                    "role": st["role"],
                    **({"division_id": st["division_id"]} if st.get("division_id") else {}),
                    "status": "pending",
                    "decided_by": None,
                    "decided_at": None,
                }
                for i, st in enumerate(ev["stages"])
            ]
            # Compact card summary (never put full draft body on the room message — C1).
            _tool_actions = {
                "actions.email_send": "Send email",
                "sandbox.export": "Export sandbox file",
                "sandbox.snapshot": "Snapshot sandbox workspace",
                "sandbox.office_create": "Create Office document",
                "sandbox.office_mutate": "Edit Office document",
                "sandbox.render_deliverable": "Generate Office deliverable",
                "sandbox.exec": "Run sandbox command",
                "sandbox.python": "Run Python analysis",
                "artifacts.create": "Create artifact",
                "artifacts.revise": "Revise artifact",
            }
            human_action = _tool_actions.get(body.tool)
            if not human_action:
                leaf = body.tool.split(".", 1)[-1].replace("_", " ").strip().title()
                human_action = f'Run "{leaf}"' if leaf else f"Run {body.tool}"
            compact_summary: dict[str, Any] = {
                "action": human_action,
                "tool": body.tool,
                "matched_policies": [p["name"] for p in ev["matched_policies"]],
                "stages": stages_init,
                "integrity": "untrusted_data_read" if untrusted else "user_only",
            }
            if isinstance(canon.get("to"), list):
                compact_summary["to"] = canon["to"]
            if canon.get("subject"):
                compact_summary["subject"] = str(canon["subject"])[:200]
            if canon.get("path"):
                compact_summary["path"] = str(canon["path"])[:200]
            if canon.get("source"):
                compact_summary["source"] = str(canon["source"])[:200]
            if canon.get("output_path"):
                compact_summary["output_path"] = str(canon["output_path"])[:200]
            if canon.get("artifact_id"):
                compact_summary["artifact_id"] = str(canon["artifact_id"])[:120]
            if "export_artifact" in canon:
                compact_summary["export_artifact"] = bool(canon["export_artifact"])
            if canon.get("bytes") is not None:
                compact_summary["bytes"] = canon["bytes"]
            if canon.get("content_sha256"):
                compact_summary["content_sha256"] = str(canon["content_sha256"])[:80]
            if canon.get("body"):
                compact_summary["preview"] = str(canon["body"])[:280]
            # For custom connectors (or tools without built-in card fields), include a bounded, redacted argument preview (F3).
            if canon and (
                server not in _BUILTIN_MCP_SERVERS
                or not any(k in compact_summary for k in ("to", "subject", "path", "source", "output_path", "artifact_id", "preview"))
            ):
                _secret_key_re = re.compile(r"(?:token|secret|password|passwd|api[_-]?key|authorization|cookie|bearer)", re.IGNORECASE)
                safe_preview = {
                    str(k)[:48]: ("[redacted]" if _secret_key_re.search(str(k)) else v)
                    for k, v in list(canon.items())[:12]
                }
                compact_summary["args_preview"] = json.dumps(safe_preview, default=str, separators=(",", ":"))[:360]
            full_summary = {**compact_summary, "args": canon}
            if canon.get("body"):
                full_summary["body"] = str(canon["body"])

            policy_id = ev["matched_policies"][0]["policy_id"]
            expire_pending_approvals(conn, space_id=task["space_id"])
            ttl_min = int(ev.get("ttl_minutes") or 4320)
            if wf:
                # Cap unattended workflow approval TTL to 24h so parked runs don't linger for days (H5).
                ttl_min = min(ttl_min, 1440)
            expires_at = datetime.now(UTC) + timedelta(minutes=ttl_min)
            row = conn.execute(
                """
                insert into approval (approval_id, task_id, approver, tool, args_digest, summary, policy_id, stages, current_stage, expires_at)
                values (%s, %s, %s, %s, %s, %s, %s, %s, 0, %s)
                on conflict (task_id, tool, args_digest) do update set summary = approval.summary
                returning *
                """,
                (
                    new_id("apr"),
                    body.task_id,
                    approver,
                    body.tool,
                    digest,
                    json.dumps(full_summary, default=str),
                    policy_id,
                    json.dumps(stages_init),
                    expires_at,
                ),
            ).fetchone()
            row = ensure_approval_satisfies_stages(
                conn,
                row,
                required_stages=ev["stages"],
                policy_id=policy_id,
                summary_doc=full_summary,
            )
            from .send_gate import approval_requested

            row = approval_requested(conn, row, task)
            if row["status"] == "pending":
                from .viewer_access import effective_thread_visibility

                eff_epoch, eff_labels, root_id = effective_thread_visibility(
                    conn, space, epoch=int(task["epoch"]), label_ids=label_ids, task=task
                )
                existing_msg = conn.execute(
                    "select message_id from message where task_id = %s and kind = 'approval' and body->>'approval_id' = %s",
                    (body.task_id, row["approval_id"]),
                ).fetchone()
                card_body = json.dumps(
                    {
                        "approval_id": row["approval_id"],
                        "approver": approver,
                        **compact_summary,
                        "stages": row["stages"],
                        "expires_at": row["expires_at"].isoformat() if row.get("expires_at") else None,
                    }
                )
                if not existing_msg:
                    conn.execute(
                        """insert into message (message_id, space_id, epoch, author, kind, body, label_ids, task_id, thread_root_id)
                           values (%s, %s, %s, 'system', 'approval', %s, %s, %s, %s)""",
                        (
                            new_id("msg"),
                            task["space_id"],
                            eff_epoch,
                            card_body,
                            eff_labels,
                            body.task_id,
                            root_id,
                        ),
                    )
                else:
                    conn.execute(
                        "update message set body = %s, epoch = %s, label_ids = %s, thread_root_id = %s where message_id = %s",
                        (card_body, eff_epoch, eff_labels, root_id, existing_msg["message_id"]),
                    )
                from .bridge import publish_approval_to_bridges

                hub.publish_space_event(
                    space["space_id"], "message", epoch=eff_epoch, task_id=body.task_id, thread_root_id=root_id,
                    vis_epoch=eff_epoch, vis_labels=eff_labels, conn=conn,
                )  # fmt: skip
                publish_approval_to_bridges(
                    conn,
                    space=space,
                    epoch=eff_epoch,
                    approval=row,
                    task_label_ids=eff_labels,
                )
                res_out = {
                    "status": "approval_required",
                    "approval_id": row["approval_id"],
                    "approver": approver,
                    "stages": row["stages"],
                    "expires_at": row["expires_at"].isoformat() if row.get("expires_at") else None,
                    "matched_policies": ev["matched_policies"],
                }
            else:
                res_out = {
                    "status": "approved" if row["status"] == "approved" else ("expired" if row["status"] == "expired" else "declined"),
                    "approval_id": row["approval_id"],
                    "stages": row["stages"],
                    "matched_policies": ev["matched_policies"],
                }
        assert res_out is not None
        return res_out

    return router
