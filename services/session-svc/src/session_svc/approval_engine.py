"""Declarative multi-stage approval policy engine, policy simulator, and runtime tool approval gate."""

from __future__ import annotations

import hashlib
import io
import json
import re
import zipfile
import zlib
from datetime import UTC, datetime, timedelta
from itertools import combinations
from pathlib import Path
from typing import Any, Literal

from conclave_contracts import server_of_tool, tool_matches
from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import barrier_conflicts, flow_allowed, viewer_permitted
from conclave_service import EdgeOrCoreCaller, ServiceCaller, ServiceIdentity, new_id
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .config_common import (
    _BUILTIN_MCP_SERVERS,
    _TOOL_PATTERN_RE,
    _effective_policy_tools,
    _is_internal_system_caller,
    _require_active,
    _validate_arg_rules,
    canonical_tool_args,
    check_tool_policy_allowed,
    is_connector_write_tool,
    workflow_for_task,
)
from .jobs import periodic
from .live import hub
from .permissions import can, can_any, permission_scopes, require_permission, role_holders
from .tool_approvals import requires_default_approval

# Acting for a person needs that person's own confirmation by default (toggleable via tool_approval_override).
# Rules can add steps after it and never replace it.
CONFIRM_TOOLS: set[str] = {
    "conclave.start_session",
    "conclave.copy_to_room",
    "conclave.create_grid",
    "conclave.post_to_room",
    "conclave.create_room",
    "conclave.invite_member",
    "conclave.fork_room",
    "conclave.update_room",
    "conclave.promote_item",
    "grids.add_columns",
    "grids.add_files",
    "grids.rerun",
    "grids.stop",
    "monitors.update",
    "monitors.resume",
    "monitors.check_now",
    "monitors.follow",
    "monitors.delete",
    "calculators.propose_promotion",
    "workflows.run",
    "memory.pin",
    "memory.unpin",
    "comments.add",
    "comments.resolve",
    "reviews.apply_comments",
    "file_sources.import",
    "digest.mark",
    "notifications.manage",
    "admin.propose_feature_request",
    "compliance.propose_request",
}
# What an agent does for one person in Conclave, whether or not they are always asked: a card about it is theirs.
FOR_THE_PERSON: set[str] = set(CONFIRM_TOOLS) | {"conclave.save_draft"}
# What the approval of one of them keeps from when it was asked, whatever is asked again later (``Proposal.summary``).
KEPT = ("confirm", "plan", "elsewhere", "content_labels", "content_rooms")
CONFIRMATION = {"policy_id": None, "name": "Your confirmation", "owner_tier": "platform"}


def stage_key(st: dict[str, Any]) -> tuple[str, str, str]:
    """What makes two approval steps the same step."""
    role = str(st.get("role") or "requester")
    div = str(st.get("division_id") or "*") if role in ("division_admin", "access_role") else "*"
    return role, str(st.get("role_id") or "") if role == "access_role" else "", div


def stage_spec(st: dict[str, Any]) -> dict[str, Any]:
    """Only who has to decide a step, without how it stands."""
    role, role_id, div = stage_key(st)
    return {
        "role": role,
        **({"role_id": role_id} if role == "access_role" else {}),
        **({"division_id": div} if role in ("division_admin", "access_role") else {}),
    }


def new_stages(conn, specs: list[dict[str, Any]], *, after: int = 0) -> list[dict[str, Any]]:
    """Open steps for ``specs``, numbered from ``after`` + 1. A chosen role is named, so that a card can say who is needed."""
    names = {
        r["role_id"]: r["name"]
        for r in conn.execute(
            "select role_id, name from access_role where role_id = any(%s)", ([s["role_id"] for s in specs if s.get("role_id")],)
        ).fetchall()
    }
    return [
        {
            "stage": after + i,
            **stage_spec(s),
            **({"role_name": names.get(s["role_id"], "a role that no longer exists")} if s.get("role_id") else {}),
            "status": "pending",
            "decided_by": None,
            "decided_at": None,
        }
        for i, s in enumerate(specs, 1)
    ]


RULE_ASKS_MEMBER = (
    "A rule of that room asks for the approval of another of its members, which can only be given there. "
    "The person can do this in that room themselves."
)
RULE_ASKS_SOURCE = (
    "A rule of a room that this comes from asks for the approval of another of its members, which can only be given there."
)
RULE_ASKS_HERE = (
    "A rule of this room asks for the approval of another of its members, and this isn't about this room, so nobody else "
    "here may see what they would approve. The person can do it themselves."
)
IN_ROOM = ("peer", "space_member")  # steps that any other member of the room can take


def _both_rules(here: dict[str, Any], there: dict[str, Any]) -> dict[str, Any]:
    """What the rules of two of the rooms involved (the one it is asked in, is for, or comes from) ask together, so that none
    can be avoided by asking somewhere else."""
    known = {stage_key(s) for s in here["stages"]}
    ids = {p["policy_id"] for p in here["matched_policies"]}
    ttl = [e["ttl_minutes"] for e in (here, there) if e.get("ttl_minutes")]
    return {
        **here,
        "required": here["required"] or there["required"],
        "stages": [*here["stages"], *(s for s in there["stages"] if stage_key(s) not in known)],
        "matched_policies": [*here["matched_policies"], *(p for p in there["matched_policies"] if p["policy_id"] not in ids)],
        "ttl_minutes": min(ttl) if ttl else None,
    }


def person_first(tool: str, ev: dict[str, Any], *, conn=None) -> dict[str, Any]:
    """Put the person's own confirmation first where one is always needed (``CONFIRM_TOOLS`` unless unpromoted),
    where a tool has default or promoted approval with no explicit governing policy, or where somebody senior
    decides after them."""
    tool_needs = requires_default_approval(conn, tool) if conn is not None else (tool in CONFIRM_TOOLS)
    # Platform-making CONFIRM_TOOLS always put the person's own in-app confirmation first (unless unpromoted).
    # Other tools (e.g. actions.*, crm.*, docs.*, or promoted read tools) synthesize the default requester
    # confirmation only when no explicit approval_policy already matched, preserving explicit policy stages
    # and outside-app decision rules.
    must = tool_needs and (tool in CONFIRM_TOOLS or not ev["required"])
    stages = ev["stages"]
    if not must and not any(s["role"] == "access_role" for s in stages):
        return ev
    return {
        **ev,
        "required": True,
        "stages": [{"role": "requester"}, *(s for s in stages if s["role"] != "requester")],
        # Last, because the first rule is the one an approval is filed under.
        "matched_policies": [*ev["matched_policies"], *([CONFIRMATION] if must else [])],
    }


def about_elsewhere(approval: dict) -> bool:
    """Whether others in the room may only know that an answer is awaited, not what it is about."""
    return approval.get("tool") in FOR_THE_PERSON and (approval.get("summary") or {}).get("elsewhere", True)


def role_step_blocked(conn, approval: dict, stage: dict, principal_id: str, *, task: dict | None = None) -> str | None:
    """Why this person can't decide a step meant for a role: they must hold it there, and be allowed to read what it is about."""
    if principal_id not in role_holders(conn, str(stage.get("role_id") or ""), stage.get("division_id")):
        return f"stage requires the role {stage.get('role_name') or 'that was chosen for it'}"
    return content_blocked(conn, approval, principal_id, task=task)


def confirmation_blocked(conn, approval: dict, principal_id: str, *, task: dict | None = None) -> str | None:
    """Why this person can't take part in something the agent does for somebody else in Conclave. Other approvals have
    rules of their own for who sees them."""
    return content_blocked(conn, approval, principal_id, task=task) if approval.get("tool") in FOR_THE_PERSON else None


def content_blocked(conn, approval: dict, principal_id: str, *, task: dict | None = None) -> str | None:
    """Why this person may not read what an approval is about: its labels, or an information barrier to the room it was
    asked in, the room it is for, or a room that its content comes from."""
    from .helpers import _context_label_set
    from .viewer_access import room_scope, visible_task

    task = task or conn.execute("select * from task where task_id = %s", (approval["task_id"],)).fetchone()
    summary = approval.get("summary") or {}
    shown = summary.get("content_labels") or []
    if not label_set_readable({*_context_label_set(conn, task), *shown}, viewer_permitted(conn, principal_id)):
        return "this includes information you may not read"
    rooms = {task["space_id"], *(summary.get("content_rooms") or [])}
    for space_id in sorted(rooms):
        try:  # already in the room, by whichever way in
            if space_id == task["space_id"]:
                visible_task(conn, task["task_id"], principal_id)
            else:
                room_scope(conn, space_id, principal_id)
        except HTTPException:
            if _walled_off(conn, space_id, principal_id):
                return "ethical barrier conflict prevents deciding this approval"
    return None


def _walled_off(conn, space_id: str, principal_id: str) -> bool:
    """Whether an information barrier stands between this person and a room they aren't in."""
    from conclave_policy import barriers_of, has_barrier_conflict

    from .helpers import _space_barriers

    space = conn.execute("select barriers from space where space_id = %s", (space_id,)).fetchone()
    if not space:
        return False
    mine = barriers_of(conn, principal_id)
    room = [*(space["barriers"] or []), *_space_barriers(conn, space_id)]
    return has_barrier_conflict(mine, room, barrier_conflicts(conn))


def _may_act(conn, principal_id: str) -> bool:
    row = conn.execute("select can_act from principal where principal_id = %s", (principal_id,)).fetchone()
    return bool(row and row["can_act"])


def people_for(conn, stage: dict, space_id: str) -> list[str]:
    """Whoever a step is meant for by its kind alone; whether each may decide it is for ``can_decide_approval_stage``."""
    role, scope = stage.get("role"), str(stage.get("division_id") or "*")
    if role == "access_role":
        return role_holders(conn, stage["role_id"], stage.get("division_id"))
    if role in IN_ROOM:
        rows = conn.execute("select principal_id from space_member where space_id = %s order by principal_id", (space_id,))
    else:
        rows = conn.execute(
            "select distinct principal_id from principal_permission where permission = %s and scope_id in ('*', %s) order by 1",
            ("approvals.compliance" if role == "compliance" else "approvals.division", scope),
        )
    return [r["principal_id"] for r in rows.fetchall()]


def nobody_for(conn, approval: dict, *, task: dict) -> str | None:
    """What to tell the person when the open steps after theirs can't all be decided by different people.

    Looks at the steps meant for a role, and at every step of what an agent does for somebody in Conclave.
    """
    stages, approver = approval.get("stages") or [], approval["approver"]
    used = {s["decided_by"] for s in stages if s.get("decided_by")}
    open_steps = [s for s in stages if s.get("status") != "approved"]
    every = approval.get("tool") in FOR_THE_PERSON
    steps = [s for s in open_steps if s["role"] == "access_role" or (every and s["role"] != "requester")]
    if not steps:
        return None
    # A run without a person needs somebody who may authorize actions: whoever decides its first step that isn't Compliance's.
    service = conn.execute("select is_service from principal where principal_id = %s", (task["requested_by"],)).fetchone()
    first = next((s for s in open_steps if s["role"] != "compliance"), None)
    able: list[set[str]] = []
    for s in steps:
        must_act = service["is_service"] and not approval.get("authorized_by") and s is first
        people: set[str] = set()
        for p in people_for(conn, s, task["space_id"]):
            if p == approver or p in used or (must_act and not _may_act(conn, p)):
                continue
            if s["role"] == "access_role":
                able_to = role_step_blocked(conn, approval, s, p, task=task) is None
            else:
                able_to = can_decide_approval_stage(conn, {**approval, "stages": [s], "current_stage": 0}, p)[0]
            if able_to:
                people.add(p)
                if len(people) == len(steps):  # enough, whoever takes the other steps
                    break
        if not people and s["role"] != "access_role":
            return (
                f"This also needs approval from {step_by(s)}, and there is nobody else who can give it and may read it. "
                "Nothing was done."
            )
        if not people:
            return (
                f"This also needs approval from somebody else with the role {s['role_name']}, and nobody who may read it "
                "holds that role here. Nothing was done."
            )
        able.append(people)
    if any(len(set().union(*some)) < n for n in range(2, len(able) + 1) for some in combinations(able, n)):
        return "This needs approval from more people than can give the approvals it asks for. Nothing was done."
    return None


_STEP_BY = {
    "requester": "the person who asked", "peer": "another member of the room", "space_member": "another member of the room",
    "compliance": "Compliance", "division_admin": "a division administrator",
}


def step_by(stage: dict[str, Any]) -> str:
    """Who has to decide a step, in plain words."""
    if stage.get("role") == "access_role":
        return f"somebody with the role {stage.get('role_name') or 'chosen for this'}"
    return _STEP_BY.get(stage.get("role", "requester"), "an approver")


def waiting_for(conn, approval: dict) -> str | None:
    """Whom an approval waits for, without saying what it is about. ``None`` once it is settled."""
    if approval["status"] != "pending":
        return None
    stages, i = approval.get("stages") or [], int(approval.get("current_stage") or 0)
    stage = stages[i] if i < len(stages) else {"role": "requester"}
    if stage["role"] == "requester":
        row = conn.execute("select display_name from principal where principal_id = %s", (approval["approver"],)).fetchone()
        return row["display_name"] if row else approval["approver"]
    return step_by(stage)


def bare_card(conn, approval: dict) -> dict[str, Any]:
    """The card for something that is not about the room it was asked in: that an answer is awaited, and from whom.

    Everybody in the room gets this. Those who may see more ask for the approval itself, which checks who they are.
    """
    return {"approval_id": approval["approval_id"], "scoped": True, "waiting_for": waiting_for(conn, approval)}


def without_details(conn, approval: dict) -> dict[str, Any]:
    """An approval as somebody else in the room may see it when it is not about that room."""
    return {
        "approval_id": approval["approval_id"],
        "task_id": approval["task_id"],
        "approver": approval["approver"],
        "tool": "",
        "status": approval["status"],
        "summary": bare_card(conn, approval),
        "stages": [],
        "current_stage": 0,
        "expires_at": approval["expires_at"],
        "created_at": approval["created_at"],
        "decided_at": approval["decided_at"],
    }


def post_card(conn, *, space: dict, task: dict, approval: dict, card: dict[str, Any], label_ids: list[int]) -> None:
    """Show a waiting approval in the conversation it was asked in, once, and in the channels connected to the room."""
    from .viewer_access import effective_thread_visibility

    eff_epoch, eff_labels, root_id = effective_thread_visibility(
        conn, space, epoch=int(task["epoch"]), label_ids=label_ids, task=task
    )
    scoped = about_elsewhere(approval)
    body = json.dumps(bare_card(conn, approval) if scoped else card)
    existing = conn.execute(
        "select message_id from message where task_id = %s and kind = 'approval' and body->>'approval_id' = %s",
        (task["task_id"], approval["approval_id"]),
    ).fetchone()
    if existing:
        conn.execute(
            "update message set body = %s, epoch = %s, label_ids = %s, thread_root_id = %s where message_id = %s",
            (body, eff_epoch, eff_labels, root_id, existing["message_id"]),
        )
    else:
        conn.execute(
            """insert into message (message_id, space_id, epoch, author, kind, body, label_ids, task_id, thread_root_id)
               values (%s, %s, %s, 'system', 'approval', %s, %s, %s, %s)""",
            (new_id("msg"), task["space_id"], eff_epoch, body, eff_labels, task["task_id"], root_id),
        )
    hub.publish_space_event(
        space["space_id"], "message", epoch=eff_epoch, task_id=task["task_id"], thread_root_id=root_id,
        vis_epoch=eff_epoch, vis_labels=eff_labels, conn=conn,
    )  # fmt: skip
    if not scoped:
        from .bridge import publish_approval_to_bridges

        publish_approval_to_bridges(conn, space=space, epoch=eff_epoch, approval=approval, task_label_ids=eff_labels)


def update_bare_card(conn, approval: dict) -> None:
    """After a decision: the room hears whom it waits for now. That it no longer waits, however that came about, is written
    by a trigger on ``approval`` (migration 0049)."""
    if about_elsewhere(approval):
        conn.execute(
            "update message set body = %s where task_id = %s and kind = 'approval' and body->>'approval_id' = %s",
            (json.dumps(bare_card(conn, approval)), approval["task_id"], approval["approval_id"]),
        )


def _groups_touched_by_labels(conn, label_ids: list[int]) -> set[str]:
    if not label_ids:
        return set()
    rows = conn.execute(
        "select distinct gid from label cross join lateral unnest(all_of || any_of || none_of) as gid where label_id = any(%s)",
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
            from .config_common import compile_safe_regex

            if not compile_safe_regex(str(arg_rules["subject_regex"]), case_sensitive=False).search(subj):
                return False
        except Exception:  # noqa: BLE001 - fail closed on a malformed stored regex
            return True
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
    seen_stage_keys: set[tuple[str, str, str]] = set()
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
            spec = stage_spec({**st, "division_id": st.get("division_id") or pol["division_id"] or space.get("division_id")})
            if stage_key(spec) not in seen_stage_keys:
                seen_stage_keys.add(stage_key(spec))
                combined_stages.append(spec)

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
                if ("requester", "", "*") not in seen_stage_keys:
                    seen_stage_keys.add(("requester", "", "*"))
                    combined_stages.append({"role": "requester"})
                non_releasable = conn.execute(
                    "select 1 from acg_group where group_id = any(%s) and not allow_release limit 1",
                    (sorted(touched_groups),),
                ).fetchone()
                if non_releasable and ("compliance", "", "*") not in seen_stage_keys:
                    seen_stage_keys.add(("compliance", "", "*"))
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
        if not conn.execute(
            """select 1 from approval
               where approval_id = %s and status = 'pending' and expires_at is not null and expires_at <= now()
               limit 1""",
            (approval_id,),
        ).fetchone():
            return []
        rows = conn.execute(
            """update approval set status = 'expired', decided_at = now()
               where approval_id = %s and status = 'pending' and expires_at is not null and expires_at <= now()
               returning approval_id""",
            (approval_id,),
        ).fetchall()
    elif space_id:
        if not conn.execute(
            """select 1 from approval a
               join task t using (task_id)
               where t.space_id = %s
                 and a.status = 'pending' and a.expires_at is not null and a.expires_at <= now()
               limit 1""",
            (space_id,),
        ).fetchone():
            return []
        rows = conn.execute(
            """update approval a set status = 'expired', decided_at = now()
               from task t
               where a.task_id = t.task_id and t.space_id = %s
                 and a.status = 'pending' and a.expires_at is not null and a.expires_at <= now()
               returning a.approval_id""",
            (space_id,),
        ).fetchall()
    else:
        if not conn.execute(
            """select 1 from approval
               where status = 'pending' and expires_at is not null and expires_at <= now()
               limit 1"""
        ).fetchone():
            return []
        rows = conn.execute(
            """update approval set status = 'expired', decided_at = now()
               where status = 'pending' and expires_at is not null and expires_at <= now()
               returning approval_id"""
        ).fetchall()
    expired_ids = [r["approval_id"] for r in rows]
    if expired_ids:
        from .notify_events import settle_approval

        for aid in expired_ids:
            settle_approval(conn, {"approval_id": aid}, "Ran out of time")
    return expired_ids


@periodic("expire-approvals", seconds=30)
def _expire_overdue(conn) -> int:
    """Also when nobody lists them, for open pages wait to be told."""
    return len(expire_pending_approvals(conn))


def _args_digest(args: dict[str, Any]) -> str:
    return (
        "sha256:"
        + hashlib.sha256(
            json.dumps(args, sort_keys=True, default=str, separators=(",", ":")).encode()
        ).hexdigest()
    )


def call_digest(args: dict[str, Any], call_id: str) -> str:
    """An approval bound to one call: the same words in another call need another approval."""
    return _args_digest({"call_id": call_id, "args": args})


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
    was_auto = bool((row.get("summary") or {}).get("auto_approved_unpromoted"))
    if not cur_stages:
        # M4 + M-3: Never fabricate a human requester approval from an auto_approved_unpromoted row when rules tighten.
        human_approved = row["status"] == "approved" and not was_auto
        cur_stages = [
            {
                "stage": 1,
                "role": "requester",
                "status": "approved" if human_approved else "pending",
                "decided_by": row["approver"] if human_approved else None,
                "decided_at": row["decided_at"].isoformat() if (human_approved and row.get("decided_at")) else None,
            }
        ]

    existing_keys = {stage_key(s) for s in cur_stages}
    missing = {stage_key(st): st for st in required_stages if stage_key(st) not in existing_keys}
    # M-3: Even when requester is the only required stage, an auto_approved_unpromoted row MUST be downgraded to pending!
    if not missing and not (was_auto and row["status"] == "approved"):
        return row
    if missing:
        cur_stages += new_stages(conn, list(missing.values()), after=len(cur_stages))

    first_pending = next(
        (i for i, s in enumerate(cur_stages) if s.get("status") != "approved"),
        len(cur_stages),
    )
    new_status = "pending" if first_pending < len(cur_stages) else "approved"
    merged_summary = {**dict(row.get("summary") or {}), **summary_doc, "stages": cur_stages}
    if new_status == "pending":
        merged_summary.pop("auto_approved_unpromoted", None)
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
    seen: set[tuple[str, str, str]] = set()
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
        if stage_key(cand) not in seen:
            seen.add(stage_key(cand))
            out.append(stage_spec(cand))

    # Ensure at least one human action-authorizing stage precedes any compliance-only policy stage (M6).
    has_action_stage = any(
        s["role"] in ("space_member", "division_admin", "peer", "access_role") for s in out
    )
    if require_human_stage and not has_action_stage:
        out.insert(0, primary)
    return out


def can_decide_approval_stage(conn, approval: dict, principal_id: str) -> tuple[bool, str | None]:
    """Check whether ``principal_id`` may decide the current stage of ``approval`` (enforcing separation of duties)."""
    from .viewer_access import visible_task

    p = conn.execute(
        "select active, is_service, can_act, barrier from principal where principal_id = %s",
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
    if role in IN_ROOM and about_elsewhere(approval):
        return False, "this isn't about this space, so its members can't decide it"
    if role != "access_role" and (blocked := confirmation_blocked(conn, approval, principal_id)):
        return False, blocked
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
    if role == "access_role":
        if is_service_task and not approval.get("authorized_by") and not p.get("can_act", False):
            return False, "your account does not have permission to authorize actions"
        blocked = role_step_blocked(conn, approval, stage, principal_id)
        return blocked is None, blocked
    if role == "compliance":
        if not can(conn, principal_id, "approvals.compliance"):
            return False, "stage requires Compliance officer authority"
        return True, None
    if role == "division_admin":
        div = str(stage.get("division_id") or "*")
        if not can(conn, principal_id, "approvals.division", div):
            return False, f"stage requires division_admin authority for {div}"
        if is_service_task:
            if not approval.get("authorized_by") and not p.get("can_act", False):
                return False, "your account does not have permission to authorize actions"
            # Enforce barrier separation for division_admin deciding a service-workflow approval (M6).
            from conclave_policy import barriers_of, has_barrier_conflict

            p_barriers = barriers_of(conn, principal_id)
            sp_barriers = [str(b).strip().lower() for b in (task_row.get("space_barriers") or []) if b]
            if has_barrier_conflict(p_barriers, sp_barriers, barrier_conflicts(conn)):
                return False, "ethical barrier conflict prevents deciding this approval"
        return True, None
    return False, f"unknown approval stage role {role!r}"


class ApprovalStageSpec(BaseModel):
    role: Literal["requester", "peer", "space_member", "division_admin", "compliance", "access_role"]
    division_id: str | None = None
    role_id: str | None = Field(default=None, max_length=120)  # for access_role: who has to approve after the person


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


class _NobodyToApprove(Exception):
    """Undoes the request, so that asking again works once somebody holds the role."""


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
            is_comp = can(conn, viewer, "policies.compliance")
            is_plat = can(conn, viewer, "policies.platform")
            if is_comp:
                return rows
            if is_plat:
                return [
                    {**r, "label_groups": []} if r["owner_tier"] == "compliance" else r
                    for r in rows
                ]
            my_divs = permission_scopes(conn, viewer, "policies.division")
            if not my_divs:
                return []
            everywhere = "*" in my_divs
            my_div_spaces = {
                r["space_id"]
                for r in conn.execute(
                    "select space_id from space where division_id = any(%s) or (%s and division_id is not null)",
                    (sorted(my_divs), everywhere),
                ).fetchall()
            }
            visible = []
            for r in rows:
                if r["owner_tier"] == "division":
                    if everywhere or r["division_id"] in my_divs:
                        visible.append(r)
                else:
                    if not everywhere and r["division_id"] and r["division_id"] not in my_divs:
                        continue
                    if r["space_id"] and r["space_id"] not in my_div_spaces:
                        continue
                    visible.append({**r, "label_groups": []} if r["owner_tier"] == "compliance" else r)
            return visible

    @router.get("/v1/approval-policies/roles")
    def roles_to_choose_from(viewer: str, _=EdgeOrCoreCaller) -> list[dict]:
        """The roles a rule can name, and how many people hold each: for the firm ('*') and in each division."""
        with db.tx() as conn:
            _require_active(conn, viewer)
            allowed = can_any(conn, viewer, "policies.platform", "policies.compliance")
            if not allowed and not permission_scopes(conn, viewer, "policies.division"):
                raise HTTPException(403, "you need permission to set approval rules")
            return conn.execute(
                """select r.role_id, r.name, coalesce(h.holders, '{}'::jsonb) as holders
                   from access_role r left join (
                     select role_id, jsonb_object_agg(scope_id, n) as holders
                     from (select role_id, scope_id, count(*) as n from role_holder group by 1, 2) c group by 1) h using (role_id)
                   order by r.built_in, lower(r.name)"""
            ).fetchall()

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
                    require_permission(conn, body.actor, "policies.compliance")
                elif body.owner_tier == "platform":
                    require_permission(conn, body.actor, "policies.platform")
                else:
                    if not body.division_id:
                        raise HTTPException(400, "division-tier approval policy requires division_id")
                    require_permission(conn, body.actor, "policies.division", division_id=body.division_id)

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
                if st.role == "access_role":
                    if not st.role_id:
                        raise HTTPException(400, "choose which role has to approve")
                    # Kept from being deleted meanwhile.
                    if not conn.execute(
                        "select 1 from access_role where role_id = %s for key share", (st.role_id,)
                    ).fetchone():
                        raise HTTPException(404, "this role no longer exists")
                else:
                    st.role_id = None
                if st.role in ("division_admin", "access_role"):
                    if st.role == "division_admin" and st.division_id is None and not body.division_id and body.space_kind != "division":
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
                require_permission(
                    conn, body.actor, f"policies.{existing['owner_tier']}", division_id=existing["division_id"]
                )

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
                require_permission(conn, body.actor, "policies.compliance")
            elif pol["owner_tier"] == "platform":
                require_permission(conn, body.actor, "policies.platform")
            else:
                require_permission(
                    conn, body.actor, "policies.division", "policies.compliance", division_id=pol["division_id"]
                )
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
                require_permission(conn, actor, "policies.compliance")
            elif pol["owner_tier"] == "platform":
                require_permission(conn, actor, "policies.platform")
            else:
                require_permission(
                    conn, actor, "policies.division", "policies.compliance", division_id=pol["division_id"]
                )
            conn.execute("delete from approval_policy where policy_id = %s", (policy_id,))
        return {"deleted": True, "policy_id": policy_id}

    @router.post("/v1/policies/simulate-approval")
    def simulate_approval(body: SimulateApprovalIn, _=EdgeOrCoreCaller) -> dict:
        """Dry-run simulator: test which declarative approval policies & stages fire for a given call."""
        with db.tx() as conn:
            _require_active(conn, body.actor)
            is_comp = can(conn, body.actor, "policies.compliance")
            is_plat = can(conn, body.actor, "policies.platform")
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
                    if not div_id or not can(conn, body.actor, "policies.division", div_id):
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
            res = person_first(body.tool, res, conn=conn)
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
            return _gate(body)
        except _NobodyToApprove as exc:
            return {"status": "declined", "reason": str(exc)}

    def _gate(body: ToolGateCheckIn) -> dict:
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
            if body.tool in FOR_THE_PERSON:
                from .platform_making import canonical, one_at_a_time, propose, reason_of

                if not body.call_id:
                    raise HTTPException(400, "this tool needs a call_id")
                # Calls made side by side would otherwise each miss the others' cards when they are counted.
                one_at_a_time(conn, task["root_task_id"])
                try:
                    canon = canonical(body.tool, body.args)
                    proposal = propose(conn, task, body.tool, canon, body.call_id)
                except HTTPException as exc:
                    return {"status": "declined", "reason": reason_of(exc)}
            else:
                proposal = None
            wf = workflow_for_task(conn, task)
            cc = conn.execute("select * from connector_config where server_id = %s", (server,)).fetchone()
            is_write_connector = is_connector_write_tool(cc, server, body.tool)

            from .helpers import task_has_untrusted_reads

            reads = conn.execute(
                "select distinct label_id from read_log where root_task_id = %s order by label_id",
                (task["root_task_id"],),
            ).fetchall()
            label_ids = [r["label_id"] for r in reads]
            untrusted = task_has_untrusted_reads(conn, task["root_task_id"], exempt_history=True)
            # Tier 1 `auto_internal` is stricter (H1): history, steers, and any untrusted workflow_state/event/manual input count as tainted!
            tier1_tainted = bool(
                untrusted
                or task_has_untrusted_reads(conn, task["root_task_id"], exempt_history=False)
                or (wf and wf.get("untrusted_trigger"))
            )

            # H-3 + M-7: When actions.email_send includes attachments, verify access, load bytes, run deep DLP
            # (plain text, docx/xlsx/pptx XML, PDF streams), union attachment labels, and compute SHA-256 digests
            # BEFORE creating the approval row so approvers see filenames/hashes and relay verification succeeds!
            email_attachments_meta: list[dict[str, Any]] = []
            if body.tool == "actions.email_send" and isinstance(canon.get("attachments"), list) and canon["attachments"]:
                from .artifacts_api import _scan_inline_dlp
                from .epochs import epoch_info

                ep_att = epoch_info(conn, space["space_id"], int(task["epoch"]))
                if not ep_att or ep_att.get("end_reason") == "revocation":
                    return {"status": "declined", "reason": "originating epoch is no longer active"}
                ep_permitted = set(ep_att.get("permitted_label_ids") or [])
                min_att_ep = 0
                if space["kind"] == "private":
                    mr = conn.execute(
                        "select coalesce(max(joined_epoch), 0) as m from space_member where space_id = %s",
                        (space["space_id"],),
                    ).fetchone()
                    min_att_ep = int(mr["m"]) if mr else 0
                import html as _html

                xml_tag_re = re.compile(r"<[^>]+>")
                pdf_stream_re = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.DOTALL)
                max_raw_bytes = 25 * 1024 * 1024
                max_zip_bytes = 50 * 1024 * 1024
                max_zip_entries = 2000
                max_zip_depth = 4
                scan_chunk_chars = 1_000_000
                scan_overlap_chars = 8_192

                def _scan_text_chunked(text: str) -> str | None:
                    if not text:
                        return None
                    if len(text) <= scan_chunk_chars:
                        return _scan_inline_dlp(conn, text)
                    step = scan_chunk_chars - scan_overlap_chars
                    for pos in range(0, len(text), step):
                        hit = _scan_inline_dlp(conn, text[pos : pos + scan_chunk_chars])
                        if hit:
                            return hit
                        if pos + scan_chunk_chars >= len(text):
                            break
                    return None

                def _decode_text_variants(raw: bytes) -> list[str]:
                    variants: list[str] = []
                    if raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
                        variants.append(raw.decode("utf-32", errors="ignore"))
                    elif raw.startswith((b"\xff\xfe", b"\xfe\xff")):
                        variants.append(raw.decode("utf-16", errors="ignore"))
                    else:
                        sample = raw[:4096]
                        if sample and len(sample) >= 4:
                            odd_zeros = sum(1 for i in range(1, len(sample), 2) if sample[i] == 0)
                            even_zeros = sum(1 for i in range(0, len(sample), 2) if sample[i] == 0)
                            half = len(sample) // 2
                            if odd_zeros > half * 0.4 and even_zeros < half * 0.1:
                                variants.append(raw.decode("utf-16-le", errors="ignore"))
                            elif even_zeros > half * 0.4 and odd_zeros < half * 0.1:
                                variants.append(raw.decode("utf-16-be", errors="ignore"))
                        variants.append(raw.decode("utf-8", errors="ignore"))
                        if b"\x00" in raw:
                            variants.append(raw.replace(b"\x00", b"").decode("utf-8", errors="ignore"))
                    return [v for v in variants if v]

                def _scan_bytes_deep(fname: str, data: bytes, *, depth: int, budget: list[int], entries: list[int]) -> str | None:
                    if len(data) > max_raw_bytes:
                        return f"attachment exceeds maximum DLP scan size ({max_raw_bytes // (1024 * 1024)} MB)"
                    low = fname.lower()
                    is_zip = data.startswith(b"PK\x03\x04") or low.endswith(
                        (".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".zip")
                    )
                    is_pdf = data.startswith(b"%PDF-") or low.endswith(".pdf")
                    if is_zip:
                        if depth > max_zip_depth:
                            return "nested archive depth exceeds DLP scan limit"
                        try:
                            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                                for zinfo in zf.infolist():
                                    if zinfo.is_dir():
                                        continue
                                    entries[0] += 1
                                    if entries[0] > max_zip_entries:
                                        return "archive entry count exceeds DLP scan limit"
                                    if zinfo.flag_bits & 0x1:
                                        return "encrypted archive entries cannot be DLP-scanned"
                                    if zinfo.file_size > max_zip_bytes - budget[0]:
                                        return "decompressed archive exceeds DLP scan size limit"
                                    zraw = zf.read(zinfo)
                                    budget[0] += len(zraw)
                                    if budget[0] > max_zip_bytes:
                                        return "decompressed archive exceeds DLP scan size limit"
                                    zfn = zinfo.filename.lower()
                                    if zraw.startswith((b"PK\x03\x04", b"%PDF-")) or zfn.endswith(
                                        (".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".zip", ".pdf")
                                    ):
                                        hit = _scan_bytes_deep(
                                            zinfo.filename, zraw, depth=depth + 1, budget=budget, entries=entries
                                        )
                                        if hit:
                                            return hit
                                    elif zfn.endswith((".xml", ".html", ".htm", ".rels")):
                                        for ztxt in _decode_text_variants(zraw):
                                            # Pass 3 #11: scan BOTH space-joined AND concatenated XML text (catches split Word runs!)
                                            spaced = _html.unescape(xml_tag_re.sub(" ", ztxt))
                                            hit = _scan_text_chunked(spaced)
                                            if hit:
                                                return hit
                                            joined = _html.unescape(xml_tag_re.sub("", ztxt))
                                            hit = _scan_text_chunked(joined)
                                            if hit:
                                                return hit
                                    elif zfn.endswith((".txt", ".csv", ".json", ".md", ".yaml", ".yml", ".tsv", ".log")):
                                        for ztxt in _decode_text_variants(zraw):
                                            hit = _scan_text_chunked(ztxt)
                                            if hit:
                                                return hit
                                    else:
                                        # Scan unknown embedded binary/text payloads too (e.g., OLE embeddings / raw streams).
                                        for ztxt in _decode_text_variants(zraw):
                                            hit = _scan_text_chunked(ztxt)
                                            if hit:
                                                return hit
                        except zipfile.BadZipFile:
                            return "corrupted or unreadable archive cannot be DLP-scanned"
                        except RuntimeError:
                            return "encrypted or unreadable archive cannot be DLP-scanned"
                        return None
                    if is_pdf:
                        pdf_ok = False
                        try:
                            from pypdf import PdfReader  # type: ignore[import-not-found]

                            pr = PdfReader(io.BytesIO(data))
                            if pr.is_encrypted:
                                return "encrypted PDF cannot be DLP-scanned"
                            if len(pr.pages) > 500:
                                return "PDF page count exceeds DLP scan limit (500 pages)"
                            for pg in pr.pages:
                                pt = pg.extract_text() or ""
                                if pt:
                                    hit = _scan_text_chunked(pt)
                                    if hit:
                                        return hit
                            pdf_ok = True
                        except Exception:
                            pdf_ok = False
                        stream_budget = 0
                        for pm in pdf_stream_re.finditer(data):
                            raw_s = pm.group(1)
                            try:
                                raw_s = zlib.decompress(raw_s)
                            except Exception:
                                pass
                            stream_budget += len(raw_s)
                            if stream_budget > max_zip_bytes:
                                return "decompressed PDF streams exceed DLP scan limit"
                            for stxt in _decode_text_variants(raw_s):
                                hit = _scan_text_chunked(stxt)
                                if hit:
                                    return hit
                        if not pdf_ok and stream_budget == 0:
                            return "unreadable PDF cannot be DLP-scanned"
                        return None
                    for txt in _decode_text_variants(data):
                        hit = _scan_text_chunked(txt)
                        if hit:
                            return hit
                    return None

                for aid in canon["attachments"]:
                    art = conn.execute(
                        "select * from artifact where artifact_id = %s and space_id = %s and deleted_at is null",
                        (aid, space["space_id"]),
                    ).fetchone()
                    if not art or int(art["epoch"]) < min_att_ep or int(art["epoch"]) > int(task["epoch"]):
                        return {"status": "declined", "reason": f"attachment {aid} is not accessible in this room"}
                    if art.get("classification_state", "ready") != "ready":
                        return {"status": "declined", "reason": f"attachment {aid} is not ready for outbound delivery"}
                    if not label_set_readable(art.get("label_ids") or [], ep_permitted):
                        return {"status": "declined", "reason": f"attachment {aid} is outside this room's permitted scope"}
                    # Pass 3 #10: Support inline artifacts (e.g. agent-created markdown/html) just like actions-mcp!
                    try:
                        if art.get("inline_content") is not None:
                            att_bytes = str(art["inline_content"]).encode("utf-8")
                        else:
                            uri = str(art.get("uri") or "").strip()
                            if uri.startswith("file://"):
                                p = Path(uri.removeprefix("file://"))
                                if not p.is_file():
                                    raise ValueError("file not found")
                                att_bytes = p.read_bytes()
                            elif uri.startswith("s3://"):
                                import boto3

                                bkt, _, key = uri.removeprefix("s3://").partition("/")
                                if not bkt or not key:
                                    raise ValueError("invalid s3 URI")
                                att_bytes = boto3.client("s3").get_object(Bucket=bkt, Key=key)["Body"].read()
                            else:
                                raise ValueError("attachment bytes unavailable")
                    except Exception:
                        return {"status": "declined", "reason": f"attachment {aid} bytes are not available for outbound delivery"}
                    att_name = str(art.get("title") or art.get("name") or aid)
                    name_hit = _scan_inline_dlp(conn, att_name)
                    if name_hit:
                        return {"status": "declined", "reason": f"attachment {att_name} blocked by DLP policy ({name_hit})"}
                    dlp_hit = _scan_bytes_deep(att_name, att_bytes, depth=0, budget=[0], entries=[0])
                    if dlp_hit:
                        return {"status": "declined", "reason": f"attachment {att_name} blocked by DLP policy ({dlp_hit})"}
                    label_ids = sorted({*label_ids, *(int(x) for x in (art.get("label_ids") or []))})
                    email_attachments_meta.append(
                        {
                            "artifact_id": str(art["artifact_id"]),
                            "name": att_name,
                            "size_bytes": len(att_bytes),
                            "sha256": hashlib.sha256(att_bytes).hexdigest(),
                        }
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

            about = [*label_ids, *(proposal["content_labels"] if proposal else [])]
            ev = evaluate_approval_policies(
                conn,
                space=space,
                tool=body.tool,
                label_ids=about,
                untrusted_data_read=untrusted,
                args=canon,
            )
            target_id = proposal["plan"].get("space_id") if proposal else None
            for room_id in proposal["content_rooms"] if proposal else []:
                if room_id == space["space_id"]:
                    continue
                room = conn.execute("select * from space where space_id = %s", (room_id,)).fetchone()
                there = evaluate_approval_policies(
                    conn, space=room, tool=body.tool, label_ids=about, untrusted_data_read=untrusted, args=canon
                )
                if any(s["role"] in IN_ROOM for s in there["stages"]):
                    return {"status": "declined", "reason": RULE_ASKS_MEMBER if room_id == target_id else RULE_ASKS_SOURCE}
                ev = _both_rules(ev, there)
            if proposal and proposal["elsewhere"] and any(s["role"] in IN_ROOM for s in ev["stages"]):
                return {"status": "declined", "reason": RULE_ASKS_HERE}
            if requester.get("is_service"):
                tool_needs = requires_default_approval(conn, body.tool)
                if not wf:
                    if not ev["required"] and not tool_needs:
                        return {"status": "ok", "matched_policies": []}
                    return {
                        "status": "blocked",
                        "reason": "scheduled service runs cannot request interactive approvals",
                    }
                # Division/service workflow: Tier 1 (auto_internal) is permitted ONLY when the workflow is
                # explicitly auto_internal, the task has NOT read untrusted data, the target is a clean internal
                # broker_jwt connector (never actions.*), the tool does not require default/promoted approval
                # (e.g. crm.create_note, docs.publish, or a promoted read tool), and no explicit approval_policy
                # or compliance egress rule matched.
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
                    and not tool_needs
                )
                if not is_write_connector and not ev["required"] and not tool_needs:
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
                if wf and is_write_connector and server == "actions" and not ev["required"] and requires_default_approval(conn, body.tool):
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
                ev = person_first(body.tool, ev, conn=conn)
                if not ev["required"]:
                    return {"status": "ok", "matched_policies": []}

            # Bind actions.* to canonical args (shared with actions-mcp outbox); bind other tools to call_id when given
            # so a second invocation of the same tool in the same task cannot replay an earlier approval.
            if server == "actions" or not body.call_id:
                digest = _args_digest(canon)
            else:
                digest = call_digest(canon, body.call_id)
            root = conn.execute(
                "select requested_by from task where task_id = %s", (task["root_task_id"],)
            ).fetchone()
            approver = root["requested_by"]
            stages_init = new_stages(conn, ev["stages"])
            # Compact card summary (never put full draft body on the room message — C1).
            _tool_actions = {
                "actions.email_send": "Send email",
                "actions.teams_send": "Send Teams message",
                "crm.create_note": "Save CRM client note",
                "docs.publish": "Publish document to library",
                "sandbox.export": "Export sandbox file",
                "sandbox.snapshot": "Snapshot sandbox workspace",
                "sandbox.office_create": "Create Office document",
                "sandbox.office_mutate": "Edit Office document",
                "sandbox.render_deliverable": "Generate Office deliverable",
                "sandbox.exec": "Run sandbox command",
                "sandbox.python": "Run Python analysis",
                "artifacts.create": "Create artifact",
                "artifacts.revise": "Revise artifact",
                "conclave.start_session": "Start a private session",
                "conclave.copy_to_room": "Copy to another room",
                "conclave.create_grid": "Set up a review grid",
                "conclave.post_to_room": "Post to another room",
                "conclave.save_draft": "Save a draft",
                "conclave.create_room": "Create a shared room",
                "conclave.invite_member": "Invite member to room",
                "conclave.fork_room": "Fork conversation into new room",
                "conclave.update_room": "Update room settings",
                "conclave.promote_item": "Promote pre-join item to room",
                "grids.add_columns": "Add questions to review grid",
                "grids.add_files": "Add files to review grid",
                "grids.rerun": "Re-run review grid cells",
                "grids.stop": "Stop active review grid",
                "monitors.update": "Update monitor configuration",
                "monitors.resume": "Resume paused monitor",
                "monitors.check_now": "Run immediate monitor check",
                "monitors.follow": "Update monitor alert subscription",
                "monitors.delete": "Delete monitor",
                "calculators.propose_promotion": "Propose calculator library promotion",
                "workflows.run": "Trigger autonomous workflow run",
                "memory.pin": "Pin note to room context",
                "memory.unpin": "Remove pinned room note",
                "comments.add": "Add review comment",
                "comments.resolve": "Resolve or reopen review comment",
                "reviews.apply_comments": "Apply review comments as tracked changes",
                "file_sources.import": "Import file from external source",
                "digest.mark": "Update Daily Digest item state",
                "notifications.manage": "Update notifications or mute settings",
                "admin.propose_feature_request": "Propose feature flag change",
                "compliance.propose_request": "Propose compliance exception or release",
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
            if email_attachments_meta:
                compact_summary["attachments"] = email_attachments_meta
            # M-5: Always display the publication audience on docs.publish approval cards.
            if body.tool == "docs.publish":
                if canon.get("label_groups"):
                    compact_summary["audience"] = f"Groups: {', '.join(canon['label_groups'])}"
                elif canon.get("audience") == "firm_wide":
                    compact_summary["audience"] = "Firm-wide (all employees)"
            # For custom connectors (or tools without built-in card fields), include a bounded, redacted argument preview (F3).
            if canon and not proposal and (
                server not in _BUILTIN_MCP_SERVERS
                or not any(k in compact_summary for k in ("to", "subject", "path", "source", "output_path", "artifact_id", "preview"))
            ):
                _secret_key_re = re.compile(r"(?:token|secret|password|passwd|api[_-]?key|authorization|cookie|bearer)", re.IGNORECASE)
                safe_preview = {
                    str(k)[:48]: ("[redacted]" if _secret_key_re.search(str(k)) else v)
                    for k, v in list(canon.items())[:12]
                }
                compact_summary["args_preview"] = json.dumps(safe_preview, default=str, separators=(",", ":"))[:360]
            full_summary = {
                **compact_summary,
                "args": canon,
                **({"call_id": body.call_id} if body.call_id and server != "actions" else {}),
                **(proposal or {}),
            }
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
            if proposal:  # one that was asked before stands for what was asked then
                full_summary |= {k: row["summary"][k] for k in KEPT if k in row["summary"]}
            row = ensure_approval_satisfies_stages(
                conn,
                row,
                required_stages=ev["stages"],
                policy_id=policy_id,
                summary_doc=full_summary,
            )
            if row["status"] == "pending":
                nobody = nobody_for(conn, row, task=task)
                if nobody:
                    raise _NobodyToApprove(nobody)
            from .send_gate import approval_requested

            row = approval_requested(conn, row, task)
            # H-3: If an approval row for email_send with attachments was already approved, confirm live SHA-256 hashes still match!
            if row["status"] == "approved" and email_attachments_meta:
                existing_atts = {
                    str(a.get("artifact_id")): str(a.get("sha256") or "")
                    for a in ((row.get("summary") or {}).get("attachments") or [])
                    if isinstance(a, dict)
                }
                for item in email_attachments_meta:
                    if existing_atts.get(item["artifact_id"]) != item["sha256"]:
                        return {
                            "status": "declined",
                            "approval_id": row["approval_id"],
                            "reason": f"attachment {item['artifact_id']} changed after approval",
                        }
            if row["status"] == "pending":
                post_card(
                    conn,
                    space=space,
                    task=task,
                    approval=row,
                    label_ids=label_ids,
                    card={
                        "approval_id": row["approval_id"],
                        "approver": approver,
                        **compact_summary,
                        **({"confirm": row["summary"]["confirm"]} if proposal else {}),
                        "stages": row["stages"],
                        "expires_at": row["expires_at"].isoformat() if row.get("expires_at") else None,
                    },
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
