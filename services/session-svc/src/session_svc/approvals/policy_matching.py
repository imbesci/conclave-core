from __future__ import annotations

import hashlib
import json
from typing import Any

from conclave_contracts import server_of_tool, tool_matches

from session_svc.approvals.confirmations import stage_key, stage_spec
from session_svc.automation.jobs import periodic
from session_svc.config.connector_ids import _BUILTIN_MCP_SERVERS
from session_svc.config.tool_policy import _effective_policy_tools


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
            from session_svc.config.safe_regex import compile_safe_regex

            if not compile_safe_regex(str(arg_rules["subject_regex"]), case_sensitive=False).search(subj):
                return False
        except Exception:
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
            spec = stage_spec(
                {**st, "division_id": st.get("division_id") or pol["division_id"] or space.get("division_id")}
            )
            if stage_key(spec) not in seen_stage_keys:
                seen_stage_keys.add(stage_key(spec))
                combined_stages.append(spec)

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
        from session_svc.notifications.event_notices.settling import settle_approval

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
