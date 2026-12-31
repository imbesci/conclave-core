from __future__ import annotations

import json
from typing import Any, NamedTuple

from conclave_service import new_id
from fastapi import HTTPException

from session_svc.features.evaluation import is_feature_enabled
from session_svc.memory.change_decisions import notify_memory_change_stage
from session_svc.memory.memory_rules import MAX_AGENT_REMOVALS_PER_RUN
from session_svc.memory.reading_rights import can_viewer_read_memory
from session_svc.spaces.membership.acting_for import act_as
from session_svc.spaces.membership.untrusted_reads import task_has_untrusted_reads


class _RemovalApproval(NamedTuple):
    stages: list[dict[str, Any]]
    allow_self: bool
    space_id: str | None
    division_id: str | None


def _store_removal_request(
    conn,
    task: dict[str, Any],
    memory_id: str,
    rationale: str,
    requester: str,
    mem: dict[str, Any],
    approval: _RemovalApproval,
) -> dict[str, Any]:
    untrusted_src = task_has_untrusted_reads(conn, task["root_task_id"], exempt_history=True)
    req_id = new_id("mcr")
    act_as(conn, requester)
    row = conn.execute(
        """
        insert into memory_change_request (
          request_id, request_kind, source_memory_id, source_scope,
          target_space_id, target_division_id, target_authority, target_kind,
          snapshot_title, snapshot_body, snapshot_keywords, snapshot_subject_key,
          snapshot_sha256, snapshot_version, snapshot_label_ids, snapshot_epoch, snapshot_untrusted,
          rationale, requested_by,
          source_task_id, untrusted_source, stages, current_stage,
          allow_self_approve, reminder_hours, ttl_hours, status
        )
        values (
          %s, 'remove_active', %s, %s,
          %s, %s, %s, %s,
          %s, %s, %s, %s,
          %s, %s, %s, %s, %s,
          %s, %s,
          %s, %s, %s::jsonb, 0,
          %s, 24, 168, 'pending'
        )
        returning *
        """,
        (
            req_id,
            memory_id,
            mem["scope"],
            approval.space_id,
            approval.division_id,
            mem["authority"],
            mem["kind"],
            mem["title"],
            mem["body"],
            list(mem.get("keywords") or []),
            mem.get("subject_key") or "",
            mem["body_sha256"],
            int(mem.get("version") or 1),
            list(mem.get("label_ids") or []),
            mem.get("epoch"),
            bool(mem.get("untrusted", False)),
            (rationale or "").strip()[:500],
            requester,
            task["task_id"],
            untrusted_src,
            json.dumps(approval.stages),
            approval.allow_self,
        ),
    ).fetchone()
    req_dict = dict(row)
    notify_memory_change_stage(conn, req_dict, reminder=False)
    return {"removed_directly": False, "request": req_dict}


def _request_removal(
    conn, task: dict[str, Any], memory_id: str, rationale: str, requester, mem
) -> dict[str, Any]:
    existing = conn.execute(
        """
        select * from memory_change_request
        where source_memory_id = %s and request_kind = 'remove_active' and status = 'pending'
        limit 1
        """,
        (memory_id,),
    ).fetchone()
    if existing:
        return {"removed_directly": False, "request": dict(existing), "duplicate": True}

    scope = mem["scope"]
    if scope in ("personal", "session"):
        if mem.get("owner_id") != requester:
            raise HTTPException(403, "cannot request removal of another person's personal or session memory")
        stages = [{"stage": 0, "kind": "user", "id": requester, "label": "Memory owner", "status": "pending"}]
        allow_self = True
        target_space_id = mem.get("space_id")
        target_div_id = None
    elif scope == "space":
        if mem["created_by"] == requester:
            stages = [
                {"stage": 0, "kind": "user", "id": requester, "label": "Note author", "status": "pending"}
            ]
            allow_self = True
        else:
            stages = [
                {
                    "stage": 0,
                    "kind": "user",
                    "id": mem["created_by"],
                    "label": "Note author",
                    "status": "pending",
                }
            ]
            allow_self = False
        target_space_id = mem.get("space_id")
        target_div_id = None
    elif scope == "division":
        stages = [
            {
                "stage": 0,
                "kind": "permission",
                "id": "memory.manage",
                "label": "Division memory manager",
                "status": "pending",
            }
        ]
        allow_self = False
        target_space_id = None
        target_div_id = mem.get("division_id")
    else:
        raise HTTPException(400, "unsupported scope")

    approval = _RemovalApproval(stages, allow_self, target_space_id, target_div_id)
    return _store_removal_request(conn, task, memory_id, rationale, requester, mem, approval)


def create_agent_removal_request(
    conn,
    *,
    task: dict[str, Any],
    space: dict[str, Any],
    memory_id: str,
    rationale: str,
) -> dict[str, Any]:
    """Locked Decision #3:
    - Removing a `candidate` memory executes directly (audited, no approval nag).
    - Removing an `active` memory creates a non-blocking Inbox `memory_change_request` (max 3/run,
      flagged with `untrusted_source` if the run read untrusted external data); the memory stays active until approved.
    """
    requester = task["requested_by"]
    if not is_feature_enabled(conn, "memory", requester, space_id=space["space_id"]):
        raise HTTPException(403, "Autonomous memory is disabled by feature flag policy.")
    mem = conn.execute("select * from memory where memory_id = %s", (memory_id,)).fetchone()
    if not mem or mem["status"] in ("removed", "expired", "superseded"):
        raise HTTPException(404, "unknown memory")
    if not can_viewer_read_memory(conn, dict(mem), requester, space=space):
        raise HTTPException(404, "unknown memory")

    if mem["status"] == "candidate" and mem.get("owner_id") == requester:
        act_as(conn, requester)
        conn.execute(
            "update memory set status = 'removed', updated_at = now(), updated_by = %s where memory_id = %s",
            (requester, memory_id),
        )
        conn.execute("delete from memory_embedding where memory_id = %s", (memory_id,))
        return {"removed_directly": True, "memory_id": memory_id, "status": "removed"}

    if mem["status"] != "active":
        raise HTTPException(409, f"memory is already {mem['status']}")

    cnt_row = conn.execute(
        """
        select count(*)::int as n
        from memory_change_request r
        join task t on t.task_id = r.source_task_id
        where t.root_task_id = %s and r.request_kind = 'remove_active'
        """,
        (task["root_task_id"],),
    ).fetchone()
    if cnt_row and int(cnt_row["n"]) >= MAX_AGENT_REMOVALS_PER_RUN:
        raise HTTPException(
            429,
            f"At most {MAX_AGENT_REMOVALS_PER_RUN} memory removal requests may be proposed per run.",
        )

    return _request_removal(conn, task, memory_id, rationale, requester, mem)
