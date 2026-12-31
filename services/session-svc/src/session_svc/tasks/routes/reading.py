from __future__ import annotations

from typing import Any

from conclave_contracts import TaskRecord
from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_service import EdgeOrCoreCaller, ServiceCaller, ServiceIdentity, require_app_caller
from fastapi import APIRouter

from session_svc.access.viewer_access.messages import visible_task
from session_svc.access.viewer_access.rooms import room_scope
from session_svc.access.viewer_access.threads import hidden_thread_roots
from session_svc.approvals.approval_cards import without_details
from session_svc.approvals.confirmations import about_elsewhere
from session_svc.config.playbook_access import workflow_for_task
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings
from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership.child_tasks import LEFT_BY_UNFINISHED_CHILD
from session_svc.spaces.membership.lookups import _principal, _space
from session_svc.spaces.membership.task_context import _context_label_set, _task
from session_svc.verification.citations.task_sources import _task_sources


def add_reading_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/tasks/{task_id}", response_model=TaskRecord)
    def get_task(task_id: str, viewer: str | None = None, caller: ServiceIdentity = ServiceCaller) -> Any:
        if viewer:
            require_app_caller(caller)
        with db.tx() as conn:
            t = _task(conn, task_id)
            if t["status"] == "running":
                expired = expire_wall_crossings(conn, space_id=t["space_id"])
                if expired:
                    t = _task(conn, task_id)
            if viewer:
                t, space, _min_epoch, mine = visible_task(conn, task_id, viewer)
                if t["title"] and not label_set_readable(_context_label_set(conn, t), mine):
                    t["title"] = None
            else:
                space = _space(conn, t["space_id"], for_update=False)
            token_budget: int | None = None
            if space.get("division_id"):
                div = conn.execute(
                    "select token_budget_per_task from division where division_id = %s",
                    (space["division_id"],),
                ).fetchone()
                if div and div.get("token_budget_per_task") is not None:
                    token_budget = int(div["token_budget_per_task"])
            wf_extra: dict[str, Any] = {}
            wf = workflow_for_task(conn, t)
            if wf:
                wf_extra = {
                    "workflow_id": wf["workflow_id"],
                    "workflow_instructions": wf.get("instructions") or "",
                    "workflow_write_policy": wf.get("write_policy") or "propose_writes",
                    "workflow_output_mode": wf.get("output_mode") or "room",
                }
                if wf.get("token_budget") is not None:
                    wf_b = int(wf["token_budget"])
                    token_budget = min(token_budget, wf_b) if token_budget is not None else wf_b
            from session_svc.features.evaluation import disabled_tools_for_task
            from session_svc.questions.publishing import questions_allowed

            return {
                **t,
                "can_ask": questions_allowed(conn, t),
                "disabled_feature_tools": disabled_tools_for_task(conn, t, space),
                "unattended": bool(_principal(conn, t["requested_by"]).get("is_service")),
                "token_budget": token_budget,
                **wf_extra,
            }

    @router.get("/v1/tasks/{task_id}/details")
    def get_task_details(task_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict:
        """Rich view of a task for the Task Detail screen: children, sources, artifacts and approvals."""
        with db.tx() as conn:
            task, space, _min_epoch, mine = visible_task(conn, task_id, viewer, not_member_status=403)
            children = conn.execute(
                "select task_id, parent_task_id, agent_role, title, status, scope, created_at, ended_at from task where root_task_id = %s order by created_at",
                (task["root_task_id"],),
            ).fetchall()
            artifacts = [
                a
                for a in conn.execute(
                    f"""select a.* from artifact a join task t on t.task_id = a.task_id
                        where a.task_id = any(%s) and a.deleted_at is null and not {LEFT_BY_UNFINISHED_CHILD}
                        order by a.created_at""",
                    ([c["task_id"] for c in children],),
                ).fetchall()
                if label_set_readable(a["label_ids"], mine)
            ]
            label_ids = _context_label_set(conn, task)
            can_read_context = label_set_readable(label_ids, mine)
            if not can_read_context:
                for t in (task, *children):
                    t["title"] = None
            from session_svc.access.viewer_access.approvals import (
                compliance_may_see_space_item,
                viewer_may_read_approval,
            )

            all_task_approvals = conn.execute(
                "select approval_id, task_id, approver, tool, summary, status, policy_id, stages, current_stage, expires_at, decision_reason, created_at, decided_at from approval where task_id = any(%s) order by created_at",
                ([c["task_id"] for c in children],),
            ).fetchall()
            approvals = []
            for ap in all_task_approvals:
                if not can_read_context and not compliance_may_see_space_item(
                    conn, space, viewer, approval=ap
                ):
                    continue
                summary = dict(ap["summary"]) if isinstance(ap["summary"], dict) else {}
                if not viewer_may_read_approval(conn, ap, viewer):
                    if about_elsewhere(ap):
                        approvals.append(without_details(conn, ap))
                        continue
                    summary.pop("body", None)
                approvals.append({**ap, "summary": summary})
            prompt_msg = conn.execute(
                "select body, label_ids from message where task_id = %s and kind = 'task' order by created_at limit 1",
                (task["root_task_id"],),
            ).fetchone()
            if prompt_msg and not label_set_readable(prompt_msg["label_ids"], mine):
                prompt_msg = None
            ep = epoch_info(conn, task["space_id"], task["epoch"])
            sources = _task_sources(conn, task["root_task_id"]) if can_read_context else []
            token_mints = conn.execute(
                """select jti, task_id, audience, tool, decision, reason, created_at
                   from token_mint_log where task_id = any(%s) order by created_at""",
                ([c["task_id"] for c in children],),
            ).fetchall()
            sandbox_events = conn.execute(
                """select event_id, task_id, root_task_id, session_id, session_kind, sandbox_id, parent_session_id,
                          event_kind, detail, occurred_at, created_at
                   from sandbox_audit_event where root_task_id = %s
                   order by occurred_at, source_event_id nulls last, created_at, event_id""",
                (task["root_task_id"],),
            ).fetchall()
            from session_svc.questions.reading import questions_of_run

            questions = questions_of_run(conn, task["root_task_id"]) if can_read_context else []
            if not can_read_context:
                for ev in sandbox_events:
                    ev.pop("detail", None)
        return {
            "task": task,
            "prompt": (prompt_msg["body"].get("prompt") if prompt_msg else None),
            "space": {"space_id": space["space_id"], "kind": space["kind"], "name": space["name"]},
            "participants": ep["participants"] if ep else [],
            "children": children,
            "sources": sources,
            "artifacts": artifacts,
            "approvals": approvals,
            "questions": questions,
            "token_mints": token_mints,
            "sandbox_events": sandbox_events,
            "usage": task.get("usage") or {},
        }

    @router.get("/v1/spaces/{space_id}/tasks")
    def list_space_tasks(space_id: str, viewer: str, limit: int = 25, _=EdgeOrCoreCaller) -> list[dict]:
        with db.tx() as conn:
            space, min_epoch, mine = room_scope(
                conn, space_id, viewer, not_member_status=403, not_member_detail="not a member"
            )
            cap = max(1, min(limit, 100))
            rows = conn.execute(
                """
                select t.task_id, t.epoch, t.requested_by, t.agent_role, t.status, t.usage,
                       t.thread_root_id, t.created_at, t.ended_at,
                       case when q.label_ids <@ %s::int[] then q.body->>'prompt' end as prompt
                from task t
                left join lateral (select m.body, m.label_ids from message m
                                   where m.task_id = t.task_id and m.kind = 'task' order by m.created_at limit 1) q on true
                where t.space_id = %s and t.parent_task_id is null and t.purpose = 'chat' and t.epoch >= %s
                order by t.created_at desc
                limit %s
                """,
                (sorted(mine), space_id, min_epoch, cap * 3),
            ).fetchall()
            hidden = hidden_thread_roots(
                conn, space, min_epoch, mine, (r.get("thread_root_id") for r in rows)
            )
            return [r for r in rows if not r.get("thread_root_id") or r["thread_root_id"] not in hidden][:cap]
