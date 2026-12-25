"""Multi-stage tool approval requests, decisions, and personal inbox aggregation."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from typing import Literal

from conclave_db import Database
from conclave_policy import viewer_permitted
from conclave_service import AppCaller, EdgeOrCoreCaller, ServiceCaller, new_id, require_caller_roles
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .approval_engine import expire_pending_approvals, rewrite_stages_for_service_workflow
from .bridge import publish_approval_to_bridges
from .compliance import expire_wall_crossings
from .config_api import (
    can_decide_approval_stage,
    ensure_approval_satisfies_stages,
    evaluate_approval_policies,
)
from .config_common import workflow_for_task
from .features import can_decide_feature_stage
from .helpers import _context_label_set, _space, _task
from .live import hub
from .permissions import can, permission_scopes
from .send_gate import approval_requested, may_send, require_passed_approval


class ApprovalIn(BaseModel):
    task_id: str
    tool: str
    args_digest: str
    summary: dict
    ttl_minutes: int | None = Field(default=None, ge=1, le=43200)


class DecisionIn(BaseModel):
    principal_id: str
    allow: bool
    reason: str | None = Field(default=None, max_length=1000)


_PG_REGEX_META_RE = re.compile(r"([\\.^$|?*+()\[\]{}])")


def _escape_pg_regex(value: str) -> str:
    """Escape POSIX ARE regex metacharacters so principal IDs and names match literally in Postgres."""
    return _PG_REGEX_META_RE.sub(r"\\\1", value)


def _mention_regex(principal_id: str, display_name: str | None) -> str:
    """Whole-token, case-insensitive explicit @mention pattern for `@<principal_id>` or `@<display_name>`."""
    targets: list[str] = [principal_id]
    cleaned_name = (display_name or "").strip()
    if cleaned_name and cleaned_name.lower() != principal_id.lower():
        targets.append(cleaned_name)
    targets.sort(key=len, reverse=True)
    alt = "|".join(_escape_pg_regex(t) for t in targets)
    return rf"(?:^|[^[:alnum:]_.+@-])@(?:{alt})(?![[:alnum:]_@]|[.+@-][[:alnum:]_])"


def _decide_approval_in_tx(
    conn, approval_id: str, principal_id: str, allow: bool, *, reason: str | None = None
) -> dict:
    from .viewer_access import require_active_principal, viewer_may_read_approval

    person = require_active_principal(conn, principal_id)
    # Lock order: task -> approval (matching cancel_member_work_in_space / deliver / cancel_review).
    # Expire wall-crossings BEFORE taking any row locks so removing a wall-crossed member can't deadlock.
    meta = conn.execute(
        """select a.task_id, t.space_id from approval a
           join task t using (task_id) where a.approval_id = %s""",
        (approval_id,),
    ).fetchone()
    if not meta:
        raise HTTPException(404, "unknown approval")
    expire_wall_crossings(conn, space_id=meta["space_id"], principal_id=principal_id)
    task = conn.execute("select * from task where task_id = %s for share", (meta["task_id"],)).fetchone()
    if not task:
        raise HTTPException(404, "unknown approval")
    expire_pending_approvals(conn, approval_id=approval_id)
    row = conn.execute(
        "select * from approval where approval_id = %s for update", (approval_id,)
    ).fetchone()
    if not row:
        raise HTTPException(404, "unknown approval")
    if row["status"] != "pending":
        if not viewer_may_read_approval(conn, row, principal_id, person=person, include_future_stages=True):
            raise HTTPException(403, "not authorized to decide this approval stage")
        if row["status"] == "expired":
            raise HTTPException(409, "approval has expired")
        said = "approved" if allow else "declined"
        by_them = [s["status"] for s in row.get("stages") or [] if s.get("decided_by") == principal_id]
        if not row.get("stages") and row["approver"] == principal_id:
            by_them = [row["status"]]
        if said not in by_them:  # the same decision sent twice is fine; a different one must not look recorded
            raise HTTPException(409, f"This was already {row['status']}, so your decision was not recorded.")
        return row
    if task["status"] != "running":
        raise HTTPException(409, f"cannot decide approval for task in status {task['status']!r}")
    ok, deny_reason = can_decide_approval_stage(conn, row, principal_id)
    if not ok:
        raise HTTPException(403, deny_reason or "not authorized to decide this approval stage")
    if allow:
        require_passed_approval(conn, row, task)
    clean_reason = reason.strip()[:1000] if isinstance(reason, str) and reason.strip() else None
    stages = list(row.get("stages") or [])
    idx = int(row.get("current_stage") or 0)
    if not stages:
        status = "approved" if allow else "declined"
        auth_by = principal_id if (allow and person.get("can_act", False)) else None
        updated = conn.execute(
            "update approval set status = %s, decision_reason = %s, authorized_by = coalesce(%s, authorized_by), decided_at = now() where approval_id = %s returning *",
            (status, clean_reason, auth_by, approval_id),
        ).fetchone()
    else:
        now_iso = datetime.now(UTC).isoformat()
        stage_role = str(stages[idx].get("role") or "requester")
        stage_entry = {
            **stages[idx],
            "status": "approved" if allow else "declined",
            "decided_by": principal_id,
            "decided_at": now_iso,
        }
        if clean_reason:
            stage_entry["reason"] = clean_reason
        stages[idx] = stage_entry
        # Stamp authorized_by with the active human with can_act=True who approves an action stage
        # (preserved if a later Compliance officer signs the final stage).
        auth_by = (
            principal_id
            if (
                allow
                and person.get("can_act", False)
                and stage_role in ("requester", "space_member", "division_admin", "peer")
            )
            else None
        )
        if not allow:
            updated = conn.execute(
                """update approval set status = 'declined', stages = %s, decision_reason = %s, decided_at = now()
                   where approval_id = %s returning *""",
                (json.dumps(stages), clean_reason, approval_id),
            ).fetchone()
        elif idx + 1 < len(stages):
            updated = conn.execute(
                """update approval set stages = %s, current_stage = %s,
                       authorized_by = coalesce(authorized_by, %s),
                       decision_reason = coalesce(%s, decision_reason)
                   where approval_id = %s returning *""",
                (json.dumps(stages), idx + 1, auth_by, clean_reason, approval_id),
            ).fetchone()
        else:
            updated = conn.execute(
                """update approval set status = 'approved', stages = %s, current_stage = %s,
                       authorized_by = coalesce(authorized_by, %s),
                       decision_reason = coalesce(%s, decision_reason), decided_at = now()
                   where approval_id = %s returning *""",
                (json.dumps(stages), len(stages), auth_by, clean_reason, approval_id),
            ).fetchone()
    hub.publish_space_event(
        task["space_id"], "approval", epoch=int(task["epoch"]), thread_root_id=task.get("thread_root_id"), conn=conn
    )
    return updated


class DeliveryIn(BaseModel):
    status: Literal["failed", "blocked", "unconfirmed"]
    outbox_id: str = Field(min_length=1, max_length=120)
    reason: str = ""


def build_approvals_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/approvals")
    def request_approval(body: ApprovalIn, _=ServiceCaller) -> dict:
        """The approver is always the person whose request started the work: it goes out with their authority.

        Also evaluates declarative `approval_policy` rules server-side so direct MCP calls can never downgrade a
        multi-stage policy to single-stage. Full draft body stays strictly on the approval row (C1).
        """
        with db.tx() as conn:
            task = _task(conn, body.task_id)
            if task["status"] != "running":
                raise HTTPException(409, f"task is {task['status']}")
            approver = _task(conn, task["root_task_id"])["requested_by"]
            label_ids = _context_label_set(conn, task)
            space = _space(conn, task["space_id"], for_update=False)
            untrusted = body.summary.get("integrity") == "untrusted_data_read" or bool(label_ids)
            ev = evaluate_approval_policies(
                conn,
                space=space,
                tool=body.tool,
                label_ids=label_ids,
                untrusted_data_read=untrusted,
                args=body.summary,
            )
            approver_row = conn.execute(
                "select is_service from principal where principal_id = %s", (approver,)
            ).fetchone()
            if approver_row and approver_row.get("is_service"):
                wf = workflow_for_task(conn, task)
                if not wf:
                    raise HTTPException(403, "scheduled service runs cannot request interactive approvals")
                ev = {
                    **ev,
                    "stages": rewrite_stages_for_service_workflow(
                        ev["stages"], space, wf, require_human_stage=True
                    ),
                }
            policy_id = ev["matched_policies"][0]["policy_id"] if ev["matched_policies"] else None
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
            summary_doc = dict(body.summary)
            if stages_init and "stages" not in summary_doc:
                summary_doc["stages"] = stages_init
                summary_doc["matched_policies"] = [p["name"] for p in ev["matched_policies"]]
            expire_pending_approvals(conn, space_id=task["space_id"])
            policy_ttl = int(ev.get("ttl_minutes") or 4320)
            eff_ttl = min(policy_ttl, body.ttl_minutes) if body.ttl_minutes else policy_ttl
            expires_at = datetime.now(UTC) + timedelta(minutes=eff_ttl)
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
                    body.args_digest,
                    json.dumps(summary_doc),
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
                summary_doc=summary_doc,
            )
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
                card_summary = {k: v for k, v in summary_doc.items() if k != "body"}
                if row.get("stages"):
                    card_summary["stages"] = row["stages"]
                if row.get("expires_at"):
                    card_summary["expires_at"] = row["expires_at"].isoformat()
                card_body = json.dumps({"approval_id": row["approval_id"], "approver": approver, **card_summary})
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
        return row


    @router.get("/v1/approvals/{approval_id}")
    def get_approval(approval_id: str, viewer: str | None = None, _=AppCaller) -> dict:
        with db.tx() as conn:
            expire_pending_approvals(conn, approval_id=approval_id)
            row = conn.execute("select * from approval where approval_id = %s", (approval_id,)).fetchone()
            if not row:
                raise HTTPException(404, "unknown approval")
            if viewer:
                from .viewer_access import require_active_principal, viewer_may_read_approval

                p = require_active_principal(conn, viewer)
                if not viewer_may_read_approval(conn, row, viewer, person=p):
                    raise HTTPException(403, "only an authorized approver may inspect this approval draft")
            return row


    @router.get("/v1/approvals/{approval_id}/send-check")
    def send_check(approval_id: str, args_digest: str, _=ServiceCaller) -> dict:
        """The outbound relay asks this right before it sends."""
        with db.tx() as conn:
            allowed, reason = may_send(conn, approval_id, args_digest)
        return {"allowed": allowed, "reason": reason}

    DataOrCoreCaller = require_caller_roles("data:conclave-data", "core:conclave-core")

    @router.post("/v1/approvals/{approval_id}/delivery")
    def not_delivered(approval_id: str, body: DeliveryIn, _=DataOrCoreCaller) -> dict:
        """The outbound relay reports an approved email that did not go out, or may not have. Told once per email."""
        from .notify import notify

        why = body.reason.replace("\x00", "").strip()[:500]
        with db.tx() as conn:
            a = conn.execute(
                """select a.*, t.space_id, t.epoch, t.thread_root_id, s.kind as space_kind, s.name as space_name
                   from approval a join task t using (task_id) join space s using (space_id)
                   where a.approval_id = %s""",
                (approval_id,),
            ).fetchone()
            if not a:
                raise HTTPException(404, "unknown approval")
            if a["status"] != "approved" or not a["tool"].startswith("actions."):
                raise HTTPException(409, "nothing was sent for this approval")
            new = conn.execute(
                """insert into approval_delivery_report (outbox_id, approval_id, status, reason) values (%s, %s, %s, %s)
                   on conflict (outbox_id) do nothing returning outbox_id""",
                (body.outbox_id, approval_id, body.status, why),
            ).fetchone()
            if not new:
                return {"ok": True}
            text = {
                "failed": "The approved email was not sent.",
                "blocked": "The approved email was stopped before it was sent.",
                "unconfirmed": "The approved email may not have been sent. Check with the recipient before you send it again.",
            }[body.status]
            full = f"{text} {why}".strip()
            # Whoever sees the approval in the room sees this, and nobody else.
            card = conn.execute(
                """select epoch, label_ids, thread_root_id from message
                   where kind = 'approval' and task_id = %s and body->>'approval_id' = %s order by created_at desc limit 1""",
                (a["task_id"], approval_id),
            ).fetchone() or {
                "epoch": a["epoch"], "thread_root_id": a["thread_root_id"],
                "label_ids": _context_label_set(conn, _task(conn, a["task_id"])),
            }
            conn.execute(
                """insert into message (message_id, space_id, epoch, author, kind, body, label_ids, thread_root_id)
                   values (%s, %s, %s, 'system', 'event', %s, %s, %s)""",
                (new_id("msg"), a["space_id"], card["epoch"], json.dumps({"text": full, "approval_id": approval_id}),
                 card["label_ids"], card["thread_root_id"]),
            )  # fmt: skip
            hub.publish_space_event(
                a["space_id"], "message", epoch=card["epoch"], thread_root_id=card["thread_root_id"],
                vis_epoch=card["epoch"], vis_labels=card["label_ids"], conn=conn,
            )  # fmt: skip
            room = "" if a["space_kind"] == "personal" else f" ({a['space_name']})"
            notify(
                conn, [a["approver"]], kind="approval.not_delivered", severity="alert",
                title=text.partition(".")[0] + room, body=full, link=f"/spaces/{a['space_id']}", space_id=a["space_id"],
                epoch=card["epoch"], label_ids=card["label_ids"], dedupe_key=f"undelivered:{body.outbox_id}",
                source={"approval_id": approval_id},
            )  # fmt: skip
        return {"ok": True}

    @router.get("/v1/approvals")
    def list_approvals(principal_id: str, status: str = "pending", _=EdgeOrCoreCaller) -> list[dict]:
        with db.tx() as conn:
            from .viewer_access import require_active_principal

            require_active_principal(conn, principal_id)
            expire_wall_crossings(conn, principal_id=principal_id)
            expire_pending_approvals(conn)
            rows = conn.execute(
                """
                select a.*, t.space_id, t.status as task_status, s.name as space_name
                from approval a
                join task t using (task_id)
                join space s using (space_id)
                where a.status = %s and (%s <> 'pending' or t.status = 'running')
                order by a.created_at
                """,
                (status, status),
            ).fetchall()
            if status != "pending":
                from .viewer_access import viewer_may_read_approval

                return [
                    r
                    for r in rows
                    if (
                        r["approver"] == principal_id
                        or any(
                            isinstance(st, dict) and st.get("decided_by") == principal_id
                            for st in (r.get("stages") or [])
                        )
                    )
                    and viewer_may_read_approval(conn, r, principal_id)
                ]
            from .viewer_access import viewer_may_read_approval

            eligible: list[dict] = []
            for r in rows:
                ok, _ = can_decide_approval_stage(conn, r, principal_id)
                if ok and viewer_may_read_approval(conn, r, principal_id):
                    eligible.append(r)
            return eligible

    @router.post("/v1/approvals/{approval_id}/decide")
    def decide(approval_id: str, body: DecisionIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            prev = conn.execute(
                "select status, current_stage from approval where approval_id = %s", (approval_id,)
            ).fetchone()
            updated = _decide_approval_in_tx(
                conn, approval_id, body.principal_id, body.allow, reason=body.reason
            )
            # M3: Only emit approval_update bridge cards when status/stage actually transitioned!
            if not prev or prev["status"] != updated["status"] or prev["current_stage"] != updated.get("current_stage"):
                task = _task(conn, updated["task_id"])
                space = _space(conn, task["space_id"], for_update=False)
                publish_approval_to_bridges(
                    conn, space=space, epoch=task["epoch"], approval=updated, is_update=True
                )
        return updated


    @router.get("/v1/inbox")
    def inbox(principal_id: str, _=EdgeOrCoreCaller) -> dict:
        """Cross-space inbox: pending approvals (including multi-stage & peer 4-eyes), recently finished tasks, and mentions."""
        with db.tx() as conn:
            from .viewer_access import require_active_principal

            person = require_active_principal(conn, principal_id)
            expire_wall_crossings(conn, principal_id=principal_id)
            expire_pending_approvals(conn)
            mine = viewer_permitted(conn, principal_id)
            # Only approvals this person can decide now, so a limit never hides theirs behind other people's.
            div_admin_scopes = sorted(permission_scopes(conn, principal_id, "approvals.division"))
            pending = conn.execute(
                """
                select a.approval_id, a.task_id, a.approver, a.tool, a.summary, a.status, a.stages, a.current_stage,
                       a.expires_at, a.decision_reason, a.created_at, t.space_id, s.name as space_name, s.kind as space_kind
                from approval a
                join task t using (task_id)
                join space s using (space_id)
                cross join lateral (
                  select coalesce(a.stages -> a.current_stage ->> 'role', 'requester') as role,
                         coalesce(nullif(a.stages -> a.current_stage ->> 'division_id', ''), '*') as division_id
                ) st
                where a.status = 'pending' and t.status = 'running'
                  and case when a.approver = %(me)s then st.role = 'requester'
                           when st.role in ('peer', 'space_member') then exists (
                             select 1 from space_member sm where sm.space_id = t.space_id and sm.principal_id = %(me)s)
                           when st.role = 'compliance' then %(compliance)s
                           when st.role = 'division_admin' then st.division_id = any(%(divisions)s) or '*' = any(%(divisions)s)
                           else false end
                order by (a.approver = %(me)s) desc, a.created_at desc
                limit 200
                """,
                {
                    "me": principal_id,
                    "compliance": can(conn, principal_id, "approvals.compliance"),
                    "divisions": div_admin_scopes,
                },
            ).fetchall()
            approvals = [a for a in pending if can_decide_approval_stage(conn, a, principal_id)[0]][:20]
            readable_lids = sorted(mine)
            finished_rows = conn.execute(
                """
                select m.message_id, m.space_id, s.name as space_name, s.kind as space_kind,
                       m.author, m.body, m.label_ids, m.task_id, m.created_at, m.epoch, sm.joined_epoch
                from message m
                join space s using (space_id)
                join space_member sm on sm.space_id = m.space_id and sm.principal_id = %s
                where m.kind = 'agent' and (s.kind <> 'private' or m.epoch >= sm.joined_epoch)
                  and m.label_ids <@ %s::int[]
                  and (m.thread_root_id is null or exists (
                    select 1 from message r
                    where r.message_id = m.thread_root_id and r.space_id = m.space_id and r.thread_root_id is null
                      and (s.kind <> 'private' or r.epoch >= sm.joined_epoch)
                      and r.label_ids <@ %s::int[]
                  ))
                order by m.created_at desc limit 10
                """,
                (principal_id, readable_lids, readable_lids),
            ).fetchall()
            finished = [
                {
                    "message_id": r["message_id"],
                    "space_id": r["space_id"],
                    "space_name": r["space_name"],
                    "space_kind": r["space_kind"],
                    "author": r["author"],
                    "task_id": r["task_id"],
                    "text": (r["body"].get("text") or "")[:180],
                    "note": r["body"].get("note"),
                    "created_at": r["created_at"],
                }
                for r in finished_rows
            ]
            mention_pattern = _mention_regex(principal_id, person.get("display_name"))
            mention_rows = conn.execute(
                """
                select m.message_id, m.space_id, s.name as space_name, s.kind as space_kind,
                       m.author, p.display_name as author_name, m.body, m.label_ids, m.created_at
                from message m
                join space s using (space_id)
                join space_member sm on sm.space_id = m.space_id and sm.principal_id = %s
                left join principal p on p.principal_id = m.author
                where m.kind = 'chat' and m.author <> %s
                  and (s.kind <> 'private' or m.epoch >= sm.joined_epoch)
                  and m.body->>'text' ~* %s
                  and m.label_ids <@ %s::int[]
                  and (m.thread_root_id is null or exists (
                    select 1 from message r
                    where r.message_id = m.thread_root_id and r.space_id = m.space_id and r.thread_root_id is null
                      and (s.kind <> 'private' or r.epoch >= sm.joined_epoch)
                      and r.label_ids <@ %s::int[]
                  ))
                order by m.created_at desc limit 10
                """,
                (principal_id, principal_id, mention_pattern, readable_lids, readable_lids),
            ).fetchall()
            mentions = [
                {
                    "message_id": r["message_id"],
                    "space_id": r["space_id"],
                    "space_name": r["space_name"],
                    "space_kind": r["space_kind"],
                    "author": r["author"],
                    "author_name": r["author_name"] or r["author"],
                    "text": (r["body"].get("text") or "")[:200],
                    "created_at": r["created_at"],
                }
                for r in mention_rows
            ]
            # Material-change escalations from scheduled & manual desk playbooks (strictly filtered by membership, epoch & labels).
            alert_rows = conn.execute(
                """
                select r.run_id, r.previous_run_id, r.playbook_id, r.playbook_slug, p.name as playbook_name,
                       r.space_id, s.name as space_name, r.task_id, r.trigger_kind,
                       r.delivered_message_id, r.diff_summary, r.completed_at,
                       m.label_ids as label_ids, m.body->>'text' as text
                from playbook_run r
                join playbook p on p.playbook_id = r.playbook_id
                join space s on s.space_id = r.space_id
                join space_member sm on sm.space_id = r.space_id and sm.principal_id = %s
                join message m on m.message_id = r.delivered_message_id
                where r.status = 'done'
                  and r.material_change = true
                  and r.completed_at >= now() - interval '72 hours'
                  and (s.kind <> 'private' or m.epoch >= sm.joined_epoch)
                  and m.label_ids <@ %s::int[]
                order by r.completed_at desc
                limit 10
                """,
                (principal_id, readable_lids),
            ).fetchall()
            alerts = [
                {
                    "run_id": r["run_id"],
                    "previous_run_id": r["previous_run_id"],
                    "playbook_id": r["playbook_id"],
                    "playbook_slug": r["playbook_slug"],
                    "playbook_name": r["playbook_name"],
                    "space_id": r["space_id"],
                    "space_name": r["space_name"],
                    "task_id": r["task_id"],
                    "trigger_kind": r["trigger_kind"],
                    "message_id": r["delivered_message_id"],
                    "diff": r["diff_summary"],
                    "text": (r["text"] or "")[:220],
                    "completed_at": r["completed_at"],
                }
                for r in alert_rows
            ]
            # Pending feature change requests this person can decide right now (fast-path when empty).
            pending_freq_rows = conn.execute(
                """
                select r.*, p.display_name as requested_by_name
                from feature_change_request r
                left join principal p on p.principal_id = r.requested_by
                where r.status = 'pending'
                order by r.created_at desc
                limit 100
                """
            ).fetchall()
            feature_requests = []
            if pending_freq_rows:
                ff_map = {f["feature_key"]: f for f in conn.execute("select * from feature_flag").fetchall()}
                for fr in pending_freq_rows:
                    flag = ff_map.get(fr["feature_key"])
                    if flag and can_decide_feature_stage(conn, fr, flag, principal_id)[0]:
                        feature_requests.append(
                            {
                                **fr,
                                "feature_name": flag["display_name"],
                                "feature_category": flag["category"],
                                "can_decide": True,
                            }
                        )
            # Pending calculator promotion requests this person can decide right now (metadata only — never fetch snapshots).
            from .calculator_library import can_decide_promotion_stage
            from .calculator_library_api import _scope_label
            from .features import is_feature_enabled

            calculator_promotions = []
            if is_feature_enabled(conn, "calculators", principal_id):
                pending_cpr_rows = conn.execute(
                    """
                    select r.request_id, r.request_kind, r.source_calc_id, r.source_version,
                           r.target_scope, r.target_space_id, r.target_group_id, r.target_division_id,
                           r.target_slug, r.target_calc_id, r.desired_agent_discoverable,
                           r.title, r.description, r.when_to_use, r.category, r.tags,
                           r.document_sha256, r.test_results, r.rationale, r.requested_by,
                           r.workflow_id, r.stages, r.current_stage, r.allow_self_approve,
                           r.reminder_hours, r.ttl_hours, r.status, r.decision_reason,
                           r.applied_calc_id, r.applied_version, r.applied_at,
                           r.created_at, r.updated_at, p.display_name as requested_by_name
                    from calculator_promotion_request r
                    left join principal p on p.principal_id = r.requested_by
                    where r.status = 'pending'
                    order by r.created_at desc
                    limit 100
                    """
                ).fetchall()
                for cr in pending_cpr_rows:
                    crd = dict(cr)
                    if can_decide_promotion_stage(conn, crd, principal_id)[0]:
                        calculator_promotions.append(
                            {
                                **crd,
                                "target_scope_label": _scope_label(conn, crd),
                                "can_decide": True,
                            }
                        )
        return {
            "approvals": approvals,
            "feature_requests": feature_requests[:20],
            "calculator_promotions": calculator_promotions[:20],
            "alerts": alerts,
            "finished": finished,
            "mentions": mentions,
        }

    return router
