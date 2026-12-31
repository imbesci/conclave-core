from __future__ import annotations

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter

from session_svc.access.permissions import can, permission_scopes
from session_svc.approvals.deciding import _mention_regex
from session_svc.approvals.policy_matching import expire_pending_approvals
from session_svc.approvals.stages import can_decide_approval_stage
from session_svc.features.validation import can_decide_feature_stage
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings


def add_inbox_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/inbox")
    def inbox(principal_id: str, _=EdgeOrCoreCaller) -> dict:
        """Cross-space inbox: pending approvals (including multi-stage & peer 4-eyes), open questions, alerts, and mentions."""
        with db.tx() as conn:
            from session_svc.access.viewer_access.rooms import require_active_principal

            person = require_active_principal(conn, principal_id)
            expire_wall_crossings(conn, principal_id=principal_id)
            expire_pending_approvals(conn)
            mine = viewer_permitted(conn, principal_id)
            div_admin_scopes = sorted(permission_scopes(conn, principal_id, "approvals.division"))
            pending = conn.execute(
                """
                select a.approval_id, a.task_id, a.approver, a.tool, a.summary, a.status, a.stages, a.current_stage,
                       a.expires_at, a.decision_reason, a.created_at, t.space_id, s.kind as space_kind,
                       -- Somebody who decides from outside the room isn't told which room it is.
                       case when sm.principal_id is not null then s.name end as space_name
                from approval a
                join task t using (task_id)
                join space s using (space_id)
                left join space_member sm on sm.space_id = t.space_id and sm.principal_id = %(me)s
                cross join lateral (
                  select coalesce(a.stages -> a.current_stage ->> 'role', 'requester') as role,
                         a.stages -> a.current_stage ->> 'role_id' as role_id,
                         coalesce(nullif(a.stages -> a.current_stage ->> 'division_id', ''), '*') as division_id
                ) st
                where a.status = 'pending' and t.status = 'running'
                  and case when a.approver = %(me)s then st.role = 'requester'
                           when st.role in ('peer', 'space_member') then exists (
                             select 1 from space_member sm where sm.space_id = t.space_id and sm.principal_id = %(me)s)
                           when st.role = 'compliance' then %(compliance)s
                           when st.role = 'division_admin' then st.division_id = any(%(divisions)s) or '*' = any(%(divisions)s)
                           when st.role = 'access_role' then exists (
                             select 1 from role_holder h where h.principal_id = %(me)s and h.role_id = st.role_id
                               and h.scope_id in ('*', st.division_id))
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
            from session_svc.questions.reading import open_questions_for

            questions = open_questions_for(conn, principal_id, set(mine))
            finished: list[dict] = []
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
                  and (m.body->>'text') like '%%@%%'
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
            from session_svc.features.evaluation import evaluate_features

            eff_features = evaluate_features(conn, principal_id)
            alert_rows = (
                conn.execute(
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
                if eff_features.get("playbooks", True)
                else []
            )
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
            from session_svc.calculators.library.promotion_stages import can_decide_promotion_stage
            from session_svc.calculators.library.serializing.scope_labels import _scope_label

            calculator_promotions = []
            if eff_features.get("calculators", True):
                pending_cpr_rows = conn.execute(
                    """
                    select r.request_id, r.request_kind, r.source_calc_id, r.source_version,
                           r.target_scope, r.target_space_id, r.target_group_id, r.target_division_id,
                           r.target_slug, r.target_calc_id, r.desired_agent_discoverable,
                           coalesce(r.desired_required_for, (select c.required_for from calculator_def c
                             where c.calc_id = r.target_calc_id and r.desired_agent_discoverable), '{}') as desired_required_for,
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
            from session_svc.pages.versions import pending_for as page_shares_for

            page_shares = page_shares_for(conn, principal_id)
            from session_svc.widgets.sharing.shares import pending_for as widget_shares_for

            widget_shares = widget_shares_for(conn, principal_id)
            from session_svc.memory.change_stages import can_decide_memory_change_stage
            from session_svc.memory.memory_rules import REPETITION_GRADUATION_SESSIONS
            from session_svc.memory.sharing_barriers import share_barriers_compatible

            memory_change_requests = []
            memory_shares_pending = []
            memory_graduation_ready = []
            if eff_features.get("memory", True):
                mem_managed_scopes = permission_scopes(conn, principal_id, "memory.manage")
                has_global_mem_manage = "*" in mem_managed_scopes
                pending_mcr_rows = conn.execute(
                    """
                    select r.*, coalesce(p.display_name, r.requested_by) as requested_by_name,
                           d.display_name as target_division_name, s.name as target_space_name
                    from memory_change_request r
                    left join principal p on p.principal_id = r.requested_by
                    left join division d on d.division_id = r.target_division_id
                    left join space s on s.space_id = r.target_space_id
                    where r.status = 'pending'
                      and (
                        (r.request_kind = 'remove_active' and r.requested_by = %s)
                        or (r.target_space_id is not null and exists (
                              select 1 from space_member sm
                              where sm.space_id = r.target_space_id and sm.principal_id = %s
                           ))
                        or (r.target_division_id is not null and (%s or r.target_division_id = any(%s)))
                      )
                    order by r.created_at desc
                    limit 100
                    """,
                    (principal_id, principal_id, has_global_mem_manage, sorted(mem_managed_scopes)),
                ).fetchall()
                for mr in pending_mcr_rows:
                    mrd = dict(mr)
                    if can_decide_memory_change_stage(conn, mrd, principal_id)[0]:
                        memory_change_requests.append({**mrd, "can_decide": True})

                mine_for_shares = set(viewer_permitted(conn, principal_id))
                memory_shares_pending = [
                    {k: v for k, v in dict(r).items() if k != "label_ids"}
                    for r in conn.execute(
                        """
                        select sh.*, m.title, m.body, m.kind, m.authority, m.version, m.body_sha256, m.label_ids,
                               coalesce(p.display_name, sh.owner_id) as owner_name,
                               (sh.status = 'accepted' and sh.accepted_version is not null and m.version > sh.accepted_version) as needs_reacceptance
                        from memory_share sh
                        join memory m on m.memory_id = sh.memory_id
                        join principal p on p.principal_id = sh.owner_id
                        where sh.recipient_id = %s
                          and p.active
                          and not p.is_service
                          and m.status = 'active'
                          and (
                            sh.status = 'offered'
                            or (sh.status = 'accepted' and sh.accepted_version is not null and m.version > sh.accepted_version)
                          )
                        order by sh.updated_at desc
                        limit 20
                        """,
                        (principal_id,),
                    ).fetchall()
                    if label_set_readable(r["label_ids"] or [], mine_for_shares)
                    and share_barriers_compatible(conn, r["owner_id"], principal_id)
                ]

                memory_graduation_ready = [
                    dict(r)
                    for r in conn.execute(
                        """
                        select m.memory_id, m.title, m.body, m.kind, m.subject_key, m.untrusted, m.updated_at,
                               count(distinct e.space_id)::int as distinct_sessions
                        from memory m
                        join memory_evidence e on e.memory_id = m.memory_id and e.space_id is not null
                        where m.scope = 'personal' and m.owner_id = %s and m.status = 'candidate'
                        group by m.memory_id
                        having count(distinct e.space_id) >= %s
                        order by m.updated_at desc
                        limit 15
                        """,
                        (principal_id, REPETITION_GRADUATION_SESSIONS),
                    ).fetchall()
                ]
        return {
            "approvals": approvals,
            "questions": questions,
            "feature_requests": feature_requests[:20],
            "calculator_promotions": calculator_promotions[:20],
            "page_shares": page_shares[:20],
            "widget_shares": widget_shares[:20],
            "memory_change_requests": memory_change_requests[:20],
            "memory_shares_pending": memory_shares_pending[:20],
            "memory_graduation_ready": memory_graduation_ready[:15],
            "alerts": alerts,
            "finished": finished,
            "mentions": mentions,
        }
