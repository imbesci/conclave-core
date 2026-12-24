"""How well each model's answers hold up, for platform admins. Totals only, and nothing about any room or person."""

from __future__ import annotations

MIN_PEOPLE = 3  # a group with fewer people asking could show what one of them was doing
MIN_ANSWERS = 5
FEW_ANSWERS = 20  # shown, but called out as a small sample
FEW_CLAIMS = 50
PERIODS = (7, 30, 90, 365)  # fixed, so nobody can subtract two nearly equal periods to single out one answer


def model_quality(conn, days: int) -> dict:
    """Per model and role over the last ``days``. The model is the one that did most of the work, from the run's own
    usage, not the one that was asked for."""
    rows = conn.execute(
        """
        with answer as (
          select t.task_id, t.agent_role as role, t.requested_by, m.message_id,
                 coalesce((select key from jsonb_each(case when jsonb_typeof(t.usage->'models') = 'object'
                                                           then t.usage->'models' else '{}'::jsonb end)
                           order by coalesce((value->>'total_tokens')::numeric, 0) desc, key limit 1), '') as model,
                 (t.usage->>'total_tokens')::numeric as tokens, (t.usage->>'latency_ms')::numeric as ms
          from task t join message m on m.task_id = t.task_id and m.kind = 'agent' and m.space_id = t.space_id
          where t.purpose = 'chat' and t.parent_task_id is null and t.status = 'done'
            and t.created_at >= now() - make_interval(days => %s)
        ), scored as (
          select a.*, c.claims_total, c.claims_passed, c.claims_by_agent, c.check_id is not null and c.claims_total > 0 as checked,
                 (select count(*) from citation_report r where r.message_id = a.message_id) as reports,
                 (select count(*) from desk_approval d where d.subject_kind = 'message' and d.subject_id = a.message_id
                    and d.withdrawn_at is null) as approvals
          from answer a
          left join content_check c on c.subject_kind = 'message' and c.subject_id = a.message_id and c.current and c.status = 'done'
        )
        select model, role, count(*)::int as answers, (count(*) filter (where checked))::int as checked,
               coalesce(sum(claims_total) filter (where checked), 0)::int as claims,
               coalesce(sum(claims_passed) filter (where checked), 0)::int as claims_supported,
               coalesce(sum(claims_by_agent) filter (where checked), 0)::int as claims_by_agent,
               sum(reports)::int as bad_citations, (count(*) filter (where approvals > 0))::int as desk_approved,
               round(avg(tokens))::bigint as avg_tokens, round(avg(ms))::bigint as avg_ms
        from scored group by model, role
        having count(*) >= %s and count(distinct requested_by) >= %s
        order by count(*) filter (where checked) desc, count(*) desc, model, role limit 200
        """,
        (days, MIN_ANSWERS, MIN_PEOPLE),
    ).fetchall()
    for r in rows:
        r["small_sample"] = r["checked"] < FEW_ANSWERS or r["claims"] < FEW_CLAIMS
    return {"days": days, "min_people": MIN_PEOPLE, "min_answers": MIN_ANSWERS, "rows": rows}
