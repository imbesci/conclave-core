from __future__ import annotations


def act_as(conn, principal_id: str) -> None:
    """Name who does this in the audit log. One that already says how they did it, such as through an agent, stays."""
    conn.execute(
        """select set_config('conclave.actor', %s, true)
           where not starts_with(coalesce(current_setting('conclave.actor', true), ''), %s)""",
        (principal_id, f"{principal_id} ("),
    )


def rooms_behind(conn, *, runs: list[str] = (), things: list[str] = ()) -> list[str]:
    """The rooms that what these runs (by root task) have read, or what these messages, files, notes and drafts were made
    from, came out of. However many runs ago: an answer comes from what its run read, which may be another answer."""
    return [
        r["space_id"]
        for r in conn.execute(
            """with recursive n (kind, id) as (
                 select 'run', unnest(%s::text[]) union select 'thing', unnest(%s::text[])
                 union
                 select x.kind, x.id from n cross join lateral (
                   select 'thing', object_ref from read_log
                   where n.kind = 'run' and root_task_id = n.id and object_ref ~ '^(msg|art|mem|skl)_'
                   union all
                   select 'thing', r.workflow_id from task w join workflow_run r on r.run_id = w.purpose_ref
                   where n.kind = 'run' and w.task_id = n.id and w.purpose = 'workflow'
                   union all
                   select 'thing', a.copied_from_artifact_id from artifact a
                   where n.kind = 'thing' and a.artifact_id = n.id and a.copied_from_artifact_id is not null
                   union all
                   select 'run', t.root_task_id from task t where n.kind = 'thing' and t.task_id in (
                     select task_id from message where message_id = n.id
                     union all
                     select v.task_id from artifact a join artifact v on v.series_id = a.series_id and v.version <= a.version
                     where a.artifact_id = n.id
                     union all
                     select task_id from memory where memory_id = n.id
                     union all
                     select task_id from memory_evidence where memory_id = n.id and task_id is not null
                     union all
                     select task_id from agent_made where object_id = n.id)
                 ) x (kind, id)
               )
               select space_id from space where space_id in (
                 select t.space_id from n join task t on t.task_id = n.id where n.kind = 'run'
                 union
                 select l.evidence ->> 'from_space' from n join read_log l on l.root_task_id = n.id
                 where n.kind = 'run' and l.evidence ? 'from_space'
                 union
                 select e.space_id from n join memory_evidence e on e.memory_id = n.id
                 where n.kind = 'thing' and e.space_id is not null
                 union
                 select a.copied_from_space_id from n join artifact a on a.artifact_id = n.id
                 where n.kind = 'thing' and a.copied_from_space_id is not null
                 union
                 select v.origin from n join message m on m.message_id = n.id cross join lateral (values
                   (m.body ->> 'shared_from_space_id'), (m.body ->> 'forked_from_space_id'), (m.body ->> 'origin_space_id')) v (origin)
                 where n.kind = 'thing')
               order by space_id""",
            (list(runs), list(things)),
        ).fetchall()
    ]


def made_for_whom(conn, kind: str, ids: list[str]) -> dict[str, str]:
    """The name of the person an agent made each of these for. What people made themselves is left out."""
    return {
        r["object_id"]: r["display_name"]
        for r in conn.execute(
            """select m.object_id, p.display_name from agent_made m join principal p on p.principal_id = m.made_for
               where m.object_id = any(%s) and m.object_kind = %s""",
            (ids, kind),
        ).fetchall()
    }
