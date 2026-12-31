from __future__ import annotations

import json
from typing import Any

from session_svc.access.viewer_access.threads import effective_thread_visibility
from session_svc.automation.jobs import periodic
from session_svc.automation.scheduler.run_diff import finalize_playbook_run
from session_svc.automation.workflows.runs import finalize_workflow_run
from session_svc.config.platform_settings import latest_platform_config
from session_svc.live.drafts import utc_iso
from session_svc.live.hub.live_hub import hub
from session_svc.spaces.membership.barriers import log
from session_svc.spaces.membership.child_tasks import _close_children
from session_svc.spaces.membership.task_context import _context_label_set


def end_run(conn, task_id: str, status: str, usage: dict[str, Any] | None = None) -> None:
    """End a task and everything it started, and close the approvals they were waiting for.

    Only the end of the whole run tells the open pages and closes its playbook or workflow run. A subagent that ends
    leaves its lead at work, whose live answer must go on.
    """
    conn.execute("select 1 from task where task_id = %s for update", (task_id,))
    tree_rows = conn.execute(
        """
        with recursive tree as (
          select task_id, root_task_id, space_id, epoch, thread_root_id from task where task_id = %s
          union all select t.task_id, t.root_task_id, t.space_id, t.epoch, t.thread_root_id from task t join tree on t.parent_task_id = tree.task_id
        )
        select task_id, root_task_id, space_id, epoch, thread_root_id from tree order by task_id
        """,
        (task_id,),
    ).fetchall()
    tree_ids = [r["task_id"] for r in tree_rows]
    if tree_ids:
        conn.execute(
            "update task set status = %s, ended_at = now() where task_id = any(%s) and status = 'running'",
            (status, tree_ids),
        )
        if usage:
            conn.execute(
                "update task set usage = %s::jsonb where task_id = %s",
                (json.dumps(usage, default=str), task_id),
            )
        is_root = any(r["task_id"] == task_id and r["root_task_id"] == task_id for r in tree_rows)
        withdrawn = [t for t in tree_ids if not is_root or t != task_id or status in ("cancelled", "failed")]
        if withdrawn:
            conn.execute(
                "update approval set status = 'cancelled', decided_at = now() where task_id = any(%s) and status = 'pending'",
                (withdrawn,),
            )
        ended = next(r for r in tree_rows if r["task_id"] == task_id)
        sp_row = conn.execute(
            "select space_id, kind from space where space_id = %s", (ended["space_id"],)
        ).fetchone()
        eff_epoch, eff_labels, tr_id = (
            effective_thread_visibility(conn, sp_row, epoch=int(ended["epoch"]), task=ended)
            if sp_row
            else (int(ended["epoch"]), [], ended.get("thread_root_id"))
        )
        if not is_root:
            vis_labels = sorted({*eff_labels, *_context_label_set(conn, ended)})
            ended_at = conn.execute("select ended_at from task where task_id = %s", (task_id,)).fetchone()[
                "ended_at"
            ]
            hub.update_subagent_status(
                ended["space_id"],
                ended["root_task_id"],
                task_id,
                status,
                ended_at=utc_iso(ended_at),
                epoch=int(ended["epoch"]),
                thread_root_id=tr_id,
                vis_epoch=eff_epoch,
                vis_labels=vis_labels,
                conn=conn,
            )
            return
        hub.clear_task(
            ended["space_id"],
            ended["root_task_id"],
            int(ended["epoch"]),
            terminal=True,
            thread_root_id=tr_id,
            vis_epoch=eff_epoch,
            vis_labels=eff_labels,
            conn=conn,
        )
        hub.publish_space_event(
            ended["space_id"],
            "status",
            epoch=eff_epoch,
            task_id=ended["root_task_id"],
            thread_root_id=tr_id,
            vis_epoch=eff_epoch,
            vis_labels=eff_labels,
            conn=conn,
        )
        if status in ("cancelled", "failed"):
            finalize_playbook_run(conn, task_id, status=status)
            finalize_workflow_run(conn, task_id, status=status)
            if sp_row and sp_row["kind"] == "personal":
                unlocked = conn.execute(
                    """select 1 from space
                       where space_id = %s and not title_customized and title_source = 'pending'
                       for update skip locked""",
                    (ended["space_id"],),
                ).fetchone()
                if unlocked:
                    conn.execute(
                        "update space set title_source = 'default' where space_id = %s",
                        (ended["space_id"],),
                    )


LOST_MARGIN_SECONDS = 3600


LOST_CHAT_SECONDS = 24 * 3600


UNSTARTED_SECONDS = 600


_SHOULD_HAVE_WORKFLOW = """t.status = 'running' and t.parent_task_id is null
    and t.created_at < now() - make_interval(secs => %(age)s)
    and not exists (select 1 from agent_launch l where l.task_id = t.task_id and l.status = 'claimed')"""


def _end_lost(conn, task_id: str) -> None:
    log.error("run %s never reported back; ending it", task_id)
    end_run(conn, task_id, "failed")
    conn.execute(
        "update task set result = %s where task_id = %s and result is null",
        (json.dumps({"error": "the run stopped responding"}), task_id),
    )


@periodic("lost-runs", seconds=60)
def end_lost_runs(conn) -> int:
    """End runs that can't still be working, so they stop using up the firm's and the rooms' limits. The feature that
    asked hears of it like any other failed run. A chat run may wait for an approval or an answer for days, so it is left
    alone while one is open and until a day after the last thing it did. Subagents whose run is already over go too."""
    limit = int(latest_platform_config(conn)["max_task_runtime_seconds"]) * 2 + LOST_MARGIN_SECONDS
    lost = conn.execute(
        """select t.task_id from task t
           where t.status = 'running' and t.parent_task_id is null
             and case when t.purpose not in ('chat', 'workflow') then t.created_at < now() - make_interval(secs => %(limit)s)
                 else t.created_at < now() - make_interval(secs => %(chat)s)
                   and not exists (select 1 from task c join approval a using (task_id)
                                   where c.root_task_id = t.task_id
                                     and ((a.status = 'pending' and coalesce(a.expires_at, now()) >= now() - make_interval(secs => %(chat)s))
                                          or a.decided_at > now() - make_interval(secs => %(chat)s)))
                   and not exists (select 1 from agent_question q where q.task_id = t.task_id
                                   and (q.status = 'pending' or q.settled_at > now() - make_interval(secs => %(chat)s)))
                   and not exists (select 1 from task c where c.root_task_id = t.task_id
                                   and greatest(c.created_at, c.ended_at) > now() - make_interval(secs => %(chat)s))
                 end
           order by t.created_at limit 50""",
        {"limit": limit, "chat": LOST_CHAT_SECONDS},
    ).fetchall()
    for r in lost:
        _end_lost(conn, r["task_id"])
    left_running = conn.execute(
        """select distinct c.root_task_id from task c join task r on r.task_id = c.root_task_id
           where c.parent_task_id is not null and c.status = 'running' and r.status <> 'running'
           order by c.root_task_id limit 200"""
    ).fetchall()
    left_pending = conn.execute(
        """select distinct c.root_task_id from approval a join task c on c.task_id = a.task_id
             join task r on r.task_id = c.root_task_id
           where a.status = 'pending' and c.parent_task_id is not null and r.status <> 'running'
           order by c.root_task_id limit 200"""
    ).fetchall()
    for root_task_id in sorted({r["root_task_id"] for r in [*left_running, *left_pending]}):
        _close_children(conn, root_task_id)
    return len(lost)
