from __future__ import annotations

import json
import logging
import os
from contextlib import nullcontext
from typing import Any

from conclave_db import Database, set_tx_trace_context
from conclave_labels import Label, label_set_readable
from conclave_policy import intern_label
from conclave_telemetry import current_trace_headers, current_trace_id, log_event, with_extracted_context
from fastapi import APIRouter, HTTPException

from session_svc.spaces.epochs import epoch_info
from session_svc.tasks.launches.failures import _fail_launch
from session_svc.tasks.launches.outcomes import _CLAIM_LOCK_KEY, RECLAIM_SECONDS, AgentsCaller
from session_svc.tasks.launches.schemas import ClaimIn, _RoomBusy

log = logging.getLogger("conclave.launches")


def add_claiming_routes(router: APIRouter, db: Database, create_task) -> None:
    @router.post("/v1/launches/claim")
    def claim(body: ClaimIn, _=AgentsCaller) -> list[dict]:
        """Hand queued runs to the agents service, creating each task now so it gets the space's current access."""
        out: list[dict] = []
        with db.tx() as conn:
            conn.execute("select pg_advisory_xact_lock(%s)", (_CLAIM_LOCK_KEY,))
            ceiling = int(os.environ.get("CONCLAVE_BACKGROUND_MAX_RUNS", "12"))
            running = conn.execute(
                """select count(*)::int as n from task t
                   where t.purpose <> 'chat' and t.parent_task_id is null and t.status = 'running'
                     and not exists (
                       select 1 from approval a where a.task_id = t.task_id and a.status = 'pending'
                     )"""
            ).fetchone()["n"]
            stale = conn.execute(
                """select l.* from agent_launch l join task t using (task_id)
                   where l.status = 'claimed' and t.status = 'running'
                     and l.claimed_at < now() - make_interval(secs => %s)
                   order by l.claimed_at limit %s for update of l for share of t skip locked""",
                (RECLAIM_SECONDS, body.limit),
            ).fetchall()
            for row in stale:
                conn.execute(
                    "update agent_launch set claimed_at = now() where launch_id = %s", (row["launch_id"],)
                )
                out.append(_run_spec(row, row["task_id"]))
            room = min(body.limit - len(out), ceiling - running) if body.queued else 0
            busy: set[str] = set()
            while room > 0:
                rows = conn.execute(
                    """
                    with active as (
                      select g.group_key, count(*)::int as n
                      from agent_launch g join task t using (task_id)
                      where g.status in ('claimed', 'started') and t.status = 'running'
                      group by g.group_key
                    ),
                    candidates as (
                      select l.launch_id, l.group_limit, l.created_at,
                             coalesce(a.n, 0) + row_number() over (
                               partition by l.group_key order by l.created_at, l.launch_id
                             ) as ord
                      from agent_launch l
                      left join active a on a.group_key = l.group_key
                      where l.status = 'queued' and l.not_before <= now()
                        and not (l.purpose = 'workflow' and l.space_id = any(%s))
                        and coalesce(a.n, 0) < l.group_limit
                    )
                    select l.*
                    from candidates c
                    join agent_launch l using (launch_id)
                    join space s on s.space_id = l.space_id
                    where c.ord <= c.group_limit
                    order by c.ord, c.created_at, l.launch_id
                    for update of l skip locked
                    for no key update of s skip locked
                    limit %s
                    """,
                    (list(busy), room),
                ).fetchall()
                if not rows:
                    break
                again = False
                for row in rows:
                    spec = row["spec"]
                    parent_carrier = {"traceparent": row["traceparent"]} if row.get("traceparent") else {}
                    try:
                        with (
                            with_extracted_context(parent_carrier) if parent_carrier else nullcontext(),
                            conn.transaction(),
                        ):
                            if parent_carrier:
                                set_tx_trace_context(
                                    conn,
                                    trace_id=row.get("trace_id"),
                                    traceparent=row.get("traceparent"),
                                )
                            if row["purpose"] == "workflow":
                                wfr = conn.execute(
                                    """select r.run_id, w.enabled, w.space_id
                                       from workflow_run r join workflow_agent w using (workflow_id)
                                       where r.run_id = %s and r.status = 'queued'""",
                                    (row["purpose_ref"],),
                                ).fetchone()
                                if not wfr or not wfr["enabled"]:
                                    raise HTTPException(409, "workflow was deleted or paused before start")
                                space_active = conn.execute(
                                    """select count(*)::int as n from task t
                                       where t.space_id = %s and t.purpose = 'workflow' and t.status = 'running'
                                         and t.parent_task_id is null
                                         and not exists (
                                           select 1 from approval a where a.task_id = t.task_id and a.status = 'pending'
                                         )""",
                                    (row["space_id"],),
                                ).fetchone()["n"]
                                if space_active >= 3:
                                    raise _RoomBusy
                            task = create_task(
                                conn,
                                agent_role=row["role"],
                                space_id=row["space_id"],
                                requested_by=row["requested_by"],
                                allowed_tools=spec.get("allowed_tools"),
                                source_artifact_ids=spec.get("source_artifact_ids"),
                                allow_service_requester=True,
                                purpose=row["purpose"],
                                purpose_ref=row["purpose_ref"],
                                result_schema=row["result_schema"],
                                prompt=row["prompt"] if row["purpose"] in ("workflow", "chat") else None,
                            )
                            if row["purpose"] == "workflow":
                                ev_lids = [int(x) for x in (spec.get("event_label_ids") or [])]
                                ep_row = epoch_info(conn, task["space_id"], int(task["epoch"]))
                                if ev_lids and (
                                    not ep_row
                                    or not label_set_readable(ev_lids, set(ep_row["permitted_label_ids"]))
                                ):
                                    raise HTTPException(
                                        403, "triggering event labels exceed target space epoch"
                                    )
                                if spec.get("untrusted") or ev_lids:
                                    taint_lids = ev_lids or [int(intern_label(conn, Label()))]
                                    for idx, lid in enumerate(sorted(set(taint_lids))):
                                        conn.execute(
                                            """insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
                                               values (%s, %s, %s, 'event_bus', %s, %s)""",
                                            (
                                                task["task_id"],
                                                task["root_task_id"],
                                                lid,
                                                row["purpose_ref"] or row["launch_id"],
                                                json.dumps(
                                                    {
                                                        "kind": "bus_event",
                                                        "untrusted": bool(spec.get("untrusted")),
                                                    }
                                                )
                                                if idx == 0
                                                else "{}",
                                            ),
                                        )
                                conn.execute(
                                    "update workflow_run set task_id = %s, epoch = %s, status = 'running' where run_id = %s",
                                    (task["task_id"], int(task["epoch"]), row["purpose_ref"]),
                                )
                            elif spec.get("source_taint_label_ids"):
                                src_lids = sorted(
                                    {int(x) for x in (spec.get("source_taint_label_ids") or [])}
                                )
                                ep_row = epoch_info(conn, task["space_id"], int(task["epoch"]))
                                if src_lids and (
                                    not ep_row
                                    or not label_set_readable(src_lids, set(ep_row["permitted_label_ids"]))
                                ):
                                    raise HTTPException(403, "source labels exceed target space epoch")
                                for lid in src_lids:
                                    conn.execute(
                                        """insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
                                           values (%s, %s, %s, 'conclave', %s, %s)""",
                                        (
                                            task["task_id"],
                                            task["root_task_id"],
                                            lid,
                                            row["purpose_ref"] or row["launch_id"],
                                            json.dumps({"kind": "source_taint"}),
                                        ),
                                    )
                            conn.execute(
                                """update agent_launch set status = 'claimed', claimed_at = now(), attempts = attempts + 1, task_id = %s
                                   where launch_id = %s""",
                                (task["task_id"], row["launch_id"]),
                            )
                            log_event(
                                log,
                                logging.INFO,
                                "launch.claimed",
                                f"claimed launch {row['launch_id']} for task {task['task_id']}",
                                launch_id=row["launch_id"],
                                task_id=task["task_id"],
                                space_id=row["space_id"],
                            )
                    except _RoomBusy:
                        busy.add(row["space_id"])
                        again = True
                        continue
                    except HTTPException as exc:
                        with with_extracted_context(parent_carrier) if parent_carrier else nullcontext():
                            if parent_carrier:
                                set_tx_trace_context(
                                    conn,
                                    trace_id=row.get("trace_id"),
                                    traceparent=row.get("traceparent"),
                                )
                            _fail_launch(conn, row, str(exc.detail))
                        again = True
                        continue
                    finally:
                        if parent_carrier:
                            outer_tid = current_trace_id()
                            outer_hdrs = current_trace_headers() if outer_tid else {}
                            set_tx_trace_context(
                                conn,
                                trace_id=outer_tid or "",
                                traceparent=outer_hdrs.get("traceparent", ""),
                            )
                    out.append(_run_spec(row, task["task_id"]))
                    room -= 1
                if not again:
                    break
        return out

    def _run_spec(row: dict, task_id: str) -> dict:
        out: dict[str, Any] = {
            "launch_id": row["launch_id"],
            "task_id": task_id,
            "prompt": row["prompt"],
            "model_id": row["spec"].get("model_id"),
            "thinking_level": row["spec"].get("thinking_level"),
        }
        if row["spec"].get("budget_ms") is not None:
            out["budget_ms"] = int(row["spec"]["budget_ms"])
        if row.get("traceparent"):
            out["traceparent"] = row["traceparent"]
        return out
