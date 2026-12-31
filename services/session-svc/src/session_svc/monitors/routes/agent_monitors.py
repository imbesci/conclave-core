from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter, HTTPException

from session_svc.config.tool_policy import check_tool_policy_allowed
from session_svc.files.room_files import active_task, log_reads
from session_svc.monitors.checks.lifecycle import link_to, start_check, stop_check
from session_svc.monitors.definition import (
    clean_definition,
    clean_people,
    create_monitor,
    match_readings,
    start_from,
)
from session_svc.monitors.readings.confirming import confirm
from session_svc.monitors.schemas import AgentCreateIn, _announce
from session_svc.monitors.store import Viewer, may_edit, summaries
from session_svc.notifications.event_notices.common import principal_name
from session_svc.notifications.event_notices.settling import settle_monitor_attention
from session_svc.spaces.membership.lookups import _principal
from session_svc.spaces.membership.task_context import _context_label_set
from session_svc.spaces.membership.untrusted_reads import task_has_untrusted_reads
from session_svc.tasks.launches.outcomes import AgentsCaller


def add_agent_monitors_routes(router: APIRouter, db: Database) -> None:
    def _agent_task(conn, task_id: str, tool: str) -> tuple[dict, dict, Viewer]:
        task, space, floor, permitted = active_task(conn, task_id)
        denied = check_tool_policy_allowed(conn, task, space, tool)
        if denied:
            raise HTTPException(403, denied)
        return (
            task,
            space,
            Viewer(task["requested_by"], floor, frozenset(permitted), max_epoch=int(task["epoch"])),
        )

    def _read_other_material(conn, task: dict, *, besides: tuple[str, ...] = ()) -> bool:
        """The same test approvals use: has anything in this run's context come from outside the conversation?"""
        return task_has_untrusted_reads(
            conn, task["root_task_id"], exempt_history=True, exclude_servers=besides
        )

    @router.post("/v1/tasks/{task_id}/monitors", status_code=201)
    def agent_create(task_id: str, body: AgentCreateIn, _=AgentsCaller) -> dict:
        """Set one up for the person who asked. It waits for their click if anything the run read could have asked for it."""
        with db.tx() as conn:
            task, space, scope = _agent_task(conn, task_id, "monitors.create")
            person = _principal(conn, task["requested_by"])
            if person.get("is_service") or task["purpose"] != "chat":
                raise HTTPException(403, "only a person in the conversation can ask for a monitor")
            definition = clean_definition(body)
            people = clean_people(conn, space["space_id"], body.tell_people, task["requested_by"])
            made = (
                body.call_id
                and conn.execute(
                    "select * from monitor where source_task_id = %s and source_call = %s",
                    (task["root_task_id"], body.call_id),
                ).fetchone()
            )
            if made:
                return {**_announce(made), "needs_confirmation": made["state"] == "confirm"}
            from session_svc.access.viewer_access.threads import effective_thread_visibility

            wait = bool(task["parent_task_id"]) or _read_other_material(conn, task)
            eff_epoch, labels, _rid = effective_thread_visibility(
                conn, space, epoch=int(task["epoch"]), label_ids=_context_label_set(conn, task), task=task
            )
            m = create_monitor(
                conn,
                space=space,
                definition=definition,
                tell_people=people,
                created_by=task["requested_by"],
                epoch=eff_epoch,
                label_ids=labels,
                state="confirm" if wait else "watching",
                source_task_id=task["root_task_id"],
                source_call=body.call_id,
            )
            checked = [
                (
                    r.subject,
                    r.figure,
                    confirm(conn, task["root_task_id"], r.subject, {**r.model_dump(), "status": "found"}),
                )
                for r in body.readings
            ]
            found = match_readings(definition, checked)
            start_from(conn, m, found, task_id=task["root_task_id"], epoch=eff_epoch, labels=labels)
            m = conn.execute(
                "select * from monitor where monitor_id = %s for update", (m["monitor_id"],)
            ).fetchone()
            if not wait and len(found) < len(m["subjects"]) * len(m["figures"]):
                start_check(conn, m, "first")
            out = summaries(conn, [m], {m["space_id"]: scope})[0]
            conditions = {c["id"]: c["text"] for c in out["conditions"]}
            names = {x["id"]: x["name"] for x in (*m["subjects"], *m["figures"])}
            return {
                **_announce(m),
                "needs_confirmation": wait,
                "first_readings": [
                    {
                        "subject": names[c["subject"]],
                        "figure": names[c["figure"]],
                        "value": c["shown"],
                        "already_true": [conditions[b] for b in c["breached"]],
                    }
                    for c in out["latest"]
                ],
                "readings_not_confirmed": [
                    {"subject": s, "figure": f, "problem": x.problem}
                    for s, f, x in checked
                    if x.status != "value"
                ],
            }

    @router.get("/v1/tasks/{task_id}/monitors")
    def agent_list(task_id: str, _=AgentsCaller) -> dict:
        """This conversation's monitors with their newest values, logged as read like any other source."""
        with db.tx() as conn:
            task, space, scope = _agent_task(conn, task_id, "monitors.list")
            rows = [
                m
                for m in conn.execute(
                    "select * from monitor where space_id = %s and epoch between %s and %s order by created_at desc limit 50",
                    (space["space_id"], scope.min_epoch, scope.max_epoch),
                ).fetchall()
                if scope.may_read(m)
            ]
            out, seen = [], set()
            for m, s in zip(rows, summaries(conn, rows, {space["space_id"]: scope}), strict=True):
                names = {x["id"]: x["name"] for x in (*m["subjects"], *m["figures"])}
                values = [
                    f"{names[c['subject']]}: {names[c['figure']]} {c['shown'] or 'not available'}"
                    for c in s["latest"]
                ]
                labels = set(m["label_ids"]) | _reading_labels(conn, m, scope)
                seen |= labels
                _log_read(conn, task, m, sorted(labels), values)
                out.append(
                    {
                        **_announce(m),
                        "latest": values,
                        "breaches": s["breaches"],
                        "needs": s["state_reason"],
                        "last_alert": s["last_alert"]["summary"] if s["last_alert"] else "",
                    }
                )
            return {"monitors": out, "label_ids": sorted(seen)}

    def _reading_labels(conn, m: dict, scope: Viewer) -> set[int]:
        rows = conn.execute(
            """select label_ids from monitor_reading where monitor_id = %s and epoch between %s and %s and label_ids <@ %s::int[]
               union select label_ids from monitor_alert where monitor_id = %s and epoch between %s and %s and label_ids <@ %s::int[]""",
            (m["monitor_id"], scope.min_epoch, scope.max_epoch, sorted(scope.permitted)) * 2,
        ).fetchall()
        return {lid for r in rows for lid in r["label_ids"]}

    def _log_read(conn, task: dict, m: dict, labels: list[int], values: list[str]) -> None:
        evidence = {
            "kind": "monitor",
            "title": m["name"],
            "text": "\n".join(values)[:4000],
            "untrusted": True,
        }
        log_reads(conn, task, "monitors", [(m["monitor_id"], labels, evidence)])

    @router.post("/v1/tasks/{task_id}/monitors/{monitor_id}/pause")
    def agent_pause(task_id: str, monitor_id: str, _=AgentsCaller) -> dict:
        """Pause one for the person who asked, unless something the run read could be what asked."""
        with db.tx() as conn:
            task, space, scope = _agent_task(conn, task_id, "monitors.pause")
            m = conn.execute(
                "select * from monitor where monitor_id = %s and space_id = %s",
                (monitor_id, space["space_id"]),
            ).fetchone()
            if not m or not scope.may_read(m):
                raise HTTPException(404, "no such monitor in this conversation")
            if not may_edit(m, space, task["requested_by"]):
                raise HTTPException(403, "only the person who set it up, or the space's owner, can pause it")
            if task["parent_task_id"] or _read_other_material(conn, task, besides=("monitors",)):
                raise HTTPException(
                    403,
                    f"this answer has read other material, so the person must pause it themselves at {link_to(monitor_id)}",
                )
            if m["state"] in ("watching", "attention"):
                conn.execute("select set_config('conclave.actor', %s, true)", (task["requested_by"],))
                stop_check(conn, monitor_id)
                m = conn.execute(
                    """update monitor set state = 'paused', state_reason = '', event_due_at = null, retry_at = null,
                              pending = '[]' where monitor_id = %s returning *""",
                    (monitor_id,),
                ).fetchone()
                settle_monitor_attention(
                    conn,
                    monitor_id,
                    f"Paused by {principal_name(conn, task['requested_by'])}",
                    notify_users=(task["requested_by"],),
                )
            _log_read(conn, task, m, list(m["label_ids"] or []), [])
            return _announce(m)
