"""Monitors and watchlists: watch a figure or a topic, on a timer or when something changes.

People use the first set of endpoints, agents the ones under ``/v1/tasks/{task_id}/monitors``. The rest of the feature:

* ``monitor_rules``     typed values and conditions, compared by rule
* ``monitor_schedule``  plain timer choices and the next time each is due
* ``monitor_readings``  confirming that a reported figure is really in the source
* ``monitor_checks``    the run that looks, and who is told
* ``monitor_events``    which files, documents and records are worth another look
* ``monitor_define``    checking and storing what a monitor is asked to do
* ``monitor_drafts``    filling in the form from an answer or a sentence
* ``monitor_store``     who may see what
"""

from __future__ import annotations

from typing import Any, Literal

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from session_svc.access.viewer_access import require_active_principal
from session_svc.config.common import check_tool_policy_allowed
from session_svc.files.room_files import active_task, log_reads
from session_svc.governance.compliance import expire_wall_crossings
from session_svc.monitors import event_triggers as monitor_events
from session_svc.monitors.checks import checking, checks_today, link_to, start_check, stop_check
from session_svc.monitors.definition import (
    MonitorIn,
    clean_definition,
    clean_people,
    create_monitor,
    match_readings,
    start_from,
    update_definition,
)
from session_svc.monitors.drafts import draft_out, own_draft, source_message, start_draft, unpack
from session_svc.monitors.readings import confirm
from session_svc.monitors.rules import describe
from session_svc.monitors.schedule import checks_per_month, describe_schedule, next_check
from session_svc.monitors.store import (
    Viewer,
    detail,
    may_edit,
    owner_gone,
    summaries,
    viewer_in,
    visible_monitor,
)
from session_svc.notifications.event_notices import principal_name, settle_monitor_attention
from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership import _context_label_set, _principal, task_has_untrusted_reads
from session_svc.tasks.launches import AgentsCaller


class CreateIn(MonitorIn):
    created_by: str = Field(min_length=1, max_length=120)
    draft_id: str | None = Field(default=None, max_length=80)
    message_id: str | None = Field(default=None, max_length=80)


class EditIn(MonitorIn):
    actor: str = Field(min_length=1, max_length=120)
    restart: bool = Field(default=False, description="Compare 'since the start' with values from now on")


class ActIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)


class DraftIn(BaseModel):
    requested_by: str = Field(min_length=1, max_length=120)
    request: str = Field(default="", max_length=1000)
    message_id: str | None = Field(default=None, max_length=80)


class AgentReading(BaseModel):
    subject: str = Field(max_length=120)
    figure: str = Field(max_length=120)
    value: str = Field(max_length=200)
    unit: str = Field(default="", max_length=20)
    as_of: str = Field(default="", max_length=60)
    server: Literal["store1", "docs", "room_files", "crm"]
    source_id: str = Field(default="", max_length=300)
    field: str = Field(default="", max_length=80)
    group: str = Field(default="", max_length=120)
    quote: str = Field(default="", max_length=600)


class AgentCreateIn(MonitorIn):
    readings: list[AgentReading] = Field(default_factory=list, max_length=40)
    call_id: str | None = Field(default=None, max_length=200)


def _announce(m: dict) -> dict[str, Any]:
    names = {f["id"]: f["name"] for f in m["figures"]}
    return {
        "monitor_id": m["monitor_id"],
        "name": m["name"],
        "state": m["state"],
        "link": link_to(m["monitor_id"]),
        "conditions": [describe(c, names.get(c.get("figure") or "", "")) for c in m["conditions"]],
        "schedule": describe_schedule(m["schedule"]),
        "checks_per_month": checks_per_month(m["schedule"]),
    }


def build_monitors_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/monitors")
    def list_monitors(
        viewer: str,
        space_id: str | None = Query(default=None, max_length=120),
        limit: int = Query(default=100, ge=1, le=200),
        _=EdgeOrCoreCaller,
    ) -> dict:
        """The monitors this person can see, in one space or all of theirs, those needing a look first."""
        with db.tx() as conn:
            if space_id:
                scope, _space_row = viewer_in(conn, space_id, viewer)
                scopes = {space_id: scope}
            else:
                require_active_principal(conn, viewer)
                expire_wall_crossings(conn, principal_id=viewer)
                permitted = viewer_permitted(conn, viewer)
                scopes = {
                    r["space_id"]: Viewer(
                        viewer, r["joined_epoch"] if r["kind"] == "private" else 0, permitted
                    )
                    for r in conn.execute(
                        """select s.space_id, s.kind, m.joined_epoch from space s join space_member m using (space_id)
                           where m.principal_id = %s""",
                        (viewer,),
                    ).fetchall()
                }
            rows = conn.execute(
                """select m.* from monitor m
                   join unnest(%s::text[], %s::int[]) as v(space_id, min_epoch) on v.space_id = m.space_id
                   where m.epoch >= v.min_epoch and m.label_ids <@ %s::int[]
                   order by (m.state in ('confirm', 'attention')) desc, m.created_at desc limit %s""",
                (
                    list(scopes),
                    [s.min_epoch for s in scopes.values()],
                    sorted(next(iter(scopes.values())).permitted) if scopes else [],
                    limit + 1,
                ),
            ).fetchall()
            return {"monitors": summaries(conn, rows[:limit], scopes), "more": len(rows) > limit}

    @router.post("/v1/spaces/{space_id}/monitors", status_code=201)
    def create(space_id: str, body: CreateIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            scope, space = viewer_in(conn, space_id, body.created_by)
            if space.get("archived_at") is not None:
                raise HTTPException(409, "this conversation is archived")
            definition = clean_definition(body)
            people = clean_people(conn, space_id, body.tell_people, body.created_by)
            from session_svc.access.viewer_access import effective_thread_visibility

            epoch, labels, found, task_id = int(space["current_epoch"]), set(), {}, None
            if body.message_id:
                msg = source_message(conn, space, scope, body.message_id)
                eff_epoch, eff_labels, _rid = effective_thread_visibility(
                    conn, space, epoch=epoch, label_ids=labels, source_message=msg
                )
                epoch, labels = eff_epoch, set(eff_labels)
            if body.draft_id:
                draft = own_draft(conn, body.draft_id, scope, space_id)
                epoch = (
                    min(epoch, int(draft["epoch"]))
                    if space["kind"] == "private"
                    else int(space["current_epoch"])
                )
                labels = labels | set(draft["label_ids"])
                task_id = draft["task_id"]
                if draft["status"] == "ready" and task_id:
                    found = match_readings(
                        definition, [(r["subject"], r["figure"], unpack(r)) for r in draft["readings"]]
                    )
            mon_epoch = epoch if space["kind"] == "private" else int(space["current_epoch"])
            from session_svc.governance.content_guard import (
                classify_and_check_room_content,
                extract_text_values,
            )

            final_labels = classify_and_check_room_content(
                conn,
                space=space,
                actor=body.created_by,
                texts=extract_text_values(definition),
                existing_label_ids=sorted(labels),
                epoch=mon_epoch,
                enforce_actor=True,
                enforce_epoch=True,
                enforce_epoch_on_existing=False,
                include_space_admission=True,
            )
            m = create_monitor(
                conn,
                space=space,
                definition=definition,
                tell_people=people,
                created_by=body.created_by,
                epoch=mon_epoch,
                label_ids=final_labels,
                source_message_id=body.message_id,
            )
            if found and task_id:
                start_from(conn, m, found, task_id=task_id, epoch=mon_epoch, labels=final_labels)
            if len(found) < len(m["subjects"]) * len(m["figures"]):
                m = conn.execute(
                    "select * from monitor where monitor_id = %s for update", (m["monitor_id"],)
                ).fetchone()
                start_check(conn, m, "first")
            return _fresh(conn, m["monitor_id"], scope)

    def _fresh(conn, monitor_id: str, scope: Viewer) -> dict:
        m = conn.execute("select * from monitor where monitor_id = %s", (monitor_id,)).fetchone()
        return summaries(conn, [m], {m["space_id"]: scope})[0]

    @router.get("/v1/monitors/{monitor_id}")
    def read_one(monitor_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            m, scope, _space_row = visible_monitor(conn, monitor_id, viewer)
            return detail(conn, m, scope)

    def _editable(conn, monitor_id: str, actor: str) -> tuple[dict, Viewer, dict]:
        m, scope, space = visible_monitor(conn, monitor_id, actor, lock=True)
        if not may_edit(m, space, actor):
            raise HTTPException(403, "only the person who set this up, or the space's owner, can change it")
        return m, scope, space

    @router.put("/v1/monitors/{monitor_id}")
    def edit(monitor_id: str, body: EditIn, _=EdgeOrCoreCaller) -> dict:
        """Replace the definition. Names that stay keep their history; a running check of the old one is stopped."""
        with db.tx() as conn:
            before, _scope, space = visible_monitor(conn, monitor_id, body.actor)
            if not may_edit(before, space, body.actor):
                raise HTTPException(
                    403, "only the person who set this up, or the space's owner, can change it"
                )
            stop_check(conn, monitor_id)
            m, scope, space = _editable(conn, monitor_id, body.actor)
            definition = clean_definition(body, old=m)
            from session_svc.governance.content_guard import (
                classify_and_check_room_content,
                extract_text_values,
            )

            next_labels = classify_and_check_room_content(
                conn,
                space=space,
                actor=body.actor,
                texts=extract_text_values(definition),
                existing_label_ids=m["label_ids"],
                epoch=int(m["epoch"]),
                enforce_actor=True,
                enforce_epoch=True,
                enforce_epoch_on_existing=False,
            )
            people = clean_people(conn, m["space_id"], body.tell_people, m["created_by"])
            new_cells = {
                (s["id"], f["id"]) for s in definition["subjects"] for f in definition["figures"]
            } - {(s["id"], f["id"]) for s in m["subjects"] for f in m["figures"]}
            was_attention = m["state"] == "attention"
            m = update_definition(conn, m, definition, people)
            if was_attention:
                settle_monitor_attention(
                    conn,
                    monitor_id,
                    f"Updated by {principal_name(conn, body.actor)}",
                    notify_users=(body.actor,),
                )
            if set(next_labels) - set(m["label_ids"] or []):
                m = conn.execute(
                    """update monitor set label_ids = (
                           select coalesce(array_agg(distinct x order by x), '{}'::int[])
                           from unnest(monitor.label_ids || %s::int[]) as x
                       ) where monitor_id = %s returning *""",
                    (next_labels, monitor_id),
                ).fetchone()
            if body.restart:
                conn.execute(
                    "update monitor set baseline_at = now(), tripped = '{}' where monitor_id = %s",
                    (monitor_id,),
                )
            conn.execute(
                "update monitor_check set status = 'cancelled', ended_at = now() where monitor_id = %s and status = 'running'",
                (monitor_id,),
            )
            if (new_cells or body.restart) and m["state"] in ("watching", "attention"):
                start_check(conn, m, "first")
            return _fresh(conn, monitor_id, scope)

    @router.delete("/v1/monitors/{monitor_id}")
    def delete(monitor_id: str, actor: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            before, _scope, space = visible_monitor(conn, monitor_id, actor)
            if not may_edit(before, space, actor):
                raise HTTPException(
                    403, "only the person who set this up, or the space's owner, can delete it"
                )
            conn.execute("select set_config('conclave.actor', %s, true)", (actor,))
            stop_check(conn, monitor_id)
            conn.execute("delete from monitor where monitor_id = %s", (monitor_id,))
            settle_monitor_attention(conn, monitor_id, "No longer needed", notify_users=(actor,))
        return {"ok": True}

    @router.post("/v1/monitors/{monitor_id}/{action}")
    def act(
        monitor_id: str,
        action: Literal["pause", "resume", "confirm", "check", "share", "follow", "unfollow"],
        body: ActIn,
        _=EdgeOrCoreCaller,
    ) -> dict:
        with db.tx() as conn:
            before, _scope, space = visible_monitor(conn, monitor_id, body.actor)
            conn.execute("select set_config('conclave.actor', %s, true)", (body.actor,))
            if action == "pause":
                if not may_edit(before, space, body.actor):
                    raise HTTPException(
                        403, "only the person who set this up, or the space's owner, can pause it"
                    )
                stop_check(conn, monitor_id)
            m, scope, space = visible_monitor(conn, monitor_id, body.actor, lock=True)
            if action in ("follow", "unfollow"):
                people = [p for p in m["tell_people"] if p != body.actor]
                conn.execute(
                    "update monitor set tell_people = %s where monitor_id = %s",
                    ([*people, body.actor] if action == "follow" else people, monitor_id),
                )
                return _fresh(conn, monitor_id, scope)
            orphaned = action == "resume" and owner_gone(conn, m)
            if not may_edit(m, space, body.actor) and not orphaned:
                raise HTTPException(403, "only the person who set this up, or the space's owner, can do this")
            if action == "confirm" and body.actor != m["created_by"]:
                raise HTTPException(403, "only the person who asked for it can start it")
            if action == "pause":
                if m["state"] == "confirm":
                    raise HTTPException(409, "it hasn't started yet")
                was_running = m["state"] in ("watching", "attention")
                conn.execute(
                    """update monitor set state = 'paused', state_reason = '', event_due_at = null, retry_at = null,
                              pending = '[]' where monitor_id = %s""",
                    (monitor_id,),
                )
                if was_running:
                    settle_monitor_attention(
                        conn,
                        monitor_id,
                        f"Paused by {principal_name(conn, body.actor)}",
                        notify_users=(body.actor,),
                    )
            elif action in ("resume", "confirm"):
                _start(conn, m, space, body.actor, first=action == "confirm")
            elif action == "check":
                _check_now(conn, m)
            else:
                _share(conn, m, space)
            return _fresh(conn, monitor_id, scope)

    def _start(conn, m: dict, space: dict, actor: str, *, first: bool) -> None:
        if m["state"] != ("confirm" if first else "paused"):
            raise HTTPException(
                409, "it is already running" if m["state"] in ("watching", "attention") else "it can't start"
            )
        if space.get("archived_at") is not None:
            raise HTTPException(409, "this conversation is archived")
        run_as = actor if owner_gone(conn, m) else m["run_as"]
        m = conn.execute(
            """update monitor set state = 'watching', state_reason = '', run_as = %s, next_check_at = %s, fail_count = 0,
                      told_attention = false, tell_people = %s, updated_at = now() where monitor_id = %s returning *""",
            (run_as, next_check(m["schedule"]), m["tell_people"] or [actor], m["monitor_id"]),
        ).fetchone()
        verb = "Started" if first else "Resumed"
        settle_monitor_attention(
            conn, m["monitor_id"], f"{verb} by {principal_name(conn, actor)}", notify_users=(actor,)
        )
        seen = conn.execute(
            """select count(distinct (subject_id, figure_id))::int as n from monitor_reading
               where monitor_id = %s and status = 'value' and created_at > now() - interval '1 hour'""",
            (m["monitor_id"],),
        ).fetchone()["n"]
        if seen < len(m["subjects"]) * len(m["figures"]) and not checking(conn, m["monitor_id"]):
            start_check(conn, m, "first")

    def _check_now(conn, m: dict) -> None:
        if m["state"] not in ("watching", "attention"):
            raise HTTPException(409, "start it first")
        if not m["figures"]:
            raise HTTPException(409, "it waits for new documents, so there is nothing to check now")
        if checking(conn, m["monitor_id"]):
            return
        if checks_today(conn, m["monitor_id"]) >= m["daily_limit"]:
            raise HTTPException(
                429, f"it has used its {m['daily_limit']} checks for today; raise the limit to check again"
            )
        start_check(conn, m, "manual")

    def _share(conn, m: dict, space: dict) -> None:
        """Let people who joined a private room later see this monitor, from now on: older readings stay hidden."""
        from session_svc.governance.content_guard import classify_and_check_room_content, extract_text_values

        info = epoch_info(conn, m["space_id"], space["current_epoch"])
        if not label_set_readable(m["label_ids"], set(info["permitted_label_ids"])):
            raise HTTPException(409, "it was set up from material that not everyone here can read")
        scanned = classify_and_check_room_content(
            conn,
            space=space,
            actor=None,
            texts=extract_text_values(
                {
                    "title": m.get("title"),
                    "subjects": m.get("subjects"),
                    "figures": m.get("figures"),
                    "notes": m.get("notes"),
                }
            ),
            existing_label_ids=m["label_ids"],
            epoch=int(space["current_epoch"]),
            enforce_actor=False,
            enforce_epoch=True,
            enforce_epoch_on_existing=True,
            include_space_admission=True,
        )
        conn.execute(
            """update monitor set epoch = %s,
                      label_ids = (select coalesce(array_agg(distinct x order by x), '{}'::int[])
                                   from unnest(monitor.label_ids || %s::int[]) as x),
                      updated_at = now()
               where monitor_id = %s""",
            (space["current_epoch"], scanned, m["monitor_id"]),
        )

    @router.post("/v1/spaces/{space_id}/monitor-drafts", status_code=201)
    def draft(space_id: str, body: DraftIn, _=EdgeOrCoreCaller) -> dict:
        from session_svc.governance.content_guard import classify_and_check_room_content

        with db.tx() as conn:
            scope, space = viewer_in(conn, space_id, body.requested_by)
            classify_and_check_room_content(
                conn,
                space=space,
                actor=body.requested_by,
                texts=[body.request],
                existing_label_ids=[],
                epoch=int(space["current_epoch"]),
                enforce_actor=True,
                enforce_epoch=True,
                include_space_admission=True,
            )
            return draft_out(
                start_draft(
                    conn, space=space, scope=scope, request=body.request.strip(), message_id=body.message_id
                )
            )

    @router.get("/v1/spaces/{space_id}/monitor-drafts/{draft_id}")
    def read_draft(space_id: str, draft_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            scope, _space_row = viewer_in(conn, space_id, viewer)
            return draft_out(own_draft(conn, draft_id, scope, space_id))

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
            from session_svc.access.viewer_access import effective_thread_visibility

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

    return router
