from __future__ import annotations

from typing import Literal

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException, Query

from session_svc.access.viewer_access.rooms import require_active_principal
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings
from session_svc.monitors.checks.lifecycle import start_check, stop_check
from session_svc.monitors.checks.watcher_run import checking, checks_today
from session_svc.monitors.definition import (
    clean_definition,
    clean_people,
    create_monitor,
    match_readings,
    start_from,
    update_definition,
)
from session_svc.monitors.drafts import own_draft, source_message, unpack
from session_svc.monitors.schedule import next_check
from session_svc.monitors.schemas import ActIn, CreateIn, EditIn
from session_svc.monitors.store import (
    Viewer,
    detail,
    may_edit,
    owner_gone,
    summaries,
    viewer_in,
    visible_monitor,
)
from session_svc.notifications.event_notices.common import principal_name
from session_svc.notifications.event_notices.settling import settle_monitor_attention
from session_svc.spaces.epochs import epoch_info


def add_managing_routes(router: APIRouter, db: Database) -> None:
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
            from session_svc.access.viewer_access.threads import effective_thread_visibility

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
            from session_svc.governance.content_guard.checking import classify_and_check_room_content
            from session_svc.governance.content_guard.normalizing import extract_text_values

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
            from session_svc.governance.content_guard.checking import classify_and_check_room_content
            from session_svc.governance.content_guard.normalizing import extract_text_values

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
        from session_svc.governance.content_guard.checking import classify_and_check_room_content
        from session_svc.governance.content_guard.normalizing import extract_text_values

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
