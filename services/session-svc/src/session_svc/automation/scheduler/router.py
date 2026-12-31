"""Playbook Scheduler, Scoped Desk Service Principals & Run-over-Run Diff Escalation Engine.

Security invariants:
- Scheduled playbooks ONLY target division spaces (whose scope is declared by `space.admission`, independent of
  participants) and run as a per-space non-human service principal (`svc:space:<space_id>`, `is_service=true`,
  `can_act=false`, no role, zero personal groups). Cedar therefore mathematically blocks outbound
  `actions.*` calls on every unattended scheduled run, and per-space scoping prevents cross-space barrier thrashing.
- Run-over-run diffs compare each completed brief against the previous completed run for the same
  `(division_id, slug, space_id)` ordered by monotonic `completed_seq`. Only runs with `material_change=true`
  escalate into members' Inboxes, and every Inbox alert & run-history read is strictly filtered by explicit
  `space_member`, private-room `joined_epoch`, and `viewer_permitted` on the delivered message labels.
"""

from __future__ import annotations

import hashlib
from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException

from session_svc.automation.scheduler.principals import TriggerCaller, ensure_scheduler_principal
from session_svc.automation.scheduler.schemas import PlaybookTriggerIn
from session_svc.config.platform_settings import latest_platform_config
from session_svc.config.playbook_access import can_view_playbook
from session_svc.config.roles import _require_active
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings
from session_svc.tasks.creation.new_task import NewTask


def _build_playbook_prompt(pb: dict, user_input: str) -> str:
    prompt = pb["prompt_template"].replace("{input}", user_input.strip() or "the current portfolio")
    steps = pb.get("steps") or []
    if any(isinstance(st, dict) and st.get("kind") == "review_gate" for st in steps):
        prompt += (
            "\n\nBefore delivering the final answer, delegate a review pass to the reviewer agent "
            "to verify every figure and citation."
        )
    return prompt


def _run_visible_to_viewer(conn, r: dict, viewer: str, mine: frozenset[int]) -> bool:
    """Enforce strict space membership, private-room epoch, personal-owner, and fail-closed label checks."""
    if r["space_kind"] == "personal" and r["triggered_by"] != viewer:
        return False
    if r["status"] == "done":
        if not r.get("delivered_message_id") or r.get("msg_exists") is None:
            return False
        msg_epoch = r.get("msg_epoch")
        if r["space_kind"] == "private" and (msg_epoch is None or msg_epoch < r["joined_epoch"]):
            return False
        lids = r.get("message_label_ids") if r.get("message_label_ids") is not None else r.get("label_ids")
        if lids is None:
            return False
        return label_set_readable(lids, mine)
    run_epoch = r.get("epoch") if r.get("epoch") is not None else r.get("task_epoch")
    return not (r["space_kind"] == "private" and (run_epoch is None or run_epoch < r["joined_epoch"]))


def _strip_run_join_fields(r: dict) -> dict:
    for k in ("message_label_ids", "msg_epoch", "msg_exists", "space_kind", "joined_epoch", "task_epoch"):
        r.pop(k, None)
    return r


def _refuse_or_repeat(body: PlaybookTriggerIn, conn):
    from session_svc.features.evaluation import is_firm_feature_enabled

    if not is_firm_feature_enabled(conn, "playbooks"):
        return {"skipped": True, "reason": "Scheduled playbooks feature is disabled"}
    if body.idempotency_key:
        lock_key = int.from_bytes(
            hashlib.sha256(f"pbr_idem:{body.idempotency_key}".encode()).digest()[:8],
            "big",
            signed=True,
        )
        conn.execute("select pg_advisory_xact_lock(%s)", (lock_key,))
        existing = conn.execute(
            "select * from playbook_run where idempotency_key = %s",
            (body.idempotency_key,),
        ).fetchone()
        if existing:
            t_row = conn.execute("select * from task where task_id = %s", (existing["task_id"],)).fetchone()
            pb_row = conn.execute(
                "select * from playbook where playbook_id = %s", (existing["playbook_id"],)
            ).fetchone()
            msg_row = conn.execute(
                "select body->>'prompt' as prompt from message where task_id = %s and kind = 'task' order by created_at limit 1",
                (existing["task_id"],),
            ).fetchone()
            return {
                "skipped": False,
                "run_id": existing["run_id"],
                "playbook_id": existing["playbook_id"],
                "task_id": existing["task_id"],
                "space_id": existing["space_id"],
                "epoch": t_row["epoch"] if t_row else (existing.get("epoch") or 1),
                "prompt": (msg_row["prompt"] if msg_row else None)
                or (_build_playbook_prompt(pb_row, body.input) if pb_row else ""),
                "role": (pb_row.get("role") if pb_row else None) or "lead",
                "allowed_tools": list(pb_row.get("allowed_tools") or []) if pb_row else [],
            }


def _refuse_wrong_room(conn, pb, target_space_id, space):
    if space["kind"] != "division":
        return {"skipped": True, "reason": "scheduled playbooks may only run in division spaces"}
    if pb.get("division_id") and space.get("division_id") != pb["division_id"]:
        return {"skipped": True, "reason": "playbook division does not match space division"}
    if not pb.get("division_id") and space.get("division_id") is not None:
        return {
            "skipped": True,
            "reason": "firmwide scheduled playbooks cannot target a division-owned space",
        }
    pc = latest_platform_config(conn)
    cap = int(pc["max_concurrent_tasks_per_room"])
    if space.get("division_id"):
        div = conn.execute(
            "select max_concurrent_tasks_per_room from division where division_id = %s",
            (space["division_id"],),
        ).fetchone()
        if div:
            cap = min(cap, int(div["max_concurrent_tasks_per_room"]))
    active_n = conn.execute(
        "select count(*)::int as n from task where space_id = %s and parent_task_id is null and status = 'running'",
        (target_space_id,),
    ).fetchone()["n"]
    if active_n >= cap:
        return {
            "skipped": True,
            "busy": True,
            "reason": f"room concurrency limit ({cap}) reached",
        }


def _record_run(body: PlaybookTriggerIn, conn, pb, target_space_id, triggered_by, task, run_id) -> None:
    conn.execute(
        """
                insert into playbook_run (
                  run_id, playbook_id, playbook_slug, division_id, space_id, task_id,
                  trigger_kind, triggered_by, epoch, idempotency_key
                )
                values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
        (
            run_id,
            pb["playbook_id"],
            pb["slug"],
            pb.get("division_id"),
            target_space_id,
            task["task_id"],
            body.trigger_kind,
            triggered_by,
            task["epoch"],
            body.idempotency_key,
        ),
    )


def _check_trigger_person(body: PlaybookTriggerIn, conn, pb, target_space_id, space) -> None:
    if not body.triggered_by:
        raise HTTPException(400, "triggered_by is required for manual playbook runs")
    person = _require_active(conn, body.triggered_by)
    if person.get("is_service"):
        raise HTTPException(403, "service principals cannot trigger manual playbook runs")
    from session_svc.features.evaluation import is_feature_enabled

    if not is_feature_enabled(conn, "playbooks", body.triggered_by, space_id=target_space_id):
        raise HTTPException(403, "Scheduled playbooks are disabled by feature flag policy.")
    if not can_view_playbook(conn, pb, body.triggered_by):
        raise HTTPException(404, "unknown playbook")
    if pb.get("division_id") and (
        space["kind"] != "division" or space.get("division_id") != pb["division_id"]
    ):
        raise HTTPException(
            403, "division playbooks may only be executed in spaces belonging to their division"
        )


def _playbook_message_body(
    body: PlaybookTriggerIn, pb: dict, prompt: str, role: str, run_id: str
) -> dict[str, Any]:
    return {
        "prompt": prompt,
        "role": role,
        "playbook": pb["slug"],
        "playbook_name": pb["name"],
        "playbook_run_id": run_id,
        "trigger_kind": body.trigger_kind,
    }


def _trigger_playbook(
    playbook_id: str, body: PlaybookTriggerIn, db: Database, create_task_fn, post_task_message_fn
) -> dict:
    with db.tx() as conn:
        decided = _refuse_or_repeat(body, conn)
        if decided is not None:
            return decided

        pb = conn.execute("select * from playbook where playbook_id = %s", (playbook_id,)).fetchone()
        if not pb:
            raise HTTPException(404, "unknown playbook")
        if body.trigger_kind == "scheduled":
            latest = conn.execute(
                """
                    select * from playbook
                    where coalesce(division_id, '') = %s and slug = %s
                    order by version desc limit 1
                    """,
                (pb["division_id"] or "", pb["slug"]),
            ).fetchone()
            if latest:
                pb = latest
            if not pb.get("schedule_enabled"):
                return {"skipped": True, "reason": "playbook schedule is paused"}

        if pb.get("space_id") and body.space_id and body.space_id != pb["space_id"]:
            raise HTTPException(403, "cannot override pinned playbook space_id")
        target_space_id = body.space_id or pb.get("space_id")
        if not target_space_id:
            raise HTTPException(400, "playbook has no target space_id")
        space = conn.execute(
            "select * from space where space_id = %s for update", (target_space_id,)
        ).fetchone()
        if not space:
            raise HTTPException(404, "unknown space")

        if body.trigger_kind == "scheduled":
            decided = _refuse_wrong_room(conn, pb, target_space_id, space)
            if decided is not None:
                return decided
            requester = ensure_scheduler_principal(
                conn, target_space_id, space.get("division_id"), space.get("barriers")
            )
            triggered_by = requester
            from session_svc.features.evaluation import is_feature_enabled

            if not is_feature_enabled(conn, "playbooks", requester, space_id=target_space_id):
                return {
                    "skipped": True,
                    "reason": "Scheduled playbooks feature is disabled for this space",
                }
        else:
            _check_trigger_person(body, conn, pb, target_space_id, space)
            requester = body.triggered_by
            triggered_by = body.triggered_by

        prompt = _build_playbook_prompt(pb, body.input)
        role = pb.get("role") or "lead"
        allowed_tools = list(pb.get("allowed_tools") or []) or None
        task = create_task_fn(
            conn,
            NewTask(
                space_id=target_space_id,
                requested_by=requester,
                agent_role=role,
                allowed_tools=allowed_tools,
                allow_service_requester=(body.trigger_kind == "scheduled"),
            ),
        )
        run_id = new_id("pbr")
        _record_run(body, conn, pb, target_space_id, triggered_by, task, run_id)
        post_task_message_fn(
            conn,
            space_id=target_space_id,
            epoch=task["epoch"],
            author=requester,
            task_id=task["task_id"],
            body=_playbook_message_body(body, pb, prompt, role, run_id),
        )
    return {
        "skipped": False,
        "run_id": run_id,
        "playbook_id": pb["playbook_id"],
        "task_id": task["task_id"],
        "space_id": target_space_id,
        "epoch": task["epoch"],
        "prompt": prompt,
        "role": role,
        "allowed_tools": allowed_tools or [],
    }


def _list_playbook_runs(playbook_id: str, viewer: str, limit: int, db: Database) -> list[dict]:
    with db.tx() as conn:
        _require_active(conn, viewer)
        expire_wall_crossings(conn, principal_id=viewer)
        pb = conn.execute("select * from playbook where playbook_id = %s", (playbook_id,)).fetchone()
        if not pb or not can_view_playbook(conn, pb, viewer):
            raise HTTPException(404, "unknown playbook")
        from session_svc.features.evaluation import is_feature_enabled

        if pb.get("space_id") and not is_feature_enabled(conn, "playbooks", viewer, space_id=pb["space_id"]):
            raise HTTPException(403, "Scheduled playbooks are disabled by feature flag policy.")
        rows = conn.execute(
            """
                select r.*,
                       s.kind as space_kind,
                       sm.joined_epoch as joined_epoch,
                       t.epoch as task_epoch,
                       m.message_id as msg_exists,
                       m.epoch as msg_epoch,
                       m.label_ids as message_label_ids
                from playbook_run r
                join space s on s.space_id = r.space_id
                join space_member sm on sm.space_id = r.space_id and sm.principal_id = %s
                left join task t on t.task_id = r.task_id
                left join message m on m.message_id = r.delivered_message_id
                where coalesce(r.division_id, '') = %s and r.playbook_slug = %s
                order by r.started_at desc
                limit %s
                """,
            (viewer, pb["division_id"] or "", pb["slug"], max(1, min(limit, 100))),
        ).fetchall()
        mine = viewer_permitted(conn, viewer)
        return [
            _strip_run_join_fields(r)
            for r in rows
            if _run_visible_to_viewer(conn, r, viewer, mine)
            and is_feature_enabled(conn, "playbooks", viewer, space_id=r["space_id"])
        ]


def _get_playbook_run(run_id: str, viewer: str, db: Database) -> dict:
    with db.tx() as conn:
        _require_active(conn, viewer)
        expire_wall_crossings(conn, principal_id=viewer)
        row = conn.execute(
            """
                select r.*,
                       s.kind as space_kind,
                       sm.joined_epoch as joined_epoch,
                       t.epoch as task_epoch,
                       m.message_id as msg_exists,
                       m.epoch as msg_epoch,
                       m.label_ids as message_label_ids
                from playbook_run r
                join space s on s.space_id = r.space_id
                join space_member sm on sm.space_id = r.space_id and sm.principal_id = %s
                left join task t on t.task_id = r.task_id
                left join message m on m.message_id = r.delivered_message_id
                where r.run_id = %s
                """,
            (viewer, run_id),
        ).fetchone()
        if not row:
            raise HTTPException(404, "unknown playbook run")
        pb = conn.execute("select * from playbook where playbook_id = %s", (row["playbook_id"],)).fetchone()
        if not pb or not can_view_playbook(conn, pb, viewer):
            raise HTTPException(404, "unknown playbook run")
        mine = viewer_permitted(conn, viewer)
        if not _run_visible_to_viewer(conn, row, viewer, mine):
            raise HTTPException(404, "unknown playbook run")
        return _strip_run_join_fields(row)


def build_scheduler_router(db: Database, create_task_fn, post_task_message_fn) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/playbooks/{playbook_id}/trigger")
    def trigger_playbook(playbook_id: str, body: PlaybookTriggerIn, _=TriggerCaller) -> dict:
        """Create a tracked playbook_run + core task pinned to the target space's current epoch.

        * `scheduled`: verifies `schedule_enabled=true` and `space.kind == 'division'`, runs under a per-space
          read-only non-human service principal (`svc:space:<space_id>`, `can_act=false`, zero personal groups).
        * `manual`: verifies active human `triggered_by` can view the playbook and is a member of `space_id`.
        * Idempotent when `idempotency_key` is supplied so Temporal activity retries never spawn duplicate tasks.
        """
        return _trigger_playbook(playbook_id, body, db, create_task_fn, post_task_message_fn)

    @router.get("/v1/playbooks/{playbook_id}/runs")
    def list_playbook_runs(playbook_id: str, viewer: str, limit: int = 20, _=EdgeOrCoreCaller) -> list[dict]:
        return _list_playbook_runs(playbook_id, viewer, limit, db)

    @router.get("/v1/playbook-runs/{run_id}")
    def get_playbook_run(run_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict:
        return _get_playbook_run(run_id, viewer, db)

    return router
