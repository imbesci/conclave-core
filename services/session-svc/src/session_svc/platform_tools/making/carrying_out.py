from __future__ import annotations

import json
from typing import Any

from conclave_service import new_id
from fastapi import HTTPException

from session_svc.approvals.policy_matching import call_digest
from session_svc.approvals.tool_approvals.modes import requires_default_approval
from session_svc.calculators.scenarios.storage import SCENARIO_KIND
from session_svc.diagrams.access import DIAGRAM_KIND
from session_svc.platform_tools.making.makers import MAKERS, ensure_actions_registered
from session_svc.platform_tools.making.proposals import Ask
from session_svc.platform_tools.making.proposing import _asked, one_at_a_time
from session_svc.platform_tools.task_access import is_alone
from session_svc.spaces.membership.acting_for import rooms_behind
from session_svc.spaces.membership.untrusted_reads import task_has_untrusted_reads


def preflight_carry_out(
    conn, task_id: str, tool: str, args: dict, call_id: str
) -> tuple[dict | None, Ask | None, dict | None, dict | None]:
    """Validate authorization, approvals, policies, and plan inside a transaction without mutating state yet.

    Returns ``(cached_reply, None, None, None)`` if this ``(task_id, call_id, tool)`` already executed,
    or ``(None, ask, plan, approved_row)`` when ready to execute.
    """
    ensure_actions_registered()
    task = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
    if not task:
        raise HTTPException(404, "unknown task")
    one_at_a_time(conn, task["root_task_id"])
    made = conn.execute(
        "select object_kind, object_id, extra from agent_made where task_id = %s and call_id = %s and tool = %s",
        (task_id, call_id, tool),
    ).fetchone()
    if made:
        saved_extra = made.get("extra") if isinstance(made.get("extra"), dict) else None
        is_elsewhere = bool(
            (saved_extra or {}).get("space_id") and (saved_extra or {}).get("space_id") != task["space_id"]
        ) or made["object_kind"] in ("space", "wall_crossing", "release_request", "feature_request")
        return (
            _reply(
                conn,
                task,
                made["object_kind"],
                made["object_id"],
                extra=saved_extra or None,
                elsewhere=is_elsewhere,
            ),
            None,
            None,
            None,
        )
    needs_confirm = requires_default_approval(conn, tool)
    asked = conn.execute(
        "select approval_id, approver, summary, status, stages, decided_at, created_at from approval where task_id = %s and tool = %s and args_digest = %s",
        (task_id, tool, call_digest(args, call_id)),
    ).fetchone()
    ok = asked if asked and asked["status"] == "approved" else None
    if ok and needs_confirm and ok["stages"] and ok["stages"][0].get("decided_by") != ok["approver"]:
        ok = None
    if ok:
        from datetime import UTC, datetime

        from session_svc.approvals.tool_approvals.verification import approval_max_age_seconds

        ref_ts = ok.get("decided_at") or ok.get("created_at")
        if ref_ts is not None and (datetime.now(UTC) - ref_ts).total_seconds() > approval_max_age_seconds():
            raise HTTPException(403, "this confirmation has expired")
    if ok:
        plan = dict(ok["summary"].get("plan") or {})
        ask = _asked(conn, task, tool, args, call_id, hold=plan.get("space_id"))
    elif needs_confirm or asked:
        raise HTTPException(403, "this hasn't been confirmed")
    else:
        ask = _asked(conn, task, tool, args, call_id)
        plan = MAKERS[tool].find(conn, ask)
        if plan.get("space_id"):
            conn.execute("select 1 from space where space_id = %s for update", (plan["space_id"],))
    person = ask.who.principal_id
    if (needs_confirm or asked) and (not ok or ok["approver"] != person):
        raise HTTPException(403, "this hasn't been confirmed")
    proposal = MAKERS[tool].card(conn, ask, plan)
    from session_svc.approvals.confirmations import _both_rules, stage_key
    from session_svc.approvals.policy_matching import evaluate_approval_policies

    summary = proposal.summary()
    content_rooms = sorted(
        {*(summary.get("content_rooms") or []), *rooms_behind(conn, runs=[ask.task["root_task_id"]])}
    )
    about = sorted({*ask.labels, *proposal.labels})
    untrusted = task_has_untrusted_reads(conn, ask.task["root_task_id"])
    ev = evaluate_approval_policies(
        conn, space=ask.space, tool=tool, label_ids=about, untrusted_data_read=untrusted, args=args
    )
    for room_id in content_rooms:
        if room_id == ask.space["space_id"]:
            continue
        room_row = conn.execute("select * from space where space_id = %s", (room_id,)).fetchone()
        if room_row:
            there = evaluate_approval_policies(
                conn, space=room_row, tool=tool, label_ids=about, untrusted_data_read=untrusted, args=args
            )
            ev = _both_rules(ev, there)
    if ev["required"]:
        if not ok:
            raise HTTPException(403, "this action requires policy approval before running")
        approved_keys = {
            stage_key(s)
            for s in (ok.get("stages") or [])
            if s.get("status") == "approved" and s.get("decided_by")
        }
        for req_stage in ev["stages"]:
            if stage_key(req_stage) not in approved_keys:
                raise HTTPException(403, "this action requires additional policy approval stages")
    return None, ask, plan, ok


def carry_out(conn, task_id: str, tool: str, args: dict, call_id: str) -> dict:
    cached, ask, plan, ok = preflight_carry_out(conn, task_id, tool, args, call_id)
    if cached is not None:
        return cached
    assert ask is not None and plan is not None
    person = ask.who.principal_id
    conn.execute("select set_config('conclave.actor', %s, true)", (f"{person} (through an agent)",))
    made_out = MAKERS[tool].make(conn, ask, plan)
    if len(made_out) == 3:
        kind, object_id, extra = made_out
    else:
        kind, object_id = made_out
        extra = None
    conn.execute(
        """insert into agent_made (made_id, tool, made_for, task_id, root_task_id, call_id, approval_id, object_kind, object_id, extra)
           values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)""",
        (
            new_id("mad"),
            tool,
            person,
            task_id,
            ask.task["root_task_id"],
            call_id,
            ok["approval_id"] if ok else "",
            kind,
            object_id,
            json.dumps(extra or {}, default=str),
        ),
    )
    is_elsewhere = bool(plan.get("space_id") and plan["space_id"] != ask.space["space_id"]) or kind in (
        "space",
        "wall_crossing",
        "release_request",
        "feature_request",
    )
    return _reply(conn, ask.task, kind, object_id, extra=extra, elsewhere=is_elsewhere)


_NOW = {
    "space": "An agent is working on it there. ",
    "grid": "Its answers are being worked out. ",
    **dict.fromkeys(
        ("skill", "workflow"), "It is turned off. Say that, and that only they can turn it on, on that page. "
    ),
}


_MADE = {
    "space": ("new session", "/spaces/{id}", "select name as title, space_id from space where space_id = %s"),
    SCENARIO_KIND: (
        "copy",
        "/scenarios/{id}",
        "select title, space_id from artifact where artifact_id = %s and deleted_at is null",
    ),
    DIAGRAM_KIND: (
        "copy",
        "/diagrams/{id}",
        "select title, space_id from artifact where artifact_id = %s and deleted_at is null",
    ),
    "artifact": (
        "copy",
        "/spaces/{space}/artifacts/{id}",
        "select coalesce(nullif(title, ''), name) as title, name, kind as artifact_kind, space_id from artifact where artifact_id = %s and deleted_at is null",
    ),
    "grid": ("review grid", "/grids/{id}", "select title, space_id from grid where grid_id = %s"),
    "skill": (
        "draft",
        "/skills/{id}",
        "select name as title, slug, null as space_id from skill where skill_id = %s",
    ),
    "workflow": (
        "draft",
        "/workflows/{id}",
        "select name as title, null as space_id from workflow_agent where workflow_id = %s",
    ),
    "message": (
        "post",
        "/spaces/{space}/messages/{id}",
        "select '' as title, space_id from message where message_id = %s",
    ),
}


def _typed_ids_for_made(kind: str, object_id: str, row: dict) -> dict[str, Any]:
    """Structured parameter IDs derived deterministically from the made object (immutable across replays — L2)."""
    params: dict[str, Any] = {"kind": kind, "id": object_id}
    if row.get("space_id"):
        params["space_id"] = row["space_id"]
    if kind == "space":
        params["space_id"] = object_id
    elif kind == SCENARIO_KIND:
        params["artifact_id"] = object_id
        params["scenario_id"] = object_id
    elif kind == DIAGRAM_KIND:
        params["artifact_id"] = object_id
        params["diagram_id"] = object_id
    elif kind == "artifact":
        params["artifact_id"] = object_id
        if row.get("name"):
            params["name"] = row["name"]
        if row.get("artifact_kind"):
            params["artifact_kind"] = row["artifact_kind"]
    elif kind == "grid":
        params["grid_id"] = object_id
    elif kind == "skill":
        params["skill_id"] = object_id
        if row.get("slug"):
            params["slug"] = row["slug"]
    elif kind == "workflow":
        params["workflow_id"] = object_id
    elif kind == "message":
        params["message_id"] = object_id
    return params


def _reply(
    conn,
    task: dict,
    kind: str,
    object_id: str,
    *,
    extra: dict[str, Any] | None = None,
    elsewhere: bool = False,
) -> dict:
    """What the agent hears. Where others read along it isn't given the name of something in another room to repeat."""
    asked_in = conn.execute("select * from space where space_id = %s", (task["space_id"],)).fetchone()
    alone = is_alone(conn, asked_in)
    if kind in _MADE:
        called, link, look_up = _MADE[kind]
        row = conn.execute(look_up, (object_id,)).fetchone()
        if not row:
            raise HTTPException(404, "this was made, and has been deleted since")
        out = {"link": link.format(id=object_id, space=row["space_id"])}
        working = _NOW.get(kind, "")
        if row["space_id"] != task["space_id"] and not alone:
            return {
                **out,
                "note": (
                    f"Done. {working}Others read this room: say only that it is ready, with the link as [your {called}](link), and "
                    "name neither the other room nor what it is about."
                ),
            }
        title = {"title": row["title"]} if row.get("title") else {}
        typed = _typed_ids_for_made(kind, object_id, row)
        safe_extra = dict(extra or {})
        src_space = safe_extra.pop("source_space_id", None)
        if not alone and src_space and src_space != task["space_id"]:
            safe_extra.pop("source_artifact_id", None)
        return {
            **typed,
            **title,
            **out,
            **safe_extra,
            "note": f"Done. {working}Give the person the link as [{'title' if title else f'your {called}'}](link).",
        }
    extra_space = (extra or {}).get("space_id")
    if not alone and (elsewhere or (extra_space and extra_space != task["space_id"])):
        return {
            "ok": True,
            "kind": kind,
            "id": object_id,
            "note": "Done. Others read this room: say only that it is ready, and name neither the other room nor its details.",
        }
    return {"ok": True, "kind": kind, "id": object_id, **(extra or {})}
