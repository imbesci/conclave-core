from __future__ import annotations

from typing import Any

from fastapi import HTTPException
from pydantic import ValidationError

from session_svc.approvals.policy_matching import call_digest
from session_svc.approvals.tool_approvals.modes import requires_default_approval
from session_svc.platform_tools.making.create_grid import _problem
from session_svc.platform_tools.making.inputs import MAX_EACH, START
from session_svc.platform_tools.making.makers import MAKERS, ensure_actions_registered
from session_svc.platform_tools.making.proposals import Ask
from session_svc.platform_tools.task_access import check_person, is_alone
from session_svc.spaces.membership.acting_for import rooms_behind
from session_svc.spaces.membership.task_context import _context_label_set


def canonical(tool: str, args: dict[str, Any]) -> dict[str, Any]:
    """The arguments as they are used, which is what a confirmation is bound to. 422 when they can't be."""
    ensure_actions_registered()
    try:
        dumped = MAKERS[tool].args.model_validate(args).model_dump()
    except ValidationError as exc:
        raise HTTPException(422, _problem(exc)) from None
    if tool == START and not dumped.get("files"):
        dumped.pop("files", None)
    return dumped


def one_at_a_time(conn, root_task_id: str) -> None:
    """Until this transaction ends, no other call from the same request is checked, counted or carried out."""
    conn.execute("select pg_advisory_xact_lock(hashtext(%s))", (f"conclave.agent_made:{root_task_id}",))


def _asked(conn, task: dict, tool: str, args: dict, call_id: str, *, hold: str | None = None) -> Ask:
    """Whom a call is for, if it may be made at all. 4xx otherwise. Nobody joins or leaves the room ``hold`` until this
    transaction ends, and everything checked from here on is as it is then."""
    from session_svc.governance.compliance.wall_crossings import expire_wall_crossings

    expire_wall_crossings(conn, space_id=task["space_id"])
    task = conn.execute("select * from task where task_id = %s", (task["task_id"],)).fetchone()
    if task["status"] != "running":
        raise HTTPException(409, f"task is {task['status']}")
    if hold:
        conn.execute("select 1 from space where space_id = %s for update", (hold,))
    if conn.execute(
        "select 1 from agent_made where task_id = %s and call_id = %s and tool <> %s",
        (task["task_id"], call_id, tool),
    ).fetchone():
        raise HTTPException(409, "that call_id was used for something else already")
    space = conn.execute("select * from space where space_id = %s", (task["space_id"],)).fetchone()
    who = check_person(conn, task, space, tool)
    if requires_default_approval(conn, tool):
        others = conn.execute(
            """select count(*) as n from approval a join task t using (task_id)
               where t.root_task_id = %s and a.tool = %s and a.args_digest <> %s
                 and (a.status = 'approved' or (a.status = 'pending' and coalesce(a.expires_at > now(), true)))""",
            (task["root_task_id"], tool, call_digest(args, call_id)),
        ).fetchone()["n"]
    else:
        others = conn.execute(
            "select count(*) as n from agent_made where root_task_id = %s and tool = %s",
            (task["root_task_id"], tool),
        ).fetchone()["n"]
    if others >= MAX_EACH:
        raise HTTPException(429, f"at most {MAX_EACH} of these from one request")
    return Ask(
        tool,
        task,
        space,
        who,
        MAKERS[tool].args(**args),
        _context_label_set(conn, task),
        is_alone(conn, space),
    )


def propose(conn, task: dict, tool: str, args: dict, call_id: str) -> dict:
    """What the card asks the person to confirm, for the approval to keep. Refuses here what would be refused afterwards."""
    ensure_actions_registered()
    maker, ask = MAKERS[tool], _asked(conn, task, tool, args, call_id)
    before = conn.execute(
        "select summary from approval where task_id = %s and tool = %s and args_digest = %s",
        (task["task_id"], tool, call_digest(args, call_id)),
    ).fetchone()
    plan = before["summary"].get("plan") if before else None
    summary = maker.card(conn, ask, maker.find(conn, ask) if plan is None else plan).summary()
    summary["content_rooms"] = sorted(
        {*(summary.get("content_rooms") or []), *rooms_behind(conn, runs=[ask.task["root_task_id"]])}
    )
    return summary
