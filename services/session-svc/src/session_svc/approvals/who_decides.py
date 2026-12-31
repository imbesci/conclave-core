from __future__ import annotations

from itertools import combinations

from session_svc.access.permissions import role_holders
from session_svc.approvals.approval_cards import step_by
from session_svc.approvals.confirmations import FOR_THE_PERSON, IN_ROOM, role_step_blocked
from session_svc.approvals.stages import can_decide_approval_stage


def _may_act(conn, principal_id: str) -> bool:
    row = conn.execute("select can_act from principal where principal_id = %s", (principal_id,)).fetchone()
    return bool(row and row["can_act"])


def people_for(conn, stage: dict, space_id: str) -> list[str]:
    """Whoever a step is meant for by its kind alone; whether each may decide it is for ``can_decide_approval_stage``."""
    role, scope = stage.get("role"), str(stage.get("division_id") or "*")
    if role == "access_role":
        return role_holders(conn, stage["role_id"], stage.get("division_id"))
    if role in IN_ROOM:
        rows = conn.execute(
            "select principal_id from space_member where space_id = %s order by principal_id", (space_id,)
        )
    else:
        rows = conn.execute(
            "select distinct principal_id from principal_permission where permission = %s and scope_id in ('*', %s) order by 1",
            ("approvals.compliance" if role == "compliance" else "approvals.division", scope),
        )
    return [r["principal_id"] for r in rows.fetchall()]


def nobody_for(conn, approval: dict, *, task: dict) -> str | None:
    """What to tell the person when the open steps after theirs can't all be decided by different people.

    Looks at the steps meant for a role, and at every step of what an agent does for somebody in Conclave.
    """
    stages, approver = approval.get("stages") or [], approval["approver"]
    used = {s["decided_by"] for s in stages if s.get("decided_by")}
    open_steps = [s for s in stages if s.get("status") != "approved"]
    every = approval.get("tool") in FOR_THE_PERSON
    steps = [s for s in open_steps if s["role"] == "access_role" or (every and s["role"] != "requester")]
    if not steps:
        return None
    service = conn.execute(
        "select is_service from principal where principal_id = %s", (task["requested_by"],)
    ).fetchone()
    first = next((s for s in open_steps if s["role"] != "compliance"), None)
    able: list[set[str]] = []
    for s in steps:
        must_act = service["is_service"] and not approval.get("authorized_by") and s is first
        people: set[str] = set()
        for p in people_for(conn, s, task["space_id"]):
            if p == approver or p in used or (must_act and not _may_act(conn, p)):
                continue
            if s["role"] == "access_role":
                able_to = role_step_blocked(conn, approval, s, p, task=task) is None
            else:
                able_to = can_decide_approval_stage(conn, {**approval, "stages": [s], "current_stage": 0}, p)[
                    0
                ]
            if able_to:
                people.add(p)
                if len(people) == len(steps):
                    break
        if not people and s["role"] != "access_role":
            return (
                f"This also needs approval from {step_by(s)}, and there is nobody else who can give it and may read it. "
                "Nothing was done."
            )
        if not people:
            return (
                f"This also needs approval from somebody else with the role {s['role_name']}, and nobody who may read it "
                "holds that role here. Nothing was done."
            )
        able.append(people)
    if any(len(set().union(*some)) < n for n in range(2, len(able) + 1) for some in combinations(able, n)):
        return (
            "This needs approval from more people than can give the approvals it asks for. Nothing was done."
        )
    return None
