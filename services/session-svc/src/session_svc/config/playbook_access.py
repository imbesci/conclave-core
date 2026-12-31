from __future__ import annotations

from conclave_policy import authorize_join, barrier_conflicts, groups_of, meets_admission

from session_svc.access.permissions import can_any
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings, has_active_wall_crossing


def can_view_playbook(conn, pb: dict, viewer: str) -> bool:
    person = conn.execute("select * from principal where principal_id = %s", (viewer,)).fetchone()
    if not person or not person.get("active", True):
        return False
    if can_any(conn, viewer, "automations.manage", "audit.view", division_id=pb["division_id"]):
        return True
    if pb["space_id"]:
        expire_wall_crossings(conn, space_id=pb["space_id"], principal_id=viewer)
        sp = conn.execute("select * from space where space_id = %s", (pb["space_id"],)).fetchone()
        if not sp:
            return False
        if conn.execute(
            "select 1 from space_member where space_id = %s and principal_id = %s", (pb["space_id"], viewer)
        ).fetchone():
            return True
        if sp["kind"] == "division":
            from conclave_policy import barriers_of, space_member_barriers

            qualifies = meets_admission(groups_of(conn, viewer), sp["admission"])
            barriers = space_member_barriers(conn, sp["space_id"])
            crossed = has_active_wall_crossing(conn, viewer, sp["space_id"])
            person_b = {**dict(person), "barriers": barriers_of(conn, viewer)}
            if (
                qualifies
                and authorize_join(
                    person_b,
                    sp,
                    barriers,
                    qualifies,
                    has_wall_crossing=crossed,
                    conflict_pairs=barrier_conflicts(conn),
                ).allowed
            ):
                return True
        return False
    if pb["division_id"]:
        div = conn.execute(
            "select group_ids from division where division_id = %s", (pb["division_id"],)
        ).fetchone()
        if not div:
            return False
        return bool(set(div["group_ids"] or []) & groups_of(conn, viewer))
    return True


def workflow_for_task(conn, task: dict) -> dict | None:
    """Return the workflow_agent row governing ``task`` when ``task.purpose == 'workflow'``."""
    if not task or task.get("purpose") != "workflow":
        return None
    run_id = task.get("purpose_ref")
    if not run_id and task.get("root_task_id") and task["root_task_id"] != task.get("task_id"):
        root = conn.execute(
            "select purpose, purpose_ref from task where task_id = %s", (task["root_task_id"],)
        ).fetchone()
        if root and root.get("purpose") == "workflow":
            run_id = root.get("purpose_ref")
    if not run_id:
        return None
    return conn.execute(
        """
        select w.*, r.run_id as workflow_run_id, r.untrusted_trigger, r.chain_depth
        from workflow_run r
        join workflow_agent w using (workflow_id)
        where r.run_id = %s
        """,
        (run_id,),
    ).fetchone()
