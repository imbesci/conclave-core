"""Declarative multi-stage approval policy engine, policy simulator, and runtime tool approval gate."""

from __future__ import annotations

from typing import Any

from conclave_labels import label_set_readable
from conclave_policy import barrier_conflicts, viewer_permitted
from fastapi import HTTPException

from session_svc.access.permissions import role_holders
from session_svc.approvals.tool_approvals.modes import requires_default_approval

CONFIRM_TOOLS: set[str] = {
    "conclave.start_session",
    "conclave.copy_to_room",
    "conclave.create_grid",
    "conclave.post_to_room",
    "conclave.create_room",
    "conclave.invite_member",
    "conclave.fork_room",
    "conclave.update_room",
    "conclave.promote_item",
    "grids.add_columns",
    "grids.add_files",
    "grids.rerun",
    "grids.stop",
    "monitors.update",
    "monitors.resume",
    "monitors.check_now",
    "monitors.follow",
    "monitors.delete",
    "calculators.propose_promotion",
    "workflows.run",
    "memory.pin",
    "memory.unpin",
    "comments.add",
    "comments.resolve",
    "reviews.apply_comments",
    "file_sources.import",
    "digest.mark",
    "notifications.manage",
    "admin.propose_feature_request",
    "compliance.propose_request",
}


FOR_THE_PERSON: set[str] = set(CONFIRM_TOOLS) | {"conclave.save_draft"}


KEPT = ("confirm", "plan", "elsewhere", "content_labels", "content_rooms")


CONFIRMATION = {"policy_id": None, "name": "Your confirmation", "owner_tier": "platform"}


def stage_key(st: dict[str, Any]) -> tuple[str, str, str]:
    """What makes two approval steps the same step."""
    role = str(st.get("role") or "requester")
    div = str(st.get("division_id") or "*") if role in ("division_admin", "access_role") else "*"
    return role, str(st.get("role_id") or "") if role == "access_role" else "", div


def stage_spec(st: dict[str, Any]) -> dict[str, Any]:
    """Only who has to decide a step, without how it stands."""
    role, role_id, div = stage_key(st)
    return {
        "role": role,
        **({"role_id": role_id} if role == "access_role" else {}),
        **({"division_id": div} if role in ("division_admin", "access_role") else {}),
    }


def new_stages(conn, specs: list[dict[str, Any]], *, after: int = 0) -> list[dict[str, Any]]:
    """Open steps for ``specs``, numbered from ``after`` + 1. A chosen role is named, so that a card can say who is needed."""
    names = {
        r["role_id"]: r["name"]
        for r in conn.execute(
            "select role_id, name from access_role where role_id = any(%s)",
            ([s["role_id"] for s in specs if s.get("role_id")],),
        ).fetchall()
    }
    return [
        {
            "stage": after + i,
            **stage_spec(s),
            **(
                {"role_name": names.get(s["role_id"], "a role that no longer exists")}
                if s.get("role_id")
                else {}
            ),
            "status": "pending",
            "decided_by": None,
            "decided_at": None,
        }
        for i, s in enumerate(specs, 1)
    ]


RULE_ASKS_MEMBER = (
    "A rule of that room asks for the approval of another of its members, which can only be given there. "
    "The person can do this in that room themselves."
)


RULE_ASKS_SOURCE = "A rule of a room that this comes from asks for the approval of another of its members, which can only be given there."


RULE_ASKS_HERE = (
    "A rule of this room asks for the approval of another of its members, and this isn't about this room, so nobody else "
    "here may see what they would approve. The person can do it themselves."
)


IN_ROOM = ("peer", "space_member")


def _both_rules(here: dict[str, Any], there: dict[str, Any]) -> dict[str, Any]:
    """What the rules of two of the rooms involved (the one it is asked in, is for, or comes from) ask together, so that none
    can be avoided by asking somewhere else."""
    known = {stage_key(s) for s in here["stages"]}
    ids = {p["policy_id"] for p in here["matched_policies"]}
    ttl = [e["ttl_minutes"] for e in (here, there) if e.get("ttl_minutes")]
    return {
        **here,
        "required": here["required"] or there["required"],
        "stages": [*here["stages"], *(s for s in there["stages"] if stage_key(s) not in known)],
        "matched_policies": [
            *here["matched_policies"],
            *(p for p in there["matched_policies"] if p["policy_id"] not in ids),
        ],
        "ttl_minutes": min(ttl) if ttl else None,
    }


def person_first(tool: str, ev: dict[str, Any], *, conn=None) -> dict[str, Any]:
    """Put the person's own confirmation first where one is always needed (``CONFIRM_TOOLS`` unless unpromoted),
    where a tool has default or promoted approval with no explicit governing policy, or where somebody senior
    decides after them."""
    tool_needs = requires_default_approval(conn, tool) if conn is not None else (tool in CONFIRM_TOOLS)
    must = tool_needs and (tool in CONFIRM_TOOLS or not ev["required"])
    stages = ev["stages"]
    if not must and not any(s["role"] == "access_role" for s in stages):
        return ev
    return {
        **ev,
        "required": True,
        "stages": [{"role": "requester"}, *(s for s in stages if s["role"] != "requester")],
        "matched_policies": [*ev["matched_policies"], *([CONFIRMATION] if must else [])],
    }


def about_elsewhere(approval: dict) -> bool:
    """Whether others in the room may only know that an answer is awaited, not what it is about."""
    return approval.get("tool") in FOR_THE_PERSON and (approval.get("summary") or {}).get("elsewhere", True)


def role_step_blocked(
    conn, approval: dict, stage: dict, principal_id: str, *, task: dict | None = None
) -> str | None:
    """Why this person can't decide a step meant for a role: they must hold it there, and be allowed to read what it is about."""
    if principal_id not in role_holders(conn, str(stage.get("role_id") or ""), stage.get("division_id")):
        return f"stage requires the role {stage.get('role_name') or 'that was chosen for it'}"
    return content_blocked(conn, approval, principal_id, task=task)


def confirmation_blocked(conn, approval: dict, principal_id: str, *, task: dict | None = None) -> str | None:
    """Why this person can't take part in something the agent does for somebody else in Conclave. Other approvals have
    rules of their own for who sees them."""
    return (
        content_blocked(conn, approval, principal_id, task=task)
        if approval.get("tool") in FOR_THE_PERSON
        else None
    )


def content_blocked(conn, approval: dict, principal_id: str, *, task: dict | None = None) -> str | None:
    """Why this person may not read what an approval is about: its labels, or an information barrier to the room it was
    asked in, the room it is for, or a room that its content comes from."""
    from session_svc.access.viewer_access.messages import visible_task
    from session_svc.access.viewer_access.rooms import room_scope
    from session_svc.spaces.membership.task_context import _context_label_set

    task = task or conn.execute("select * from task where task_id = %s", (approval["task_id"],)).fetchone()
    summary = approval.get("summary") or {}
    shown = summary.get("content_labels") or []
    if not label_set_readable(
        {*_context_label_set(conn, task), *shown}, viewer_permitted(conn, principal_id)
    ):
        return "this includes information you may not read"
    rooms = {task["space_id"], *(summary.get("content_rooms") or [])}
    for space_id in sorted(rooms):
        try:
            if space_id == task["space_id"]:
                visible_task(conn, task["task_id"], principal_id)
            else:
                room_scope(conn, space_id, principal_id)
        except HTTPException:
            if _walled_off(conn, space_id, principal_id):
                return "ethical barrier conflict prevents deciding this approval"
    return None


def _walled_off(conn, space_id: str, principal_id: str) -> bool:
    """Whether an information barrier stands between this person and a room they aren't in."""
    from conclave_policy import barriers_of, has_barrier_conflict

    from session_svc.spaces.membership.lookups import _space_barriers

    space = conn.execute("select barriers from space where space_id = %s", (space_id,)).fetchone()
    if not space:
        return False
    mine = barriers_of(conn, principal_id)
    room = [*(space["barriers"] or []), *_space_barriers(conn, space_id)]
    return has_barrier_conflict(mine, room, barrier_conflicts(conn))
