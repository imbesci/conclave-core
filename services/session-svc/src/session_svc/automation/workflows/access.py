from __future__ import annotations

from conclave_labels import label_set_readable

from session_svc.access.permissions import can, can_any
from session_svc.agents.skills.access import may_read_draft


def _can_view_workflow(conn, wf: dict, viewer: str) -> bool:
    if wf["scope"] == "template":
        if not wf.get("division_id"):
            return True
        if can_any(conn, viewer, "automations.manage", "audit.view", division_id=wf["division_id"]):
            return True
        div = conn.execute(
            "select group_ids from division where division_id = %s", (wf["division_id"],)
        ).fetchone()
        if not div:
            return False
        user_groups = {
            r["group_id"]
            for r in conn.execute(
                "select group_id from principal_group where principal_id = %s", (viewer,)
            ).fetchall()
        }
        return bool(set(div["group_ids"] or []) & user_groups)
    if wf["scope"] == "user":
        return wf.get("owner_principal_id") == viewer and may_read_draft(conn, wf, viewer)
    if wf["scope"] == "space":
        if not wf.get("space_id"):
            return False
        return bool(
            conn.execute(
                "select 1 from space_member where space_id = %s and principal_id = %s",
                (wf["space_id"], viewer),
            ).fetchone()
        )
    if wf["scope"] == "division":
        if can_any(conn, viewer, "automations.manage", "audit.view", division_id=wf.get("division_id")):
            return True
        return bool(
            wf.get("space_id")
            and conn.execute(
                "select 1 from space_member where space_id = %s and principal_id = %s",
                (wf["space_id"], viewer),
            ).fetchone()
        )
    return False


def _can_manage_workflow(conn, wf: dict, actor: str) -> bool:
    if wf["scope"] == "user":
        return wf.get("owner_principal_id") == actor and may_read_draft(conn, wf, actor)
    if wf["scope"] == "space":
        return wf.get("owner_principal_id") == actor and bool(
            wf.get("space_id")
            and conn.execute(
                "select 1 from space_member where space_id = %s and principal_id = %s",
                (wf["space_id"], actor),
            ).fetchone()
        )
    return can(conn, actor, "automations.manage", wf.get("division_id"))


def _viewer_space_floor(conn, space_id: str | None, viewer: str) -> tuple[bool, str, int]:
    """Return ``(is_member, space_kind, min_epoch)`` for ``viewer`` in ``space_id``."""
    if not space_id:
        return False, "", 0
    row = conn.execute(
        """select s.kind, sm.joined_epoch
           from space s
           left join space_member sm on sm.space_id = s.space_id and sm.principal_id = %s
           where s.space_id = %s""",
        (viewer, space_id),
    ).fetchone()
    if not row or row.get("joined_epoch") is None:
        return False, (row["kind"] if row else ""), 0
    min_ep = int(row["joined_epoch"]) if row["kind"] == "private" else 0
    return True, row["kind"], min_ep


def _filter_run_for_viewer(
    run: dict,
    *,
    is_member: bool,
    space_kind: str,
    min_epoch: int,
    mine: set[int],
) -> dict | None:
    """Apply membership, private-room joined_epoch, and IFC label filtering to a workflow_run row (H4)."""
    if not is_member:
        return {**run, "summary": "", "error": ""}
    if space_kind == "private" and (run.get("epoch") is None or int(run["epoch"]) < min_epoch):
        return None
    if not label_set_readable(run.get("label_ids") or [], mine):
        return {**run, "summary": ""}
    return run
