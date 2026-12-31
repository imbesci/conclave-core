from __future__ import annotations

from typing import Any

from fastapi import HTTPException

from session_svc.access.permissions import can
from session_svc.memory.change_requests.new_request import (
    Proposal,
    Target,
    approval_stage,
    request_approval,
)
from session_svc.memory.classification import classify_for_division
from session_svc.memory.sharing_barriers import member_divisions


def publish_to_division(conn, proposal: Proposal, division_id: str | None) -> dict[str, Any]:
    """Ask one of the division's memory managers to publish an unlabelled, trusted memory to the division."""
    division = _check_division(conn, proposal, division_id)
    manager = approval_stage("permission", f"{division['display_name']} memory manager", id="memory.manage")
    target = Target(
        scope="division", division_id=division_id, label_ids=[], epoch=None, approval_stage=manager
    )
    return request_approval(conn, "publish_division", proposal, target)


def _check_division(conn, proposal: Proposal, division_id: str | None):
    if not division_id:
        raise HTTPException(400, "target_division_id is required")
    division = conn.execute("select * from division where division_id = %s", (division_id,)).fetchone()
    if not division:
        raise HTTPException(404, "unknown division")
    if division_id not in member_divisions(conn, proposal.actor) and not can(
        conn, proposal.actor, "memory.manage", division_id
    ):
        raise HTTPException(403, "you do not belong to the target division")
    if proposal.memory.get("label_ids"):
        raise HTTPException(
            403,
            "Labelled or restricted memories cannot be published to a division. Create an unlabelled version first.",
        )
    if proposal.untrusted:
        raise HTTPException(
            403,
            "Untrusted memories derived from external data cannot be published to a division.",
        )
    if classify_for_division(conn, division_id, proposal.texts, actor=proposal.actor):
        raise HTTPException(
            403,
            "DLP classified restricted content in this memory; labelled memories cannot be published to a division.",
        )
    return division
