from __future__ import annotations

from typing import Any

from session_svc.calculators.library.promotion_requests.target import PromotionTarget


def stages_to_approve(policy: dict[str, Any], target: PromotionTarget) -> list[dict[str, Any]]:
    """The approvals that the policy asks for, none of them given yet. In a private room without a policy of its own,
    any other member may approve."""
    stages = list(policy.get("stages") or [])
    if target.is_private_room and policy.get("policy_id") == "cap_default_space":
        stages = [{"kind": "room_peer", "label": "Room member"}]
    return [
        {
            "stage": number,
            "kind": stage["kind"],
            **({"id": stage["id"]} if stage.get("id") else {}),
            "label": stage.get("label") or stage.get("id") or stage["kind"],
            "status": "pending",
            "decided_by": None,
            "decided_at": None,
        }
        for number, stage in enumerate(stages, start=1)
    ]
