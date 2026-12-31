from __future__ import annotations

from datetime import datetime
from typing import Any

from session_svc.access.permissions import can, can_any
from session_svc.features.catalog import DEFAULT_APPROVAL_POLICY
from session_svc.features.validation import can_decide_feature_stage, is_feature_owner
from session_svc.notifications.event_notices.settling import settle_feature_request
from session_svc.notifications.notify import notify


def _expire(conn, row: dict[str, Any]) -> dict[str, Any]:
    request_id = row["request_id"]
    updated = conn.execute(
        """
        update feature_change_request
        set status = 'expired', decision_reason = 'Approval window expired', updated_at = now()
        where request_id = %s
        returning *
        """,
        (request_id,),
    ).fetchone()
    settle_feature_request(conn, request_id, "Ran out of time")
    flag = conn.execute("select * from feature_flag where feature_key = %s", (row["feature_key"],)).fetchone()
    if flag:
        notify(
            conn,
            [row["requested_by"]],
            kind="approval.decided",
            severity="info",
            title=f"Feature request expired: {flag['display_name']}",
            body="No decision was recorded before the approval window elapsed.",
            link="/admin/features",
            dedupe_key=f"feat_exp:{request_id}",
            source={"feature_request_id": request_id, "feature_key": flag["feature_key"]},
        )
    return updated


def _needs_approval(
    conn,
    flag: dict[str, Any],
    *,
    actor: str,
    action: str,
    effect: str | None,
    scope_kind: str | None,
    scope_id: str | None,
    scheduled_for: datetime | None,
    expires_at: datetime | None,
) -> tuple[bool, list[dict[str, Any]]]:
    """Decide whether a change requires the approval workflow and return the snapshotted stage list."""
    policy = flag.get("approval_policy") or DEFAULT_APPROVAL_POLICY
    is_owner = is_feature_owner(conn, actor, flag)
    is_owner_or_gov = is_owner or can(conn, actor, "features.govern")

    is_disabling = action == "disable" or (action == "set_rule" and effect == "deny")
    if action == "remove_rule" and scope_kind and scope_id:
        existing_rule = conn.execute(
            "select effect from feature_flag_rule where feature_key = %s and scope_kind = %s and scope_id = %s",
            (flag["feature_key"], scope_kind, scope_id),
        ).fetchone()
        if existing_rule and existing_rule["effect"] == "allow":
            is_disabling = True

    stages_cfg = list(policy.get("enable_stages") or [])
    if is_disabling and not policy.get("disable_requires_approval", False):
        if is_owner_or_gov:
            return False, []
        stages_cfg = stages_cfg or [{"kind": "owner", "label": "Feature owner"}]

    if not stages_cfg:
        if is_owner_or_gov:
            return False, []
        stages_cfg = [{"kind": "owner", "label": "Feature owner"}]

    if (
        len(stages_cfg) == 1
        and stages_cfg[0].get("kind") == "owner"
        and bool(policy.get("allow_owner_self_approve", True))
        and is_owner
    ):
        return False, []

    snapped = [
        {
            "stage": i + 1,
            "kind": st["kind"],
            **({"id": st["id"]} if st.get("id") else {}),
            "label": st.get("label")
            or st.get("id")
            or ("Feature owner" if st["kind"] == "owner" else st["kind"]),
            "status": "pending",
            "decided_by": None,
            "decided_at": None,
        }
        for i, st in enumerate(stages_cfg)
    ]
    return True, snapped


def _enrich_request(
    conn,
    r: dict[str, Any],
    flags_by_key: dict[str, dict[str, Any]],
    viewer: str | None = None,
) -> dict[str, Any]:
    flag = flags_by_key.get(r["feature_key"])
    can_decide = False
    why_not = None
    if viewer and flag and r.get("status") == "pending":
        can_decide, why_not = can_decide_feature_stage(conn, r, flag, viewer)
    return {
        **r,
        "feature_name": flag["display_name"] if flag else r["feature_key"],
        "feature_category": flag["category"] if flag else "",
        "can_decide": can_decide,
        **({"why_not": why_not} if why_not else {}),
    }


def _has_compliance_stage(policy: dict[str, Any]) -> bool:
    for st in policy.get("enable_stages") or []:
        if st.get("kind") == "role" and st.get("id") == "compliance_admin":
            return True
        if st.get("kind") == "permission" and st.get("id") in ("approvals.compliance", "policies.compliance"):
            return True
    return False


def _may_request_change(
    conn,
    actor: str,
    flag: dict[str, Any],
    *,
    scope_kind: str | None,
    scope_id: str | None,
) -> bool:
    """Restrict feature change requests to governors, safety admins, owners, or division admins for their division (M3)."""
    if is_feature_owner(conn, actor, flag):
        return True
    if can_any(conn, actor, "features.govern", "safety.pause", "policies.compliance"):
        return True
    return bool(
        scope_kind == "division" and scope_id and can(conn, actor, "divisions.settings", division_id=scope_id)
    )
