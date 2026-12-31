from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from session_svc.approvals.stage_approval import (
    can_decide_staged_request,
    principal_matches_target,
    resolve_target_principals,
    validate_target_list,
)
from session_svc.calculators.library.text_cleaning import VALID_STAGE_KINDS, clean_single_line
from session_svc.notifications.notify import notify


def validate_promotion_stages(conn, stages: list[dict[str, Any]]) -> list[dict[str, str]]:
    return validate_target_list(
        conn,
        stages,
        allowed_kinds=VALID_STAGE_KINDS,
        min_items=1,
        max_items=4,
        id_optional_kinds=("room_peer",),
        label_clean=lambda s: clean_single_line(s, 80),
        list_name="stages",
    )


def resolve_approval_policy(conn, target_scope: str, target_division_id: str | None = None) -> dict[str, Any]:
    """Fetch the effective approval policy for ``target_scope`` (division override first, then firm default)."""
    if target_scope == "division" and target_division_id:
        div_row = conn.execute(
            "select * from calculator_approval_policy where target_scope = 'division' and division_id = %s",
            (target_division_id,),
        ).fetchone()
        if div_row:
            return dict(div_row)
    row = conn.execute(
        "select * from calculator_approval_policy where target_scope = %s and division_id is null",
        (target_scope,),
    ).fetchone()
    if row:
        return dict(row)
    default_stages = (
        [
            {"kind": "role", "id": "platform_admin", "label": "Platform admin"},
            {"kind": "permission", "id": "approvals.compliance", "label": "Compliance"},
        ]
        if target_scope == "global"
        else [{"kind": "permission", "id": "calculators.approve", "label": "Calculator approver"}]
    )
    return {
        "policy_id": f"cap_fallback_{target_scope}",
        "target_scope": target_scope,
        "division_id": None,
        "stages": default_stages,
        "allow_self_approve": False,
        "reminder_hours": 24,
        "ttl_hours": 168,
    }


def _stage_division_context(conn, req_row: dict[str, Any]) -> str | None:
    if req_row.get("target_division_id"):
        return str(req_row["target_division_id"])
    if req_row.get("target_space_id"):
        sp = conn.execute(
            "select division_id from space where space_id = %s", (req_row["target_space_id"],)
        ).fetchone()
        if sp and sp.get("division_id"):
            return str(sp["division_id"])
    return None


def principal_matches_promotion_stage(
    conn,
    principal_id: str,
    stage: dict[str, Any],
    req_row: dict[str, Any],
) -> bool:
    return principal_matches_target(
        conn,
        principal_id,
        stage,
        division_id=_stage_division_context(conn, req_row),
        space_id=req_row.get("target_space_id"),
        scoped_roles=True,
    )


def resolve_promotion_stage_principals(
    conn,
    stage: dict[str, Any],
    req_row: dict[str, Any],
) -> list[str]:
    return resolve_target_principals(
        conn,
        stage,
        division_id=_stage_division_context(conn, req_row),
        space_id=req_row.get("target_space_id"),
        scoped_roles=True,
    )


def can_decide_promotion_stage(
    conn,
    req_row: dict[str, Any],
    principal_id: str,
) -> tuple[bool, str | None]:
    return can_decide_staged_request(
        conn,
        req_row,
        principal_id,
        allow_self_approve=bool(req_row.get("allow_self_approve", False)),
        division_id=_stage_division_context(conn, req_row),
        space_id=req_row.get("target_space_id"),
        scoped_roles=True,
        self_deny_msg="separation of duties: requester cannot approve their own calculator promotion",
    )


def notify_promotion_stage_in_tx(
    conn,
    req_row: dict[str, Any],
    *,
    reminder: bool = False,
) -> list[str]:
    stages = req_row.get("stages") or []
    idx = int(req_row.get("current_stage") or 0)
    if req_row.get("status") != "pending" or idx >= len(stages):
        return []
    stage = stages[idx]
    candidates = resolve_promotion_stage_principals(conn, stage, req_row)
    eligible = [pid for pid in candidates if can_decide_promotion_stage(conn, req_row, pid)[0]]
    if not eligible:
        return []
    prefix = "Reminder: " if reminder else ""
    scope_desc = req_row["target_scope"]
    if req_row.get("target_division_id"):
        scope_desc = f"division {req_row['target_division_id']}"
    elif req_row.get("target_group_id"):
        scope_desc = f"group {req_row['target_group_id']}"
    title = f"{prefix}Calculator approval needed: {req_row['title']}"
    disc_note = " (agent-discoverable)" if req_row.get("desired_agent_discoverable") else ""
    if req_row.get("desired_required_for"):
        disc_note += f", and to require it for {', '.join(req_row['desired_required_for'])}"
    body = f"{req_row['requested_by']} requested to {req_row['request_kind']} '{req_row['title']}' to {scope_desc}{disc_note}."
    if req_row.get("rationale"):
        body += f" Rationale: {req_row['rationale']}"
    dedupe = (
        f"calc_promo_rem:{req_row['request_id']}:s{idx}:{datetime.now(UTC).strftime('%Y%m%d%H')}"
        if reminder
        else f"calc_promo:{req_row['request_id']}:s{idx}"
    )
    return notify(
        conn,
        eligible,
        kind="calculator.approval_requested",
        severity="action",
        title=title,
        safe_title=title,
        body=body,
        link="/inbox",
        dedupe_key=dedupe,
        source={
            "calculator_promotion_id": req_row["request_id"],
            "target_scope": req_row["target_scope"],
            "slug": req_row["target_slug"],
            "stage": idx + 1,
        },
    )
