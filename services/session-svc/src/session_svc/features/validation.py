from __future__ import annotations

from typing import Any

from session_svc.approvals.stage_approval import can_decide_staged_request, validate_target_list
from session_svc.approvals.stage_approval import principal_matches_target as _stage_matches_target
from session_svc.approvals.stage_approval import resolve_target_principals as _stage_resolve_principals
from session_svc.features.catalog import DEFAULT_APPROVAL_POLICY, VALID_OWNER_KINDS, VALID_STAGE_KINDS


def validate_owners(conn, owners: list[dict[str, Any]]) -> list[dict[str, str]]:
    return validate_target_list(
        conn,
        owners,
        allowed_kinds=VALID_OWNER_KINDS,
        min_items=1,
        max_items=20,
        dedupe=True,
        list_name="owners",
    )


def validate_approval_policy(conn, policy: dict[str, Any]) -> dict[str, Any]:
    raw_stages = policy.get("enable_stages")
    if raw_stages is None:
        raw_stages = DEFAULT_APPROVAL_POLICY["enable_stages"]
    stages = validate_target_list(
        conn,
        raw_stages,
        allowed_kinds=VALID_STAGE_KINDS,
        min_items=0,
        max_items=4,
        id_optional_kinds=("owner",),
        entity_prefix="stage",
        list_name="enable_stages",
    )
    reminder_hours = int(policy.get("reminder_hours", 24))
    ttl_hours = int(policy.get("ttl_hours", 168))
    if not (1 <= reminder_hours <= 720):
        raise ValueError("reminder_hours must be between 1 and 720")
    if not (1 <= ttl_hours <= 2160):
        raise ValueError("ttl_hours must be between 1 and 2160")
    return {
        "enable_stages": stages,
        "disable_requires_approval": bool(policy.get("disable_requires_approval", False)),
        "allow_owner_self_approve": bool(policy.get("allow_owner_self_approve", True)),
        "reminder_hours": reminder_hours,
        "ttl_hours": ttl_hours,
    }


def principal_matches_target(
    conn, principal_id: str, target: dict[str, Any], owners: list[dict[str, Any]]
) -> bool:
    return _stage_matches_target(conn, principal_id, target, owners=owners)


def is_feature_owner(conn, principal_id: str, flag: dict[str, Any]) -> bool:
    owners = flag.get("owners") or []
    return any(principal_matches_target(conn, principal_id, o, owners) for o in owners)


def resolve_target_principals(conn, target: dict[str, Any], owners: list[dict[str, Any]]) -> list[str]:
    return _stage_resolve_principals(conn, target, owners=owners)


def can_decide_feature_stage(
    conn,
    req_row: dict[str, Any],
    flag: dict[str, Any],
    principal_id: str,
) -> tuple[bool, str | None]:
    policy = flag.get("approval_policy") or DEFAULT_APPROVAL_POLICY
    return can_decide_staged_request(
        conn,
        req_row,
        principal_id,
        allow_self_approve=bool(policy.get("allow_owner_self_approve", True)),
        self_approve_owner_only=True,
        owners=flag.get("owners") or [],
        self_deny_msg="separation of duties: requester cannot approve their own feature change",
    )
