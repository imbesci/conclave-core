from __future__ import annotations

from typing import Any

from session_svc.identity.scim.schemas import CONCLAVE_EXT_SCHEMA, SCIM_GROUP_SCHEMA, SCIM_USER_SCHEMA


def _scim_user_resource(p: dict, groups: list[str], barriers: list[str] | None = None) -> dict:
    b_list = sorted(barriers) if barriers is not None else ([p["barrier"]] if p.get("barrier") else [])
    res: dict[str, Any] = {
        "schemas": [SCIM_USER_SCHEMA, CONCLAVE_EXT_SCHEMA],
        "id": p["principal_id"],
        "userName": p["principal_id"],
        "displayName": p["display_name"],
        "active": bool(p.get("active", True)),
        "groups": [{"value": g} for g in groups],
        CONCLAVE_EXT_SCHEMA: {
            "barrier": p.get("barrier"),
            "barriers": b_list,
            "canAct": bool(p.get("can_act", True)),
            "isCompliance": bool(p.get("is_compliance", False)),
        },
    }
    if p.get("external_oid"):
        res["externalId"] = p["external_oid"]
    return res


def _scim_group_resource(g: dict, member_ids: list[str]) -> dict:
    return {
        "schemas": [SCIM_GROUP_SCHEMA],
        "id": g["group_id"],
        "displayName": g["display_name"],
        "members": [{"value": m} for m in member_ids],
    }
