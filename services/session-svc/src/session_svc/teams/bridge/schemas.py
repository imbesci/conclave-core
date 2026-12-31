from __future__ import annotations

import hashlib
import hmac
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, Field

from session_svc.access.permissions import can


def _sanitize_binding(
    row: dict,
    *,
    include_secret: bool = False,
    can_manage: bool = True,
    confirmed_links: list[dict] | None = None,
    viewer: str | None = None,
) -> dict:
    out = dict(row)
    if not include_secret:
        out.pop("signing_secret", None)
    user_map = out.get("allowed_external_users") or {}
    out["mapped_user_count"] = len(user_map)
    out["can_manage"] = can_manage
    confirmed_pairs = {
        (x.get("external_user_id"), x.get("principal_id"))
        for x in (confirmed_links or [])
        if x.get("principal_id")
    }
    if confirmed_links is not None:
        out["confirmed_users"] = sorted({x["principal_id"] for x in confirmed_links if x.get("principal_id")})
    if viewer:
        my_ext_ids = sorted(ext for ext, pid in user_map.items() if pid == viewer)
        out["my_confirmed_links"] = [ext for ext in my_ext_ids if (ext, viewer) in confirmed_pairs]
        out["my_pending_links"] = [ext for ext in my_ext_ids if (ext, viewer) not in confirmed_pairs]
    if not can_manage:
        out["webhook_url"] = ""
        out["allowed_external_users"] = {}
        out.pop("confirmed_users", None)
    return out


def _can_manage_space_bridge(conn, space: dict, actor: str) -> bool:
    if space["kind"] == "personal":
        return False
    if space["kind"] == "division":
        div_id = space.get("division_id")
        return can(conn, actor, "channels.manage", div_id)
    return (
        conn.execute(
            "select 1 from space_member where space_id = %s and principal_id = %s",
            (space["space_id"], actor),
        ).fetchone()
        is not None
    )


def _runs_relay(conn, space: dict, holder: str | None) -> bool:
    """A platform admin may run one relay for everybody in a division room. Nobody may in a private room."""
    return bool(holder) and space["kind"] == "division" and can(conn, holder, "connectors.manage")


def sign_bridge_payload(secret: str, timestamp: str, raw_body: bytes) -> str:
    """Compute `sha256=<hex>` HMAC over `<timestamp>.<raw_body>` (used by Teams bridge webhooks & tests)."""
    mac = hmac.new(secret.encode("utf-8"), f"{timestamp}.".encode() + raw_body, hashlib.sha256).hexdigest()
    return f"sha256={mac}"


class ChannelBindingIn(BaseModel):
    actor: str
    space_id: str
    provider: Literal["teams"]
    external_channel_id: str = Field(min_length=2, max_length=120)
    external_channel_name: str = Field(default="", max_length=120)
    webhook_url: str = Field(default="", max_length=500)
    allowed_external_users: dict[str, str] = Field(default_factory=dict)
    post_agent_answers: bool = True
    post_approvals: bool = True


class ChannelBindingPatchIn(BaseModel):
    actor: str
    enabled: bool | None = None
    external_channel_name: str | None = Field(default=None, max_length=120)
    webhook_url: str | None = Field(default=None, max_length=500)
    allowed_external_users: dict[str, str] | None = None
    post_agent_answers: bool | None = None
    post_approvals: bool | None = None


class ConfirmLinkIn(BaseModel):
    actor: str
    external_user_id: str = Field(min_length=1, max_length=160)


class RotateSecretIn(BaseModel):
    actor: str


class BridgeCallbackIn(BaseModel):
    binding_id: str
    timestamp: str
    signature: str
    raw_body: str
    external_user_id: str = ""
    action: Literal["approval_decide", "message", "ask"] = "message"
    approval_id: str | None = None
    allow: bool | None = None
    text: str | None = None


def _validate_user_map(conn, space: dict, actor: str, user_map: dict[str, str]) -> dict[str, str]:
    """Validate external_user_id -> Conclave principal_id mapping strictly (C2).

    - Every mapped principal must exist, be active, and not be a service account.
    - Every mapped principal must be a current `space_member` of `space` (exception: `compliance_admin`
      may be mapped on a division space by a `platform_admin` or `compliance_admin`).
    - Non-`compliance_admin` / non-`platform_admin` callers CANNOT map `compliance_admin` or other
      `division_admin` principals (prevents a room member or division admin from forging privileged approvers).
    """
    for_the_firm = can(conn, actor, "channels.manage")
    cleaned: dict[str, str] = {}
    for ext_id, pid in user_map.items():
        ext_k = str(ext_id).strip()
        p_val = str(pid).strip()
        if not ext_k or not p_val:
            continue
        row = conn.execute(
            "select principal_id, active, is_service from principal where principal_id = %s", (p_val,)
        ).fetchone()
        if not row:
            raise HTTPException(400, f"unknown mapped principal {p_val!r}")
        if row.get("is_service"):
            raise HTTPException(400, f"cannot map external user to service principal {p_val!r}")
        if not row.get("active", True):
            raise HTTPException(400, f"cannot map external user to inactive principal {p_val!r}")
        target_is_comp = can(conn, p_val, "approvals.compliance")
        target_is_div_admin = bool(space.get("division_id")) and can(
            conn, p_val, "approvals.division", space["division_id"]
        )
        if p_val != actor and not for_the_firm and (target_is_comp or target_is_div_admin):
            raise HTTPException(
                403, f"not authorized to map privileged principal {p_val!r} onto this channel bridge"
            )
        is_member = (
            conn.execute(
                "select 1 from space_member where space_id = %s and principal_id = %s",
                (space["space_id"], p_val),
            ).fetchone()
            is not None
        )
        if not is_member and not (space["kind"] == "division" and target_is_comp and for_the_firm):
            raise HTTPException(
                403, f"mapped principal {p_val!r} must be a current member of {space['space_id']}"
            )
        cleaned[ext_k] = p_val
    return cleaned


def _sync_self_confirmed_links(conn, binding_id: str, actor: str, user_map: dict[str, str]) -> None:
    """Auto-confirm only the creator's/actor's OWN external_user_id links; prune removed mappings."""
    for ext_id, pid in user_map.items():
        if pid == actor:
            conn.execute(
                """insert into channel_user_link (binding_id, external_user_id, principal_id, confirmed_by)
                       values (%s, %s, %s, %s)
                       on conflict (binding_id, external_user_id) do update
                         set principal_id = excluded.principal_id, confirmed_by = excluded.confirmed_by, confirmed_at = now()""",
                (binding_id, ext_id, pid, actor),
            )
    existing_links = conn.execute(
        "select external_user_id, principal_id from channel_user_link where binding_id = %s",
        (binding_id,),
    ).fetchall()
    for lnk in existing_links:
        if user_map.get(lnk["external_user_id"]) != lnk["principal_id"]:
            conn.execute(
                "delete from channel_user_link where binding_id = %s and external_user_id = %s",
                (binding_id, lnk["external_user_id"]),
            )
