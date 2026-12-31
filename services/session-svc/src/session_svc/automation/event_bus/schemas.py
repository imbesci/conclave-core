from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from session_svc.access.permissions import require_permission


class EventSourceIn(BaseModel):
    actor: str
    source_id: str | None = None
    display_name: str = Field(min_length=2, max_length=120)
    kind: Literal["webhook", "internal", "mcp_poll"] = "webhook"
    auth_mode: Literal["hmac_sha256", "bearer_secret", "none"] = "hmac_sha256"
    signature_header: str = Field(default="X-Conclave-Signature", max_length=64)
    timestamp_header: str = Field(default="", max_length=64)
    trust_level: Literal["external_untrusted", "internal_verified"] = "external_untrusted"
    mapping: dict[str, Any] = Field(default_factory=dict)
    division_id: str | None = None
    allowed_spaces: list[str] | None = Field(default=None, max_length=50)
    enabled: bool | None = None


class EventSourceSecretIn(BaseModel):
    actor: str
    secret: str = Field(min_length=8, max_length=2048)


class BusEventEmitIn(BaseModel):
    task_id: str | None = None
    event_type: str = Field(min_length=2, max_length=96)
    subject_ref: str = Field(default="", max_length=200)
    space_id: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)
    idempotency_key: str = Field(default="", max_length=200)


def _require_event_source_admin(conn, actor: str, division_id: str | None) -> None:
    require_permission(conn, actor, "automations.manage", division_id=division_id)
