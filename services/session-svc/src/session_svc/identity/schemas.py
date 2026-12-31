from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class GroupIn(BaseModel):
    group_id: str
    display_name: str
    allow_release: bool = False
    dlp_patterns: list[str] | None = Field(default=None, max_length=100)
    sensitivity_labels: list[str] | None = Field(default=None, max_length=100)
    actor: str | None = Field(default=None, max_length=120)


class PrincipalIn(BaseModel):
    principal_id: str
    display_name: str
    barrier: str | None = None
    barriers: list[str] | None = None
    can_act: bool = True
    is_compliance: bool = False
    groups: list[str] = Field(default_factory=list)


class EntraRoleSpec(BaseModel):
    role: Literal["super_admin", "platform_admin", "compliance_admin", "division_admin"]
    scope_id: str = "*"


class EntraSyncIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=120)
    display_name: str = Field(min_length=1, max_length=160)
    external_oid: str = Field(min_length=1, max_length=120)
    upn: str | None = Field(default=None, max_length=240)
    acg_groups: list[str] = Field(default_factory=list, max_length=2000)
    barrier: str | None = None
    barriers: list[str] | None = None
    sync_barrier: bool = False
    roles: list[EntraRoleSpec] = Field(default_factory=list, max_length=50)
    sync_roles: bool = False
    allow_unknown_groups: bool = False
    token_iat: int = Field(default=0, ge=0)
    raw_groups: list[str] | None = Field(default=None, max_length=4000)
    group_cache_ttl_seconds: int = Field(default=0, ge=0, le=1200)
    group_source: Literal["graph", "jwt"] = "jwt"
    lease_token: str = Field(default="", max_length=64)


class EntraGroupLookupIn(BaseModel):
    external_oid: str = Field(min_length=1, max_length=120)
    soft_ttl_seconds: int = Field(default=900, ge=0, le=1200)
    hard_ttl_seconds: int = Field(default=1200, ge=1, le=1200)
    lease_seconds: int = Field(default=30, ge=5, le=120)


class EntraGroupStoreIn(BaseModel):
    external_oid: str = Field(min_length=1, max_length=120)
    principal_id: str | None = Field(default=None, max_length=120)
    raw_groups: list[str] = Field(default_factory=list, max_length=4000)
    ttl_seconds: int = Field(default=30, ge=0, le=300)
    source: Literal["graph", "jwt", "scim"] = "graph"
    negative: bool = False
    release_lease: bool = False
    lease_token: str = Field(default="", max_length=64)
    broadcast_evict: bool = False
