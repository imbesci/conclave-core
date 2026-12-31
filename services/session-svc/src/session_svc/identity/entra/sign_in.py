from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any

from fastapi import HTTPException

from session_svc.identity.entitlements import _normalize_barriers
from session_svc.identity.entra_group_cache import _upsert_entra_group_cache_in_tx
from session_svc.identity.schemas import EntraSyncIn


@dataclass(frozen=True)
class SignIn:
    """What the Entra ID token says about the person signing in."""

    body: EntraSyncIn
    principal_id: str
    external_oid: str
    upn: str | None
    barriers: list[str]

    @property
    def lock_tags(self) -> list[str]:
        tags = {f"entra_oid:{self.external_oid}", f"entra_pid:{self.principal_id}"}
        if self.upn:
            tags.add(f"entra_upn:{self.upn}")
        return sorted(tags)

    def as_principal(self, principal_id: str) -> SignIn:
        return replace(self, principal_id=principal_id)

    def remember_raw_groups(self, conn) -> None:
        _upsert_entra_group_cache_in_tx(
            conn,
            ext_oid=self.external_oid,
            pid=self.principal_id,
            raw_groups=self.body.raw_groups,
            ttl_seconds=self.body.group_cache_ttl_seconds,
            group_source=self.body.group_source,
            lease_token=self.body.lease_token,
        )


@dataclass(frozen=True)
class KnownPerson:
    """What we already have about the person; empty at their first sign-in."""

    row: dict[str, Any] | None = None
    barriers: set[str] = field(default_factory=set)
    groups: set[str] = field(default_factory=set)

    @property
    def last_token_iat(self) -> int:
        return int((self.row or {}).get("last_entra_iat") or 0)


def read_sign_in(body: EntraSyncIn) -> SignIn:
    principal_id, external_oid = body.principal_id.strip(), body.external_oid.strip()
    if not principal_id or principal_id.startswith("svc:"):
        raise HTTPException(403, "service principals cannot authenticate via Entra ID")
    if not external_oid:
        raise HTTPException(401, "external_oid is required for Entra ID sign-in")
    return SignIn(
        body=body,
        principal_id=principal_id,
        external_oid=external_oid,
        upn=(body.upn or "").strip().lower() or None,
        barriers=_normalize_barriers(body.barrier, body.barriers) if body.sync_barrier else [],
    )
