from __future__ import annotations

import hashlib
import logging
import os
import re
from typing import Any

from fastapi import HTTPException

_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


log = logging.getLogger("conclave.scim")


def _scim_lock_key(tag: str) -> int:
    return int.from_bytes(hashlib.sha256(tag.encode("utf-8")).digest()[:8], "big", signed=True)


def _valid_scim_oid(raw: Any) -> str | None:
    """Only accept RFC 4122 UUIDs (Entra objectId) for external_oid binding; ignore default mailNickname strings (B4)."""
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    return s.lower() if _UUID_RE.fullmatch(s) else None


def _single_email_domain() -> str | None:
    raw = os.environ.get("CONCLAVE_EMAIL_DOMAIN", "").strip().lower()
    domains = [d.strip() for d in raw.split(",") if d.strip()]
    return domains[0] if len(domains) == 1 else None


def _normalize_scim_new_pid(raw_id: str) -> tuple[str, str | None]:
    """Return (principal_id, normalized_upn) for a new SCIM user.

    Only strips `@domain` when CONCLAVE_EMAIL_DOMAIN specifies a single matching domain (B3);
    preserves full `local@domain` on `upn` so Entra sign-in correlates even when core has no domain set (B5).
    """
    raw = raw_id.strip()
    if "@" not in raw:
        return raw, None
    local, _, domain = raw.partition("@")
    norm_local = local.strip().lower()
    norm_domain = domain.strip().lower()
    norm_upn = f"{norm_local}@{norm_domain}" if (norm_local and norm_domain) else None
    single_dom = _single_email_domain()
    if single_dom and norm_domain == single_dom and norm_local:
        return norm_local, norm_upn
    return (norm_upn or raw), norm_upn


def _assert_oid_available(conn, pid: str, ext_oid: str) -> None:
    """Return 409 (never 500) if another principal already owns this Entra object ID (B4, LOW-1, LOW-3)."""
    other = conn.execute(
        "select principal_id from principal where external_oid = %s and principal_id <> %s",
        (ext_oid, pid),
    ).fetchone()
    if other:
        raise HTTPException(409, "externalId is already bound to a different principal")


def _assert_can_rebind_oid(prior: dict | None, ext_oid: str) -> None:
    """N1: Never overwrite external_oid of a principal that has already signed in via Entra ID (409)."""
    if (
        prior is not None
        and prior.get("external_oid")
        and prior["external_oid"] != ext_oid
        and int(prior.get("last_entra_iat") or 0) > 0
    ):
        raise HTTPException(
            409, "cannot reassign externalId of a principal that has already signed in via Entra ID"
        )
