from __future__ import annotations

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter

from session_svc.identity.entra.syncing import sync_entra_person
from session_svc.identity.schemas import EntraSyncIn


def add_entra_sync_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/auth/entra-sync")
    def entra_sync(body: EntraSyncIn, _=EdgeOrCoreCaller) -> dict:
        """Atomically synchronize an Entra ID user's ACG group claims (and optional barrier/app roles) into core.

        Security & concurrency invariants:
        - C1: Strictly binds ``external_oid``; refuses 403 if a matched ``principal_id`` belongs to a different ``oid``.
        - H1: Refuses stale tokens (``token_iat < last_entra_iat`` or older than ``entitlements_updated_at``) from
          widening groups, changing barriers, or granting roles after a newer JWT or SCIM revocation.
        - H2: Never clears an existing non-null information barrier to NULL via Entra token sync.
        - Refuses service principals (``svc:*``) and NEVER reactivates SCIM-deactivated accounts (403).
        - Serializes per-user sync via advisory locks and locks spaces BEFORE updating principal (zero deadlocks,
          zero first-sign-in races, and zero audit noise on unchanged syncs).
        """
        return sync_entra_person(db, body)
