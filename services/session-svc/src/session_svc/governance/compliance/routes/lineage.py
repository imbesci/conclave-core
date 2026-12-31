from __future__ import annotations

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter

from session_svc.governance.compliance.lineage.subject import Asked
from session_svc.governance.compliance.lineage.tracing import trace_origin


def add_lineage_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/lineage")
    def lineage(
        viewer: str,
        message_id: str | None = None,
        artifact_id: str | None = None,
        task_id: str | None = None,
        approval_id: str | None = None,
        _=EdgeOrCoreCaller,
    ) -> dict:
        """Trace the immutable provenance DAG.

        * Compliance officers (`is_compliance=True`) see full cross-space provenance and labels (and every
          compliance lineage lookup is recorded in `audit_event`).
        * Regular room members ONLY see nodes within their current space (respecting `joined_epoch` and
          `viewer_permitted`); cross-space source task trees, approvals, and release justifications are never leaked.
        """
        asked = Asked(message_id, artifact_id, task_id, approval_id)
        with db.tx() as conn:
            return trace_origin(conn, viewer, asked)
