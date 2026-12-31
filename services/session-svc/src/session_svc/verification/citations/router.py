"""Task source extraction and viewer-entitled click-to-verify citation evidence."""

from __future__ import annotations

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, ServiceCaller
from fastapi import APIRouter

from session_svc.spaces.membership.task_context import _task
from session_svc.verification.citations.evidence import _load_citation_evidence
from session_svc.verification.citations.task_sources import _task_sources


def build_citations_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/tasks/{task_id}/sources")
    def get_task_sources(task_id: str, _=ServiceCaller) -> list[dict]:
        with db.tx() as conn:
            task = _task(conn, task_id)
            return _task_sources(conn, task["root_task_id"])

    @router.get("/v1/citations")
    def get_citation_evidence_query(
        server: str,
        object_ref: str,
        viewer: str,
        message_id: str | None = None,
        task_id: str | None = None,
        _=EdgeOrCoreCaller,
    ) -> dict:
        """Query-parameter citation lookup (C1: immune to URL path-traversal/normalization)."""
        return _load_citation_evidence(db, server, object_ref, viewer, message_id=message_id, task_id=task_id)

    @router.get("/v1/citations/{server}/{object_ref:path}")
    def get_citation_evidence(
        server: str,
        object_ref: str,
        viewer: str,
        message_id: str | None = None,
        task_id: str | None = None,
        _=EdgeOrCoreCaller,
    ) -> dict:
        return _load_citation_evidence(db, server, object_ref, viewer, message_id=message_id, task_id=task_id)

    return router
