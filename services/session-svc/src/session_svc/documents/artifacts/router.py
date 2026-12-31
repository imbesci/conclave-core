"""Versioned interactive artifacts (charts, HTML/SVG/Mermaid/Markdown, Office versions) and anchored review comments.

Security & IFC invariants:
* Every interactive artifact created or revised by an agent inherits the task's authoritative `read_log` taint
  `label_ids` (plus monotonic union with parent labels on revision — taint can NEVER be stripped).
* On revision, parent taint is committed to `read_log` BEFORE applying surgical edits so failed probes can never
  read content without taint (M3).
* Every inline payload AND all metadata fields are scanned against credential patterns (with HTML-entity decoding
  and stateful tag stripping matching sandbox DLP parity) plus live `platform_config.export_deny_regex` (H5).
* Private-room `joined_epoch` bounds, `space_member` checks, and `viewer_permitted` label checks are enforced on
  detail reads, version histories, anchored comments (checking BOTH comment AND anchored artifact!), human
  save-back versions, and agent revision preflight checks (C1, C2, H4).
* Every mutation records transaction-local `conclave.actor` for WORM audit triggers and broadcasts a live event.
"""

from __future__ import annotations

from fastapi import APIRouter

from session_svc.documents.artifacts.routes.agent_artifacts import add_agent_artifacts_routes
from session_svc.documents.artifacts.routes.agent_revisions import add_agent_revisions_routes
from session_svc.documents.artifacts.routes.human_versions import add_human_versions_routes


def build_artifacts_router(db, _space_fn) -> APIRouter:
    router = APIRouter()
    add_agent_artifacts_routes(router, db)
    add_agent_revisions_routes(router, db)
    add_human_versions_routes(router, db)
    return router
