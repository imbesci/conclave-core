"""Scoped Corporate PowerPoint Slide Pack Registry (global / division / group / space).

Organizations can register 1..N corporate `.pptx`/`.potx` slide packs with optional brand logos, custom fonts,
usage guidance (`when_to_use`), and pre-indexed OOXML catalogs (theme colors, fonts, masters, layouts, sample slides,
and accessibility-labeled corporate icons), and set a default pack globally or for any division, group, or space.

Security & IFC invariants:
* Every stored asset URI (`template_uri`, `logo_*_uri`, `fonts[*].uri`) is validated to lie strictly inside
  `CONCLAVE_ARTIFACT_BASE` (`file://` with empty netloc, or `s3://` matching bucket/prefix).
* Labels (`label_ids`) are derived strictly server-side from scope (`division` admission groups, `group` id, or
  `space` upload labels); callers never supply labels.
* Visibility enforces strict Scope x Room zero-leakage (matching `calculator_library.visible_library_for_task`):
  - `global`: visible everywhere when enabled.
  - `division`: visible to barrier-valid division members; in private rooms ONLY when ALL active non-service members
    hold barrier-valid access to that division.
  - `group`: visible to group members; in division/private rooms ONLY when ALL active non-service members belong to
    that group (and within division groups for division spaces).
  - `space`: visible only in that space, respecting private-room `joined_epoch` (`created_epoch >= min_ep`).
* `GET /v1/tasks/{task_id}/slide-packs?for_prompt=true` omits non-public-label packs (matching `skills.py`) so
  labelled metadata never enters the model system prompt unlogged; `office_slide_packs` (`for_prompt=false`) and
  `office_create` (`/resolve`) return/apply labelled packs with full IFC read-log & taint tracking.
* Every mutation records transaction-local `conclave.actor` for the `trg_audit_slide_pack` WORM trigger.
"""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter

from session_svc.documents.slide_packs.routes.agent_packs import add_agent_packs_routes
from session_svc.documents.slide_packs.routes.browsing import add_browsing_routes
from session_svc.documents.slide_packs.routes.editing import add_editing_routes


def build_slide_packs_router(db: Database) -> APIRouter:
    router = APIRouter()
    add_browsing_routes(router, db)
    add_editing_routes(router, db)
    add_agent_packs_routes(router, db)
    return router
