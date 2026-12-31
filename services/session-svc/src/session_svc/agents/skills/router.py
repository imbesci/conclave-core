"""Reusable Prompt Templates & Agent Skills (SKILL.md procedures) with tiered zero-god-mode governance.

Visibility & write rules:
* `global` skills: visible to every active human and agent task; created/edited/deleted ONLY by `platform_admin`.
* `division` skills: visible to active users who hold barrier-valid access to that division and to tasks running
  in a space of that division; created by any active member of that division (overriding an existing global slug
  requires `division_admin` for that division or `platform_admin`); edited/deleted by creator, `division_admin`
  for that division, or `platform_admin`.
* `personal` skills: strictly private to `owner_id` (zero-god-mode: no admin can read, list, edit, or delete
  another user's personal skills!). Exposed to agent tasks and space runs ONLY in the owner's `personal` space.
"""

from __future__ import annotations

from fastapi import APIRouter

from session_svc.agents.skills.routes.agent_skills import add_agent_skills_routes
from session_svc.agents.skills.routes.managing import add_managing_routes


def build_skills_router(db, _space_fn) -> APIRouter:
    router = APIRouter()
    add_managing_routes(router, db)
    add_agent_skills_routes(router, db)
    return router
