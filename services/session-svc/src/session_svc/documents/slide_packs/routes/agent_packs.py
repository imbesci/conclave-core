from __future__ import annotations

from typing import Any

from conclave_db import Database
from fastapi import APIRouter, HTTPException

from session_svc.config.tool_policy import check_tool_policy_allowed
from session_svc.documents.slide_packs.serializing import _batch_scope_labels, _serialize_pack_core
from session_svc.documents.slide_packs.task_packs import _effective_default_pack_id, _visible_packs_for_task
from session_svc.documents.slide_packs.validation import (
    _SCOPE_RANK,
    MAX_PACKS_IN_CONTEXT,
    SandboxOrAgentsOrCoreCaller,
)
from session_svc.files.room_files import active_task


def add_agent_packs_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/tasks/{task_id}/slide-packs")
    def list_task_slide_packs(
        task_id: str,
        for_prompt: bool = False,
        _=SandboxOrAgentsOrCoreCaller,
    ) -> list[dict[str, Any]]:
        """Compact catalog of visible, permitted corporate slide packs for an active task.

        When `for_prompt=True` (harness system prompt injection), only packs with public/unrestricted labels
        are returned (matching `skills.py`), so labelled metadata never enters the model context unlogged (H3).
        """
        with db.tx() as conn:
            task, space, min_ep, permitted = active_task(conn, task_id)
            if all(
                check_tool_policy_allowed(conn, task, space, tname) is not None
                for tname in (
                    "sandbox.office_create",
                    "sandbox.office_slide_packs",
                    "sandbox.office_slide_pack_inspect",
                )
            ):
                return []
            packs = _visible_packs_for_task(conn, task, space, min_ep=min_ep, permitted=permitted)
            if not packs:
                return []
            eff_def = _effective_default_pack_id(packs)
            if for_prompt:
                anybody = {
                    r["label_id"]
                    for r in conn.execute(
                        "select label_id from label where any_of = '{}' and all_of = '{}' and none_of = '{}'"
                    ).fetchall()
                }
                packs = [p for p in packs if set(p.get("label_ids") or []) <= anybody]
                if not packs:
                    return []
            packs.sort(
                key=lambda p: (
                    0 if p["pack_id"] == eff_def else 1,
                    _SCOPE_RANK.get(str(p.get("scope")), 9),
                    0 if p.get("is_default") else 1,
                    -(p["updated_at"].timestamp() if hasattr(p.get("updated_at"), "timestamp") else 0.0),
                    str(p.get("pack_id") or ""),
                )
            )
            chosen = packs[:MAX_PACKS_IN_CONTEXT]
            maps = _batch_scope_labels(conn, chosen)
            return [
                _serialize_pack_core(p, maps=maps, include_catalog=False, effective_default_id=eff_def)
                for p in chosen
            ]

    @router.get("/v1/tasks/{task_id}/slide-packs/resolve")
    def resolve_task_slide_pack(
        task_id: str,
        ref: str | None = None,
        _=SandboxOrAgentsOrCoreCaller,
    ) -> dict[str, Any]:
        """Resolve a specific slide pack (by `pack_id` or `slug`) or the task's effective default (`ref=None`)."""
        with db.tx() as conn:
            task, space, min_ep, permitted = active_task(conn, task_id)
            if all(
                check_tool_policy_allowed(conn, task, space, tname) is not None
                for tname in (
                    "sandbox.office_create",
                    "sandbox.office_mutate",
                    "sandbox.office_slide_pack_inspect",
                )
            ):
                raise HTTPException(404, "no matching slide pack available")
            packs = _visible_packs_for_task(conn, task, space, min_ep=min_ep, permitted=permitted)
            if not packs:
                raise HTTPException(404, "no matching slide pack available")
            eff_def = _effective_default_pack_id(packs)
            chosen: dict[str, Any] | None = None
            clean_ref = (ref or "").strip()
            if not clean_ref:
                if eff_def:
                    chosen = next((p for p in packs if p["pack_id"] == eff_def), None)
            else:
                chosen = next((p for p in packs if p["pack_id"] == clean_ref), None)
                if chosen is None:
                    ref_low = clean_ref.lower()
                    chosen = next((p for p in packs if p["slug"].lower() == ref_low), None)
                if chosen is None:
                    ref_low = clean_ref.lower()
                    chosen = next((p for p in packs if p["name"].strip().lower() == ref_low), None)
            if chosen is None:
                raise HTTPException(404, "no matching slide pack available")
            maps = _batch_scope_labels(conn, [chosen])
            return _serialize_pack_core(
                chosen,
                maps=maps,
                include_catalog=True,
                include_uris=True,
                effective_default_id=eff_def,
            )
