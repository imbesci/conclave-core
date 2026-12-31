from __future__ import annotations

import hashlib
import json

from conclave_db import Database
from conclave_service import AppCaller, EdgeOrCoreCaller, ServiceIdentity, new_id
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import require_permission
from session_svc.automation.cron import validate_cron as _validate_cron
from session_svc.automation.cron import validate_timezone as _validate_timezone
from session_svc.config.connector_ids import _SLUG_RE
from session_svc.config.identifiers import _VALID_AGENT_ROLES
from session_svc.config.playbook_access import can_view_playbook
from session_svc.config.roles import _is_internal_system_caller, _require_active
from session_svc.spaces.divisions.schemas import PlaybookIn, PlaybookScheduleToggleIn


def _list_playbooks(
    division_id: str | None, space_id: str | None, viewer: str | None, db: Database
) -> list[dict]:
    with db.tx() as conn:
        rows = conn.execute(
            """
                select distinct on (coalesce(division_id, ''), slug) *
                from playbook
                where (%s::text is null or division_id = %s)
                  and (%s::text is null or space_id = %s or space_id is null)
                order by coalesce(division_id, ''), slug, version desc
                """,
            (division_id, division_id, space_id, space_id),
        ).fetchall()
        if not viewer:
            return rows
        return [pb for pb in rows if can_view_playbook(conn, pb, viewer)]


def _create_playbook(body: PlaybookIn, caller: ServiceIdentity, db: Database) -> dict:
    if not _SLUG_RE.fullmatch(body.slug):
        raise HTTPException(400, "slug must be lowercase letters, digits, '-' or '_'")
    if body.role not in _VALID_AGENT_ROLES:
        raise HTTPException(400, f"unknown agent role {body.role!r}")
    if body.role == "subagent":
        raise HTTPException(400, "a playbook can't run as a subagent")
    _validate_cron(body.schedule_cron)
    tz = _validate_timezone(body.schedule_timezone)
    has_cron = bool(body.schedule_cron and body.schedule_cron.strip())
    if body.schedule_enabled and not has_cron:
        raise HTTPException(400, "schedule_cron is required when schedule_enabled is true")
    if has_cron and not body.space_id:
        raise HTTPException(400, "space_id is required when schedule_cron is configured")
    with db.tx() as conn:
        internal = _is_internal_system_caller(caller, body.actor)
        if not internal:
            _require_active(conn, body.actor)
            require_permission(conn, body.actor, "automations.manage", division_id=body.division_id)
        sp_row: dict | None = None
        if body.space_id:
            sp = conn.execute("select * from space where space_id = %s", (body.space_id,)).fetchone()
            if not sp:
                raise HTTPException(404, "unknown space")
            if sp["kind"] != "division":
                raise HTTPException(403, "playbooks may only target division spaces")
            if body.division_id and sp.get("division_id") != body.division_id:
                raise HTTPException(403, "playbook space_id must belong to its division")
            if not body.division_id and sp.get("division_id") is not None:
                raise HTTPException(403, "firmwide playbooks cannot target a division-owned space")
            sp_row = sp
        from session_svc.governance.content_guard.checking import (
            check_text_dlp_global,
            classify_and_check_room_content,
        )
        from session_svc.governance.content_guard.normalizing import extract_text_values

        pb_texts = [body.name, body.description, body.prompt_template, *extract_text_values(body.steps)]
        if sp_row is not None:
            classify_and_check_room_content(
                conn,
                space=sp_row,
                actor=None if internal else body.actor,
                texts=pb_texts,
                existing_label_ids=[],
                epoch=int(sp_row["current_epoch"]),
                enforce_actor=not internal,
                enforce_epoch=True,
                include_space_admission=False,
            )
        else:
            check_text_dlp_global(conn, texts=pb_texts, actor=None if internal else body.actor)
        lock_key = int.from_bytes(
            hashlib.sha256(f"pbk:{body.division_id or ''}:{body.slug}".encode()).digest()[:8],
            "big",
            signed=True,
        )
        conn.execute("select pg_advisory_xact_lock(%s)", (lock_key,))
        prev = conn.execute(
            "select max(version) as v from playbook where coalesce(division_id, '') = %s and slug = %s",
            (body.division_id or "", body.slug),
        ).fetchone()
        nxt_ver = int(prev["v"] or 0) + 1
        pid = new_id("pbk")
        row = conn.execute(
            """
                insert into playbook (
                  playbook_id, division_id, space_id, slug, name, description, version,
                  prompt_template, role, steps, allowed_tools, schedule_cron, schedule_timezone,
                  schedule_enabled, diff_threshold_pct, created_by
                )
                values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                returning *
                """,
            (
                pid,
                body.division_id,
                body.space_id,
                body.slug,
                body.name,
                body.description,
                nxt_ver,
                body.prompt_template,
                body.role,
                json.dumps(body.steps),
                body.allowed_tools,
                body.schedule_cron,
                tz,
                body.schedule_enabled,
                body.diff_threshold_pct,
                body.actor,
            ),
        ).fetchone()
    return row


def _toggle_playbook_schedule(playbook_id: str, body: PlaybookScheduleToggleIn, db: Database) -> dict:
    with db.tx() as conn:
        _require_active(conn, body.actor)
        pb = conn.execute(
            "select * from playbook where playbook_id = %s for update", (playbook_id,)
        ).fetchone()
        if not pb:
            raise HTTPException(404, "unknown playbook")
        from session_svc.features.evaluation import is_feature_enabled

        if not is_feature_enabled(conn, "playbooks", body.actor, space_id=pb.get("space_id")):
            raise HTTPException(403, "Scheduled playbooks are disabled by feature flag policy.")
        latest = conn.execute(
            """select playbook_id from playbook
                   where coalesce(division_id, '') = %s and slug = %s
                   order by version desc limit 1""",
            (pb["division_id"] or "", pb["slug"]),
        ).fetchone()
        if latest and latest["playbook_id"] != playbook_id:
            raise HTTPException(409, "cannot modify schedule of a superseded playbook version")
        if body.schedule_enabled and not (pb.get("schedule_cron") or "").strip():
            raise HTTPException(400, "playbook has no schedule_cron configured")
        if body.schedule_enabled and not pb.get("space_id"):
            raise HTTPException(400, "playbook has no target space_id")
        require_permission(conn, body.actor, "automations.manage", division_id=pb["division_id"])
        if (
            body.schedule_enabled
            and conn.execute(
                "select 1 from space where space_id = %s and closed_by is not null", (pb["space_id"],)
            ).fetchone()
        ):
            raise HTTPException(409, "the room this runs in is closed")
        return conn.execute(
            "update playbook set schedule_enabled = %s, updated_at = now() where playbook_id = %s returning *",
            (body.schedule_enabled, playbook_id),
        ).fetchone()


def _get_playbook(playbook_id: str, viewer: str | None, db: Database) -> dict:
    with db.tx() as conn:
        row = conn.execute("select * from playbook where playbook_id = %s", (playbook_id,)).fetchone()
        if not row:
            raise HTTPException(404, "unknown playbook")
        if viewer and not can_view_playbook(conn, row, viewer):
            raise HTTPException(404, "unknown playbook")
        if viewer:
            from session_svc.features.evaluation import is_feature_enabled

            if not is_feature_enabled(conn, "playbooks", viewer, space_id=row.get("space_id")):
                raise HTTPException(403, "Scheduled playbooks are disabled by feature flag policy.")
        return row


def add_playbooks_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/playbooks")
    def list_playbooks(
        division_id: str | None = None,
        space_id: str | None = None,
        viewer: str | None = None,
        _=AppCaller,
    ) -> list[dict]:
        return _list_playbooks(division_id, space_id, viewer, db)

    @router.post("/v1/playbooks")
    def create_playbook(body: PlaybookIn, caller: ServiceIdentity = EdgeOrCoreCaller) -> dict:
        return _create_playbook(body, caller, db)

    @router.patch("/v1/playbooks/{playbook_id}/schedule")
    def toggle_playbook_schedule(
        playbook_id: str, body: PlaybookScheduleToggleIn, _=EdgeOrCoreCaller
    ) -> dict:
        return _toggle_playbook_schedule(playbook_id, body, db)

    @router.get("/v1/playbooks/{playbook_id}")
    def get_playbook(playbook_id: str, viewer: str | None = None, _=AppCaller) -> dict:
        return _get_playbook(playbook_id, viewer, db)
