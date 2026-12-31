from __future__ import annotations

import json

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import can_any
from session_svc.config.roles import _require_active
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings
from session_svc.teams.bridge.outbound import _may_read_delivered
from session_svc.teams.bridge.schemas import (
    ChannelBindingPatchIn,
    _can_manage_space_bridge,
    _sanitize_binding,
    _sync_self_confirmed_links,
    _validate_user_map,
)
from session_svc.teams.bridge.webhook_hosts import _validate_webhook_url


def _list_admin_division_spaces(viewer: str, db: Database) -> list[dict]:
    with db.tx() as conn:
        _require_active(conn, viewer)
        rows = conn.execute(
            """
                select s.space_id, s.kind, s.name, s.current_epoch, s.division_id,
                       s.admission, s.barriers, s.label_mode,
                       exists(select 1 from space_member m where m.space_id = s.space_id and m.principal_id = %s) as member
                from space s
                where s.kind = 'division'
                order by s.name
                """,
            (viewer,),
        ).fetchall()
        out: list[dict] = []
        for r in rows:
            div_id = r.get("division_id")
            if can_any(conn, viewer, "channels.manage", "spaces.manage", division_id=div_id):
                out.append(dict(r))
        return out


def _list_channel_bindings(viewer: str, space_id: str | None, db: Database) -> list[dict]:
    with db.tx() as conn:
        _require_active(conn, viewer)
        expire_wall_crossings(conn, principal_id=viewer)
        rows = conn.execute(
            """
                select b.*, s.name as space_name, s.kind as space_kind, s.division_id as division_id
                from channel_binding b
                join space s on s.space_id = b.space_id
                where b.deleted_at is null and b.provider = 'teams' and (%s::text is null or b.space_id = %s)
                order by b.created_at desc
                """,
            (space_id, space_id),
        ).fetchall()
        out: list[dict] = []
        for r in rows:
            sp = {"space_id": r["space_id"], "kind": r["space_kind"], "division_id": r["division_id"]}
            is_member = (
                conn.execute(
                    "select 1 from space_member where space_id = %s and principal_id = %s",
                    (r["space_id"], viewer),
                ).fetchone()
                is not None
            )
            can_mgr = _can_manage_space_bridge(conn, sp, viewer)
            if is_member or can_mgr:
                links = conn.execute(
                    "select external_user_id, principal_id from channel_user_link where binding_id = %s",
                    (r["binding_id"],),
                ).fetchall()
                out.append(
                    _sanitize_binding(
                        r, include_secret=False, can_manage=can_mgr, confirmed_links=links, viewer=viewer
                    )
                )
        return out


def _patch_channel_binding(binding_id: str, body: ChannelBindingPatchIn, db: Database) -> dict:
    with db.tx() as conn:
        _require_active(conn, body.actor)
        row = conn.execute(
            "select * from channel_binding where binding_id = %s and deleted_at is null for update",
            (binding_id,),
        ).fetchone()
        if not row:
            raise HTTPException(404, "unknown channel binding")
        space = conn.execute("select * from space where space_id = %s", (row["space_id"],)).fetchone()
        if not space or not _can_manage_space_bridge(conn, space, body.actor):
            raise HTTPException(403, "not authorized to manage this channel binding")
        user_map = (
            _validate_user_map(conn, space, body.actor, body.allowed_external_users)
            if body.allowed_external_users is not None
            else row["allowed_external_users"]
        )
        next_name = (
            body.external_channel_name.strip() or row["external_channel_id"]
            if body.external_channel_name is not None
            else None
        )
        next_webhook = _validate_webhook_url(body.webhook_url) if body.webhook_url is not None else None
        updated = conn.execute(
            """
                update channel_binding
                set enabled = coalesce(%s, enabled),
                    external_channel_name = coalesce(%s, external_channel_name),
                    webhook_url = coalesce(%s, webhook_url),
                    allowed_external_users = %s,
                    post_agent_answers = coalesce(%s, post_agent_answers),
                    post_approvals = coalesce(%s, post_approvals),
                    updated_at = now()
                where binding_id = %s
                returning *
                """,
            (
                body.enabled,
                next_name,
                next_webhook,
                json.dumps(user_map),
                body.post_agent_answers,
                body.post_approvals,
                binding_id,
            ),
        ).fetchone()
        if body.allowed_external_users is not None:
            _sync_self_confirmed_links(conn, binding_id, body.actor, user_map)
        links = conn.execute(
            "select external_user_id, principal_id from channel_user_link where binding_id = %s",
            (binding_id,),
        ).fetchall()
    return _sanitize_binding(
        updated, include_secret=False, can_manage=True, confirmed_links=links, viewer=body.actor
    )


def _delete_channel_binding(binding_id: str, actor: str, db: Database) -> dict:
    with db.tx() as conn:
        _require_active(conn, actor)
        row = conn.execute(
            "select * from channel_binding where binding_id = %s and deleted_at is null for update",
            (binding_id,),
        ).fetchone()
        if not row:
            raise HTTPException(404, "unknown channel binding")
        space = conn.execute("select * from space where space_id = %s", (row["space_id"],)).fetchone()
        if not space or not _can_manage_space_bridge(conn, space, actor):
            raise HTTPException(403, "not authorized to delete this channel binding")
        conn.execute(
            "update channel_binding set enabled = false, deleted_at = now(), updated_at = now() where binding_id = %s",
            (binding_id,),
        )
    return {"deleted": True, "binding_id": binding_id}


def _list_bridge_deliveries(binding_id: str, viewer: str, limit: int, db: Database) -> list[dict]:
    with db.tx() as conn:
        _require_active(conn, viewer)
        expire_wall_crossings(conn, principal_id=viewer)
        b = conn.execute(
            "select * from channel_binding where binding_id = %s and deleted_at is null", (binding_id,)
        ).fetchone()
        if not b:
            raise HTTPException(404, "unknown channel binding")
        space = conn.execute("select * from space where space_id = %s", (b["space_id"],)).fetchone()
        if not space:
            raise HTTPException(404, "unknown channel binding")
        mem = conn.execute(
            "select joined_epoch from space_member where space_id = %s and principal_id = %s",
            (b["space_id"], viewer),
        ).fetchone()
        if space["kind"] == "private":
            if not mem:
                raise HTTPException(404, "unknown channel binding")
            min_epoch = mem["joined_epoch"]
        else:
            can_view = mem is not None or _can_manage_space_bridge(conn, space, viewer)
            if not can_view:
                raise HTTPException(404, "unknown channel binding")
            min_epoch = 0
        rows = conn.execute(
            """
                select * from channel_delivery
                where binding_id = %s and epoch >= %s
                order by created_at desc
                limit %s
                """,
            (binding_id, min_epoch, max(1, min(limit, 100))),
        ).fetchall()
        return [r if _may_read_delivered(conn, r, viewer) else {**r, "card_payload": {}} for r in rows]


def add_binding_admin_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/admin/division-spaces")
    def list_admin_division_spaces(viewer: str, _=EdgeOrCoreCaller) -> list[dict]:
        """Return division space metadata manageable by `viewer` (never private rooms or personal spaces)."""
        return _list_admin_division_spaces(viewer, db)

    @router.get("/v1/channel-bindings")
    def list_channel_bindings(viewer: str, space_id: str | None = None, _=EdgeOrCoreCaller) -> list[dict]:
        return _list_channel_bindings(viewer, space_id, db)

    @router.patch("/v1/channel-bindings/{binding_id}")
    def patch_channel_binding(binding_id: str, body: ChannelBindingPatchIn, _=EdgeOrCoreCaller) -> dict:
        return _patch_channel_binding(binding_id, body, db)

    @router.delete("/v1/channel-bindings/{binding_id}")
    def delete_channel_binding(binding_id: str, actor: str, _=EdgeOrCoreCaller) -> dict:
        """Soft-delete a binding (M6) so WORM `channel_delivery` history is preserved immutably."""
        return _delete_channel_binding(binding_id, actor, db)

    @router.get("/v1/channel-bindings/{binding_id}/deliveries")
    def list_bridge_deliveries(
        binding_id: str, viewer: str, limit: int = 25, _=EdgeOrCoreCaller
    ) -> list[dict]:
        return _list_bridge_deliveries(binding_id, viewer, limit, db)
