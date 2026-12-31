from __future__ import annotations

import json
import secrets

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import can
from session_svc.config.roles import _require_active
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings
from session_svc.teams.bridge.schemas import (
    ChannelBindingIn,
    ConfirmLinkIn,
    RotateSecretIn,
    _can_manage_space_bridge,
    _sanitize_binding,
    _sync_self_confirmed_links,
    _validate_user_map,
)
from session_svc.teams.bridge.webhook_hosts import _validate_webhook_url


def _create_channel_binding(body: ChannelBindingIn, db: Database) -> dict:
    webhook_url = _validate_webhook_url(body.webhook_url)
    with db.tx() as conn:
        _require_active(conn, body.actor)
        expire_wall_crossings(conn, space_id=body.space_id, principal_id=body.actor)
        space = conn.execute("select * from space where space_id = %s", (body.space_id,)).fetchone()
        if not space:
            raise HTTPException(404, "unknown space")
        if space["kind"] == "personal":
            raise HTTPException(403, "personal workspaces cannot be bridged to external channels")
        if not _can_manage_space_bridge(conn, space, body.actor):
            raise HTTPException(403, "not authorized to bind external channels to this space")
        user_map = _validate_user_map(conn, space, body.actor, body.allowed_external_users)
        existing = conn.execute(
            "select 1 from channel_binding where provider = %s and external_channel_id = %s and deleted_at is null",
            (body.provider, body.external_channel_id.strip()),
        ).fetchone()
        if existing:
            raise HTTPException(409, "this external channel is already bound to a space")
        bid = new_id("cbr")
        secret = secrets.token_hex(32)
        row = conn.execute(
            """
                insert into channel_binding (
                  binding_id, space_id, provider, external_channel_id, external_channel_name,
                  webhook_url, signing_secret, allowed_external_users, post_agent_answers, post_approvals, created_by,
                  secret_issued_to
                )
                values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                returning *
                """,
            (
                bid,
                body.space_id,
                body.provider,
                body.external_channel_id.strip(),
                (body.external_channel_name or body.external_channel_id).strip(),
                webhook_url,
                secret,
                json.dumps(user_map),
                body.post_agent_answers,
                body.post_approvals,
                body.actor,
                body.actor,
            ),
        ).fetchone()
        _sync_self_confirmed_links(conn, bid, body.actor, user_map)
        links = conn.execute(
            "select external_user_id, principal_id from channel_user_link where binding_id = %s", (bid,)
        ).fetchall()
    return _sanitize_binding(
        row, include_secret=True, can_manage=True, confirmed_links=links, viewer=body.actor
    )


def _confirm_channel_user_link(binding_id: str, body: ConfirmLinkIn, db: Database) -> dict:
    with db.tx() as conn:
        person = _require_active(conn, body.actor)
        if person.get("is_service"):
            raise HTTPException(403, "service principals cannot link external accounts")
        row = conn.execute(
            "select * from channel_binding where binding_id = %s and deleted_at is null", (binding_id,)
        ).fetchone()
        if not row:
            raise HTTPException(404, "unknown channel binding")
        user_map = row.get("allowed_external_users") or {}
        ext_id = body.external_user_id.strip()
        if user_map.get(ext_id) != body.actor:
            raise HTTPException(403, "external user ID is not assigned to your principal on this binding")
        space = conn.execute("select * from space where space_id = %s", (row["space_id"],)).fetchone()
        if not space:
            raise HTTPException(404, "unknown channel binding")
        is_member = (
            conn.execute(
                "select 1 from space_member where space_id = %s and principal_id = %s",
                (row["space_id"], body.actor),
            ).fetchone()
            is not None
        )
        if not is_member and not (
            space["kind"] == "division" and can(conn, body.actor, "approvals.compliance")
        ):
            raise HTTPException(403, "you must be a member of this space to confirm a channel link")
        conn.execute(
            """insert into channel_user_link (binding_id, external_user_id, principal_id, confirmed_by)
                   values (%s, %s, %s, %s)
                   on conflict (binding_id, external_user_id) do update
                     set principal_id = excluded.principal_id, confirmed_by = excluded.confirmed_by, confirmed_at = now()""",
            (binding_id, ext_id, body.actor, body.actor),
        )
    return {
        "confirmed": True,
        "binding_id": binding_id,
        "external_user_id": ext_id,
        "principal_id": body.actor,
    }


def _rotate_channel_binding_secret(binding_id: str, body: RotateSecretIn, db: Database) -> dict:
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
            raise HTTPException(403, "not authorized to rotate this channel binding secret")
        from session_svc.features.evaluation import is_feature_enabled

        if not is_feature_enabled(conn, "microsoft_teams", body.actor, space_id=row["space_id"]):
            raise HTTPException(403, "Microsoft Teams integration is disabled by feature flag policy.")
        if space["kind"] == "private" and body.actor != (row["secret_issued_to"] or row["created_by"]):
            raise HTTPException(403, "in a private room only the person who holds this secret can replace it")
        new_secret = secrets.token_hex(32)
        conn.execute(
            """update channel_binding set signing_secret = %s, secret_issued_to = %s, updated_at = now()
                   where binding_id = %s""",
            (new_secret, body.actor, binding_id),
        )
    return {"binding_id": binding_id, "signing_secret": new_secret}


def add_bindings_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/channel-bindings", status_code=201)
    def create_channel_binding(body: ChannelBindingIn, _=EdgeOrCoreCaller) -> dict:
        return _create_channel_binding(body, db)

    @router.post("/v1/channel-bindings/{binding_id}/confirm-link")
    def confirm_channel_user_link(binding_id: str, body: ConfirmLinkIn, _=EdgeOrCoreCaller) -> dict:
        """Self-confirmation endpoint (C2): a principal explicitly confirms their own external Teams user ID."""
        return _confirm_channel_user_link(binding_id, body, db)

    @router.post("/v1/channel-bindings/{binding_id}/rotate-secret")
    def rotate_channel_binding_secret(binding_id: str, body: RotateSecretIn, _=EdgeOrCoreCaller) -> dict:
        """Rotate a binding's HMAC signing secret (H7); new secret is returned once and never written to audit_event."""
        return _rotate_channel_binding_secret(binding_id, body, db)
