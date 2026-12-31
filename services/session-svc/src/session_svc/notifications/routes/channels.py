from __future__ import annotations

import hashlib
import json
from typing import Literal

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import can, require_permission
from session_svc.config.roles import _require_active
from session_svc.notifications.preferences import CATEGORIES, preferences
from session_svc.notifications.presentation import _owns_policy
from session_svc.notifications.schemas import ChannelIn, PolicyOutsideIn, UnsubscribeIn
from session_svc.teams.chat.connection_summary import connection_summary


def add_channels_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/notifications/unsubscribe")
    def unsubscribe(body: UnsubscribeIn, _=EdgeOrCoreCaller) -> dict:
        """Works without signing in, from the link in an email. It can only ever turn email off."""
        with db.tx() as conn:
            row = conn.execute(
                """select principal_id, payload ->> 'what' as what from ephemeral_token
                   where kind = 'notify_unsubscribe' and token_key = %s and expires_at > now()""",
                (hashlib.sha256(body.token.encode()).hexdigest(),),
            ).fetchone()
            if not row:
                raise HTTPException(404, "this link has expired")
            preferences(conn, row["principal_id"], for_update=True)
            if row["what"] == "brief":
                conn.execute(
                    "update user_preference set brief_channels = array_remove(brief_channels, 'email') where principal_id = %s",
                    (row["principal_id"],),
                )
            else:
                off = json.dumps({c: {"email": False} for c, _, _ in CATEGORIES})
                conn.execute(
                    """update user_preference p set notify_channels = (
                         select jsonb_object_agg(o.key, coalesce(p.notify_channels -> o.key, '{}'::jsonb) || o.value)
                         from jsonb_each(%s::jsonb) o) where principal_id = %s""",
                    (off, row["principal_id"]),
                )
        return {"what": row["what"]}

    @router.get("/v1/notification-channels")
    def list_channels(viewer: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            require_permission(conn, viewer, "notifications.manage", "policies.compliance")
            policies = conn.execute(
                "select policy_id, name, owner_tier, division_id, tool_pattern, decide_outside_app from approval_policy where enabled order by name limit 200"
            ).fetchall()
            return {
                "channels": connection_summary(conn),
                "can_edit": can(conn, viewer, "notifications.manage"),
                "policies": [{**p, "can_edit": _owns_policy(conn, viewer, p)} for p in policies],
            }

    @router.patch("/v1/notification-channels/{channel}")
    def patch_channel(
        channel: Literal["push", "email", "teams"], body: ChannelIn, _=EdgeOrCoreCaller
    ) -> dict:
        with db.tx() as conn:
            require_permission(conn, body.actor, "notifications.manage")
            conn.execute(
                """update notification_channel set enabled = coalesce(%s, enabled), allow_body = coalesce(%s, allow_body),
                          allow_decisions = coalesce(%s, allow_decisions) and channel = 'teams',
                          updated_by = %s, updated_at = now() where channel = %s""",
                (body.enabled, body.allow_body, body.allow_decisions, body.actor, channel),
            )
            return {"channels": connection_summary(conn)}

    @router.put("/v1/approval-policies/{policy_id}/outside")
    def policy_outside(policy_id: str, body: PolicyOutsideIn, _=EdgeOrCoreCaller) -> dict:
        """Whether this policy's approvals may be decided in Teams. Only the policy's owner can say so."""
        with db.tx() as conn:
            _require_active(conn, body.actor)
            p = conn.execute(
                "select * from approval_policy where policy_id = %s for update", (policy_id,)
            ).fetchone()
            if not p:
                raise HTTPException(404, "unknown approval policy")
            if not _owns_policy(conn, body.actor, p):
                raise HTTPException(403, "only the policy's owner can change this")
            conn.execute(
                "update approval_policy set decide_outside_app = %s, version = version + 1, updated_at = now() where policy_id = %s",
                (body.allowed, policy_id),
            )
        return {"policy_id": policy_id, "decide_outside_app": body.allowed}
