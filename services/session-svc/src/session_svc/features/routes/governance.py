from __future__ import annotations

import json

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import can, can_any, require_permission
from session_svc.config.platform_settings import (
    append_platform_config,
    latest_platform_config,
    lock_platform_config,
)
from session_svc.config.roles import _require_active
from session_svc.features.changes import publish_features_changed
from session_svc.features.evaluation import ensure_feature_catalog, get_feature_settings
from session_svc.features.request_rules import _has_compliance_stage, _needs_approval
from session_svc.features.requests import notify_feature_stage_in_tx
from session_svc.features.schemas import FeatureGovernanceIn, FeatureKillIn, FeatureSettingsIn
from session_svc.features.validation import is_feature_owner, validate_approval_policy, validate_owners


def _update_feature_settings(body: FeatureSettingsIn, db: Database) -> dict:
    with db.tx() as conn:
        require_permission(conn, body.actor, "features.govern")
        lock_platform_config(conn)
        if latest_platform_config(conn)["feature_private_room_policy"] != body.private_room_policy:
            append_platform_config(
                conn,
                {"feature_private_room_policy": body.private_room_policy},
                changed_by=body.actor,
                reason="Changed which features a private room has",
            )
        publish_features_changed(conn)
        return get_feature_settings(conn, who=True)


def _update_feature_governance(feature_key: str, body: FeatureGovernanceIn, db: Database) -> dict:
    with db.tx() as conn:
        require_permission(conn, body.actor, "features.govern")
        ensure_feature_catalog(conn)
        flag = conn.execute(
            "select * from feature_flag where feature_key = %s for update", (feature_key,)
        ).fetchone()
        if not flag:
            raise HTTPException(404, f"unknown feature {feature_key!r}")

        try:
            new_owners = (
                validate_owners(conn, [o.model_dump() for o in body.owners])
                if body.owners is not None
                else flag["owners"]
            )
            new_policy = (
                validate_approval_policy(conn, body.approval_policy.model_dump())
                if body.approval_policy is not None
                else flag["approval_policy"]
            )
        except (TypeError, ValueError) as exc:
            raise HTTPException(400, str(exc)) from exc

        if (
            body.approval_policy is not None
            and _has_compliance_stage(flag["approval_policy"] or {})
            and not _has_compliance_stage(new_policy)
            and not can(conn, body.actor, "policies.compliance")
        ):
            raise HTTPException(403, "only Compliance can remove a Compliance approval stage")

        if body.private_room_policy is None:
            new_prp = flag.get("private_room_policy")
        elif body.private_room_policy == "inherit":
            new_prp = None
        else:
            new_prp = body.private_room_policy

        row = conn.execute(
            """
                update feature_flag
                set owners = %s::jsonb,
                    approval_policy = %s::jsonb,
                    private_room_policy = %s,
                    version = version + 1,
                    updated_by = %s,
                    updated_at = now()
                where feature_key = %s
                returning *
                """,
            (json.dumps(new_owners), json.dumps(new_policy), new_prp, body.actor, feature_key),
        ).fetchone()
        publish_features_changed(conn)
        return row


def _kill_switch_feature(feature_key: str, body: FeatureKillIn, db: Database) -> dict:
    with db.tx() as conn:
        _require_active(conn, body.actor)
        ensure_feature_catalog(conn)
        flag = conn.execute(
            "select * from feature_flag where feature_key = %s for update", (feature_key,)
        ).fetchone()
        if not flag:
            raise HTTPException(404, f"unknown feature {feature_key!r}")

        allowed = is_feature_owner(conn, body.actor, flag) or can_any(
            conn, body.actor, "features.govern", "safety.pause"
        )
        if not allowed:
            raise HTTPException(
                403, "only the feature owner or an admin with pause/feature permissions can do this"
            )

        reason = body.reason.strip()
        if body.killed:
            row = conn.execute(
                """
                    update feature_flag
                    set kill_switched = true,
                        kill_reason = %s,
                        killed_by = %s,
                        killed_at = now(),
                        version = version + 1,
                        updated_by = %s,
                        updated_at = now()
                    where feature_key = %s
                    returning *
                    """,
                (reason, body.actor, body.actor, feature_key),
            ).fetchone()
            publish_features_changed(conn)
            return {"applied": True, "feature": row}

        needs_wf, stages = _needs_approval(
            conn,
            flag,
            actor=body.actor,
            action="lift_kill",
            effect="allow",
            scope_kind="global",
            scope_id="*",
            scheduled_for=None,
            expires_at=None,
        )
        if not needs_wf:
            row = conn.execute(
                """
                    update feature_flag
                    set kill_switched = false,
                        kill_reason = '',
                        killed_by = null,
                        killed_at = null,
                        version = version + 1,
                        updated_by = %s,
                        updated_at = now()
                    where feature_key = %s
                    returning *
                    """,
                (body.actor, feature_key),
            ).fetchone()
            publish_features_changed(conn)
            return {"applied": True, "feature": row}

        req_id = new_id("freq")
        req_row = conn.execute(
            """
                insert into feature_change_request (
                  request_id, feature_key, action, desired_state, reason, requested_by, stages, current_stage, status
                )
                values (%s, %s, 'lift_kill', '{}'::jsonb, %s, %s, %s::jsonb, 0, 'pending')
                returning *
                """,
            (
                req_id,
                feature_key,
                reason or "Lift emergency kill switch",
                body.actor,
                json.dumps(stages),
            ),
        ).fetchone()
        notify_feature_stage_in_tx(conn, req_row, flag)
        return {"applied": False, "request": req_row}


def add_governance_routes(router: APIRouter, db: Database) -> None:
    @router.put("/v1/features/settings")
    def update_feature_settings(body: FeatureSettingsIn, _=EdgeOrCoreCaller) -> dict:
        return _update_feature_settings(body, db)

    @router.put("/v1/features/{feature_key}/governance")
    def update_feature_governance(feature_key: str, body: FeatureGovernanceIn, _=EdgeOrCoreCaller) -> dict:
        return _update_feature_governance(feature_key, body, db)

    @router.post("/v1/features/{feature_key}/kill")
    def kill_switch_feature(feature_key: str, body: FeatureKillIn, _=EdgeOrCoreCaller) -> dict:
        return _kill_switch_feature(feature_key, body, db)
