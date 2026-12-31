from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, ServiceCaller, new_id
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import can_any
from session_svc.config.roles import _require_active
from session_svc.features.catalog import DEFAULT_APPROVAL_POLICY, MAX_FUTURE_DAYS
from session_svc.features.changes import apply_feature_change_in_tx
from session_svc.features.evaluation import ensure_feature_catalog
from session_svc.features.request_rules import _enrich_request, _may_request_change, _needs_approval
from session_svc.features.requests import notify_feature_stage_in_tx
from session_svc.features.schemas import FeatureRequestIn, RequestStatus
from session_svc.features.validation import can_decide_feature_stage, is_feature_owner


def add_requests_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/feature-requests/count")
    def pending_feature_request_count(viewer: str, _=EdgeOrCoreCaller) -> dict:
        """Fast count of pending feature change requests actionable by ``viewer`` (0.1ms when none are pending)."""
        with db.tx() as conn:
            _require_active(conn, viewer)
            pending = conn.execute(
                "select * from feature_change_request where status = 'pending' order by created_at desc limit 100"
            ).fetchall()
            if not pending:
                return {"count": 0}
            flags_by_key = {
                f["feature_key"]: f for f in conn.execute("select * from feature_flag").fetchall()
            }
            count = sum(
                1
                for r in pending
                if (flag := flags_by_key.get(r["feature_key"])) is not None
                and can_decide_feature_stage(conn, r, flag, viewer)[0]
            )
            return {"count": count}

    @router.get("/v1/feature-requests")
    def list_feature_requests(
        viewer: str,
        status: RequestStatus | None = None,
        actionable_only: bool = False,
        _=EdgeOrCoreCaller,
    ) -> list[dict]:
        with db.tx() as conn:
            _require_active(conn, viewer)
            sql = """
                select r.*, p.display_name as requested_by_name
                from feature_change_request r
                left join principal p on p.principal_id = r.requested_by
            """
            params: list[Any] = []
            if status:
                sql += " where r.status = %s"
                params.append(status)
            sql += " order by r.created_at desc limit 100"
            rows = conn.execute(sql, params).fetchall()
            if not rows:
                return []
            flags_by_key = {
                f["feature_key"]: f for f in conn.execute("select * from feature_flag").fetchall()
            }
            can_gov = can_any(conn, viewer, "features.govern", "policies.compliance")
            out = []
            for r in rows:
                enr = _enrich_request(conn, r, flags_by_key, viewer)
                if actionable_only:
                    if enr["can_decide"]:
                        out.append(enr)
                    continue
                if (
                    can_gov
                    or r["requested_by"] == viewer
                    or enr["can_decide"]
                    or is_feature_owner(conn, viewer, flags_by_key.get(r["feature_key"], {}))
                ):
                    out.append(enr)
            return out

    @router.get("/v1/feature-requests/{request_id}")
    def get_feature_request(request_id: str, _=ServiceCaller) -> dict:
        with db.tx() as conn:
            row = conn.execute(
                "select * from feature_change_request where request_id = %s", (request_id,)
            ).fetchone()
            if not row:
                raise HTTPException(404, "unknown feature request")
            flag = conn.execute(
                "select * from feature_flag where feature_key = %s", (row["feature_key"],)
            ).fetchone()
            policy = (flag.get("approval_policy") if flag else None) or DEFAULT_APPROVAL_POLICY
            return {
                **row,
                "feature_name": flag["display_name"] if flag else row["feature_key"],
                "approval_policy": policy,
            }

    @router.post("/v1/feature-requests", status_code=201)
    def create_feature_request(body: FeatureRequestIn, _=EdgeOrCoreCaller) -> dict:
        now = datetime.now(UTC)
        max_future = now + timedelta(days=MAX_FUTURE_DAYS)
        scheduled_for = body.scheduled_for.astimezone(UTC) if body.scheduled_for else None
        expires_at = body.expires_at.astimezone(UTC) if body.expires_at else None
        if scheduled_for and scheduled_for <= now:
            scheduled_for = None
        if scheduled_for and scheduled_for > max_future:
            raise HTTPException(
                400, f"scheduled_for cannot be more than {MAX_FUTURE_DAYS} days in the future"
            )
        if expires_at and expires_at <= (scheduled_for or now):
            raise HTTPException(400, "expires_at must be in the future (and after scheduled_for)")
        if expires_at and expires_at > max_future:
            raise HTTPException(400, f"expires_at cannot be more than {MAX_FUTURE_DAYS} days in the future")

        desired: dict[str, Any] = {}
        scope_kind = body.scope_kind
        scope_id = (body.scope_id or "").strip() or None
        effect = body.effect
        if body.action in ("set_rule", "remove_rule"):
            if not scope_kind:
                raise HTTPException(400, f"action {body.action!r} requires scope_kind")
            if scope_kind == "global":
                scope_id = "*"
            elif not scope_id:
                raise HTTPException(400, f"scope_kind {scope_kind!r} requires scope_id")
            if body.action == "set_rule":
                if effect not in ("allow", "deny"):
                    raise HTTPException(400, "set_rule requires effect ('allow' or 'deny')")
                desired = {"scope_kind": scope_kind, "scope_id": scope_id, "effect": effect}
            else:
                desired = {"scope_kind": scope_kind, "scope_id": scope_id}

        with db.tx() as conn:
            _require_active(conn, body.actor)
            ensure_feature_catalog(conn)
            flag = conn.execute(
                "select * from feature_flag where feature_key = %s for update", (body.feature_key,)
            ).fetchone()
            if not flag:
                raise HTTPException(404, f"unknown feature {body.feature_key!r}")

            if not _may_request_change(conn, body.actor, flag, scope_kind=scope_kind, scope_id=scope_id):
                raise HTTPException(
                    403, "only feature owners, governors, or authorized admins can request feature changes"
                )

            if body.action == "set_rule":
                if scope_kind == "division":
                    if not conn.execute(
                        "select 1 from division where division_id = %s", (scope_id,)
                    ).fetchone():
                        raise HTTPException(400, "invalid target scope")
                elif scope_kind == "group":
                    if not conn.execute(
                        "select 1 from acg_group where group_id = %s", (scope_id,)
                    ).fetchone():
                        raise HTTPException(400, "invalid target scope")
                elif scope_kind == "space":
                    sp = conn.execute(
                        "select space_id, kind from space where space_id = %s", (scope_id,)
                    ).fetchone()
                    if not sp:
                        raise HTTPException(400, "invalid target scope")
                    if sp["kind"] != "division":
                        mem = conn.execute(
                            "select 1 from space_member where space_id = %s and principal_id = %s",
                            (scope_id, body.actor),
                        ).fetchone()
                        if not mem:
                            raise HTTPException(400, "invalid target scope")
                elif (
                    scope_kind == "user"
                    and not conn.execute(
                        "select 1 from principal where principal_id = %s and not is_service", (scope_id,)
                    ).fetchone()
                ):
                    raise HTTPException(400, "invalid target scope")

            needs_approval, stages = _needs_approval(
                conn,
                flag,
                actor=body.actor,
                action=body.action,
                effect=effect,
                scope_kind=scope_kind,
                scope_id=scope_id,
                scheduled_for=scheduled_for,
                expires_at=expires_at,
            )

            req_id = new_id("freq")
            initial_status = "pending" if needs_approval else ("scheduled" if scheduled_for else "approved")
            row = conn.execute(
                """
                insert into feature_change_request (
                  request_id, feature_key, action, desired_state, reason, requested_by,
                  stages, current_stage, status, scheduled_for, expires_at
                )
                values (%s, %s, %s, %s::jsonb, %s, %s, %s::jsonb, 0, %s, %s, %s)
                returning *
                """,
                (
                    req_id,
                    body.feature_key,
                    body.action,
                    json.dumps(desired),
                    body.reason.strip(),
                    body.actor,
                    json.dumps(stages),
                    initial_status,
                    scheduled_for,
                    expires_at,
                ),
            ).fetchone()

            if not needs_approval and scheduled_for is None:
                try:
                    row = apply_feature_change_in_tx(conn, row, actor=body.actor)
                except ValueError as exc:
                    raise HTTPException(409, str(exc)) from exc
                return {
                    "applied": True,
                    "request": _enrich_request(conn, row, {flag["feature_key"]: flag}, body.actor),
                }

            if needs_approval:
                notify_feature_stage_in_tx(conn, row, flag)

            return {
                "applied": False,
                "request": _enrich_request(conn, row, {flag["feature_key"]: flag}, body.actor),
            }
