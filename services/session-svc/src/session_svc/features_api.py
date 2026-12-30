"""Feature flag catalog, governance, instant kill switch, and Temporal-backed approval requests."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, ServiceCaller, new_id
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .config_common import (
    _require_active,
    append_platform_config,
    latest_platform_config,
    lock_platform_config,
)
from .features import (
    CATALOG_BY_KEY,
    DEFAULT_APPROVAL_POLICY,
    FEATURE_CATALOG,
    MAX_FUTURE_DAYS,
    apply_feature_change_in_tx,
    can_decide_feature_stage,
    ensure_feature_catalog,
    evaluate_features,
    get_feature_settings,
    is_feature_enabled,
    is_feature_owner,
    notify_feature_stage_in_tx,
    publish_features_changed,
    revert_feature_change_in_tx,
    validate_approval_policy,
    validate_owners,
)
from .notify import notify
from .notify_events import principal_name, settle_feature_request
from .permissions import can, can_any, require_permission
from .stage_approval import (
    WINDOW_OVER,
    CancelRequestIn,
    NotifyReminderIn,
    advance_stage_decision,
    window_over,
)

RequestStatus = Literal["pending", "approved", "scheduled", "applied", "declined", "expired", "cancelled"]


class FeatureSettingsIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    private_room_policy: Literal["acting_user", "intersection"]


class TargetSpecIn(BaseModel):
    kind: Literal["owner", "role", "permission", "group", "user"]
    id: str = ""
    label: str = ""


class ApprovalPolicySpecIn(BaseModel):
    enable_stages: list[TargetSpecIn] = Field(default_factory=list, max_length=4)
    disable_requires_approval: bool = False
    allow_owner_self_approve: bool = True
    reminder_hours: int = Field(default=24, ge=1, le=720)
    ttl_hours: int = Field(default=168, ge=1, le=2160)


class FeatureGovernanceIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    owners: list[TargetSpecIn] | None = None
    approval_policy: ApprovalPolicySpecIn | None = None
    private_room_policy: Literal["acting_user", "intersection", "inherit"] | None = None


class FeatureKillIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    killed: bool = True
    reason: str = Field(default="", max_length=500)


class FeatureRequestIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    feature_key: str = Field(min_length=1, max_length=120)
    action: Literal["enable", "disable", "lift_kill", "set_rule", "remove_rule"]
    scope_kind: Literal["global", "division", "space", "group", "user"] | None = None
    scope_id: str | None = None
    effect: Literal["allow", "deny"] | None = None
    reason: str = Field(default="", max_length=1000)
    scheduled_for: datetime | None = None
    expires_at: datetime | None = None


class FeatureDecisionIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=120)
    allow: bool
    reason: str = Field(default="", max_length=1000)


FeatureNotifyIn = NotifyReminderIn
FeatureCancelIn = CancelRequestIn


def _expire(conn, row: dict[str, Any]) -> dict[str, Any]:
    request_id = row["request_id"]
    updated = conn.execute(
        """
        update feature_change_request
        set status = 'expired', decision_reason = 'Approval window expired', updated_at = now()
        where request_id = %s
        returning *
        """,
        (request_id,),
    ).fetchone()
    settle_feature_request(conn, request_id, "Ran out of time")
    flag = conn.execute("select * from feature_flag where feature_key = %s", (row["feature_key"],)).fetchone()
    if flag:
        notify(
            conn,
            [row["requested_by"]],
            kind="approval.decided",
            severity="info",
            title=f"Feature request expired: {flag['display_name']}",
            body="No decision was recorded before the approval window elapsed.",
            link="/admin/features",
            dedupe_key=f"feat_exp:{request_id}",
            source={"feature_request_id": request_id, "feature_key": flag["feature_key"]},
        )
    return updated


def _needs_approval(
    conn,
    flag: dict[str, Any],
    *,
    actor: str,
    action: str,
    effect: str | None,
    scope_kind: str | None,
    scope_id: str | None,
    scheduled_for: datetime | None,
    expires_at: datetime | None,
) -> tuple[bool, list[dict[str, Any]]]:
    """Decide whether a change requires the approval workflow and return the snapshotted stage list."""
    policy = flag.get("approval_policy") or DEFAULT_APPROVAL_POLICY
    is_owner = is_feature_owner(conn, actor, flag)
    is_owner_or_gov = is_owner or can(conn, actor, "features.govern")

    is_disabling = action == "disable" or (action == "set_rule" and effect == "deny")
    if action == "remove_rule" and scope_kind and scope_id:
        existing_rule = conn.execute(
            "select effect from feature_flag_rule where feature_key = %s and scope_kind = %s and scope_id = %s",
            (flag["feature_key"], scope_kind, scope_id),
        ).fetchone()
        if existing_rule and existing_rule["effect"] == "allow":
            is_disabling = True

    stages_cfg = list(policy.get("enable_stages") or [])
    if is_disabling and not policy.get("disable_requires_approval", False):
        if is_owner_or_gov:
            return False, []
        stages_cfg = stages_cfg or [{"kind": "owner", "label": "Feature owner"}]

    if not stages_cfg:
        if is_owner_or_gov:
            return False, []
        stages_cfg = [{"kind": "owner", "label": "Feature owner"}]

    if (
        len(stages_cfg) == 1
        and stages_cfg[0].get("kind") == "owner"
        and bool(policy.get("allow_owner_self_approve", True))
        and is_owner
    ):
        return False, []

    snapped = [
        {
            "stage": i + 1,
            "kind": st["kind"],
            **({"id": st["id"]} if st.get("id") else {}),
            "label": st.get("label") or st.get("id") or ("Feature owner" if st["kind"] == "owner" else st["kind"]),
            "status": "pending",
            "decided_by": None,
            "decided_at": None,
        }
        for i, st in enumerate(stages_cfg)
    ]
    return True, snapped


def _enrich_request(
    conn,
    r: dict[str, Any],
    flags_by_key: dict[str, dict[str, Any]],
    viewer: str | None = None,
) -> dict[str, Any]:
    flag = flags_by_key.get(r["feature_key"])
    can_decide = False
    why_not = None
    if viewer and flag and r.get("status") == "pending":
        can_decide, why_not = can_decide_feature_stage(conn, r, flag, viewer)
    return {
        **r,
        "feature_name": flag["display_name"] if flag else r["feature_key"],
        "feature_category": flag["category"] if flag else "",
        "can_decide": can_decide,
        **({"why_not": why_not} if why_not else {}),
    }


def _has_compliance_stage(policy: dict[str, Any]) -> bool:
    for st in policy.get("enable_stages") or []:
        if st.get("kind") == "role" and st.get("id") == "compliance_admin":
            return True
        if st.get("kind") == "permission" and st.get("id") in ("approvals.compliance", "policies.compliance"):
            return True
    return False


def _may_request_change(
    conn,
    actor: str,
    flag: dict[str, Any],
    *,
    scope_kind: str | None,
    scope_id: str | None,
) -> bool:
    """Restrict feature change requests to governors, safety admins, owners, or division admins for their division (M3)."""
    if is_feature_owner(conn, actor, flag):
        return True
    if can_any(conn, actor, "features.govern", "safety.pause", "policies.compliance"):
        return True
    return bool(scope_kind == "division" and scope_id and can(conn, actor, "divisions.settings", division_id=scope_id))


def build_features_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/features/effective")
    def get_effective_features(principal_id: str, space_id: str | None = None, _=ServiceCaller) -> dict:
        with db.tx() as conn:
            _require_active(conn, principal_id)
            settings = get_feature_settings(conn)
            features = evaluate_features(conn, principal_id, space_id=space_id)
            scoped_pilots: list[str] = []
            if space_id is None:
                off_keys = [k for k, v in features.items() if not v]
                if off_keys:
                    # Find candidate (feature_key, space_id) pairs where an active space/division allow rule exists
                    # for a room this user belongs to, then verify exact evaluation (so user/group denies still win!).
                    cand_rows = conn.execute(
                        """
                        select distinct r.feature_key, sm.space_id
                        from feature_flag_rule r
                        join feature_flag f on f.feature_key = r.feature_key
                        join space_member sm on sm.principal_id = %s
                        join space s on s.space_id = sm.space_id
                        where r.feature_key = any(%s)
                          and not f.kill_switched
                          and r.effect = 'allow'
                          and (r.expires_at is null or r.expires_at > now())
                          and (
                            (r.scope_kind = 'space' and r.scope_id = sm.space_id)
                            or (r.scope_kind = 'division' and s.division_id is not null and r.scope_id = s.division_id)
                          )
                        """,
                        (principal_id, off_keys),
                    ).fetchall()
                    pilot_set: set[str] = set()
                    for cr in cand_rows:
                        fk = cr["feature_key"]
                        if fk in pilot_set:
                            continue
                        if is_feature_enabled(conn, fk, principal_id, space_id=cr["space_id"]):
                            pilot_set.add(fk)
                    # Compliance officers need to inspect/decide redacted releases created under room/user pilots.
                    if (
                        "redacted_releases" in off_keys
                        and "redacted_releases" not in pilot_set
                        and can(conn, principal_id, "approvals.compliance")
                        and conn.execute(
                            """
                            select 1 from feature_flag f
                            join feature_flag_rule r on r.feature_key = f.feature_key
                            where f.feature_key = 'redacted_releases'
                              and not f.kill_switched
                              and r.effect = 'allow'
                              and (r.expires_at is null or r.expires_at > now())
                            limit 1
                            """
                        ).fetchone()
                    ):
                        pilot_set.add("redacted_releases")
                    scoped_pilots = sorted(pilot_set)
            ver_row = conn.execute("select coalesce(sum(version), 0) as v from feature_flag").fetchone()
            return {
                "features": features,
                "scoped_pilots": scoped_pilots,
                "version": int(ver_row["v"]) if ver_row else 0,
                "private_room_policy": settings["private_room_policy"],
            }

    @router.get("/v1/features/catalog")
    def get_feature_catalog(viewer: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            _require_active(conn, viewer)
            ensure_feature_catalog(conn)  # so a feature added since the last write is listed
            settings = get_feature_settings(conn, who=True)
            flags = conn.execute("select * from feature_flag order by feature_key").fetchall()
            flags_by_key = {f["feature_key"]: f for f in flags}

            can_govern = can(conn, viewer, "features.govern")
            can_pause = can(conn, viewer, "safety.pause")
            can_comp = can(conn, viewer, "policies.compliance")
            owned_keys = {f["feature_key"] for f in flags if is_feature_owner(conn, viewer, f)}

            # H6: Never expose feature governance metadata, scoped user/room rules, or ACG groups to arbitrary users.
            if not (can_govern or can_pause or can_comp or owned_keys):
                raise HTTPException(403, "you do not have permission to view feature flag governance")

            visible_flags = flags if (can_govern or can_pause or can_comp) else [
                f for f in flags if f["feature_key"] in owned_keys
            ]
            visible_keys = {f["feature_key"] for f in visible_flags}

            rules = conn.execute(
                """
                select * from feature_flag_rule
                where expires_at is null or expires_at > now()
                order by feature_key, scope_kind, scope_id
                """
            ).fetchall()
            rules_by_key: dict[str, list[dict[str, Any]]] = {}
            for r in rules:
                if r["feature_key"] in visible_keys:
                    rules_by_key.setdefault(r["feature_key"], []).append(r)

            effective = evaluate_features(conn, viewer)
            order_index = {spec.key: idx for idx, spec in enumerate(FEATURE_CATALOG)}
            items = []
            for f in sorted(visible_flags, key=lambda row: order_index.get(row["feature_key"], 999)):
                spec = CATALOG_BY_KEY.get(f["feature_key"])
                owner_match = f["feature_key"] in owned_keys
                items.append(
                    {
                        **f,
                        "tool_patterns": list(spec.tool_patterns) if spec else [],
                        "effective_for_viewer": bool(effective.get(f["feature_key"], True)),
                        "is_owner": owner_match,
                        "can_kill": owner_match or can_govern or can_pause,
                        "rules": rules_by_key.get(f["feature_key"], []),
                    }
                )

            req_rows = conn.execute(
                """
                select r.*, p.display_name as requested_by_name
                from feature_change_request r
                left join principal p on p.principal_id = r.requested_by
                order by case when r.status = 'pending' then 0 when r.status = 'scheduled' then 1 else 2 end,
                         r.created_at desc
                limit 100
                """
            ).fetchall()
            enriched_reqs = [_enrich_request(conn, r, flags_by_key, viewer) for r in req_rows]
            if not (can_govern or can_comp):
                enriched_reqs = [
                    r
                    for r in enriched_reqs
                    if r["requested_by"] == viewer or r["can_decide"] or r["feature_key"] in owned_keys
                ]

            # Only send firm role and ACG group catalogs to governors (H6).
            roles = (
                conn.execute("select role_id, name, built_in from access_role order by built_in desc, name").fetchall()
                if can_govern
                else []
            )
            groups = (
                conn.execute("select group_id, display_name from acg_group order by display_name").fetchall()
                if can_govern
                else []
            )
            return {
                "settings": settings,
                "can_govern": can_govern,
                "can_kill_any": can_govern or can_pause,
                "features": items,
                "requests": enriched_reqs,
                "roles": roles,
                "groups": groups,
            }

    @router.put("/v1/features/settings")
    def update_feature_settings(body: FeatureSettingsIn, _=EdgeOrCoreCaller) -> dict:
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

    @router.put("/v1/features/{feature_key}/governance")
    def update_feature_governance(feature_key: str, body: FeatureGovernanceIn, _=EdgeOrCoreCaller) -> dict:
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

    @router.post("/v1/features/{feature_key}/kill")
    def kill_switch_feature(feature_key: str, body: FeatureKillIn, _=EdgeOrCoreCaller) -> dict:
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
                raise HTTPException(403, "only the feature owner or an admin with pause/feature permissions can do this")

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

            # M8: Lift kill switch uses explicit `lift_kill` action identically on direct & approval paths.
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

    # ------------------------------------------------------------ change requests & Temporal lifecycle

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
            flags_by_key = {f["feature_key"]: f for f in conn.execute("select * from feature_flag").fetchall()}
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
            flags_by_key = {f["feature_key"]: f for f in conn.execute("select * from feature_flag").fetchall()}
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
            flag = conn.execute("select * from feature_flag where feature_key = %s", (row["feature_key"],)).fetchone()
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
            raise HTTPException(400, f"scheduled_for cannot be more than {MAX_FUTURE_DAYS} days in the future")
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

            # M3: Authorize requester BEFORE validating target scope ids (no private-room existence oracle!).
            if not _may_request_change(conn, body.actor, flag, scope_kind=scope_kind, scope_id=scope_id):
                raise HTTPException(403, "only feature owners, governors, or authorized admins can request feature changes")

            if body.action == "set_rule":
                if scope_kind == "division":
                    if not conn.execute("select 1 from division where division_id = %s", (scope_id,)).fetchone():
                        raise HTTPException(400, "invalid target scope")
                elif scope_kind == "group":
                    if not conn.execute("select 1 from acg_group where group_id = %s", (scope_id,)).fetchone():
                        raise HTTPException(400, "invalid target scope")
                elif scope_kind == "space":
                    sp = conn.execute("select space_id, kind from space where space_id = %s", (scope_id,)).fetchone()
                    if not sp:
                        raise HTTPException(400, "invalid target scope")
                    # Never let non-members target private/personal rooms they don't belong to (anti-oracle).
                    if sp["kind"] != "division":
                        mem = conn.execute(
                            "select 1 from space_member where space_id = %s and principal_id = %s",
                            (scope_id, body.actor),
                        ).fetchone()
                        if not mem:
                            raise HTTPException(400, "invalid target scope")
                elif scope_kind == "user" and not conn.execute(
                    "select 1 from principal where principal_id = %s and not is_service", (scope_id,)
                ).fetchone():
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

    @router.post("/v1/feature-requests/{request_id}/decide")
    def decide_feature_request(request_id: str, body: FeatureDecisionIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            _require_active(conn, body.principal_id)
            late = conn.execute(
                """select r.*, f.approval_policy from feature_change_request r join feature_flag f using (feature_key)
                   where r.request_id = %s for update of r""",
                (request_id,),
            ).fetchone()
            expired = bool(late) and window_over(late, (late["approval_policy"] or {}).get("ttl_hours"))
            if expired:
                _expire(conn, late)
        if expired:  # outside the transaction, so that it stays expired
            raise HTTPException(409, WINDOW_OVER)
        with db.tx() as conn:
            row = conn.execute(
                "select * from feature_change_request where request_id = %s for update", (request_id,)
            ).fetchone()
            if not row:
                raise HTTPException(404, "unknown feature request")
            flag = conn.execute(
                "select * from feature_flag where feature_key = %s for update", (row["feature_key"],)
            ).fetchone()
            if not flag:
                raise HTTPException(404, "unknown feature")

            ok, deny_reason = can_decide_feature_stage(conn, row, flag, body.principal_id)
            if not ok:
                raise HTTPException(403, deny_reason or "not authorized to decide this stage")

            clean_reason = body.reason.strip()[:1000] or None
            stages, outcome, next_idx = advance_stage_decision(
                row.get("stages") or [],
                int(row.get("current_stage") or 0),
                principal_id=body.principal_id,
                allow=body.allow,
                reason=clean_reason,
            )

            decider = principal_name(conn, body.principal_id)

            if outcome == "declined":
                updated = conn.execute(
                    """
                    update feature_change_request
                    set status = 'declined', stages = %s::jsonb, decision_reason = %s, updated_at = now()
                    where request_id = %s
                    returning *
                    """,
                    (json.dumps(stages), clean_reason, request_id),
                ).fetchone()
                settle_feature_request(
                    conn, request_id, f"Declined by {decider}", notify_users=(body.principal_id,)
                )
                if row["requested_by"] != body.principal_id:
                    notify(
                        conn,
                        [row["requested_by"]],
                        kind="approval.decided",
                        severity="info",
                        title=f"Feature request declined: {flag['display_name']}",
                        body=clean_reason or f"{body.principal_id} declined the request.",
                        link="/admin/features",
                        dedupe_key=f"feat_dec:{request_id}:declined",
                        source={"feature_request_id": request_id, "feature_key": flag["feature_key"]},
                    )
                return {
                    "applied": False,
                    "request": _enrich_request(conn, updated, {flag["feature_key"]: flag}, body.principal_id),
                }

            if outcome == "next_stage":
                updated = conn.execute(
                    """
                    update feature_change_request
                    set stages = %s::jsonb, current_stage = %s,
                        decision_reason = coalesce(%s, decision_reason), updated_at = now()
                    where request_id = %s
                    returning *
                    """,
                    (json.dumps(stages), next_idx, clean_reason, request_id),
                ).fetchone()
                settle_feature_request(
                    conn,
                    request_id,
                    f"{decider} approved this step",
                    up_to_stage=next_idx,
                    notify_users=(body.principal_id,),
                )
                notify_feature_stage_in_tx(conn, updated, flag)
                return {
                    "applied": False,
                    "request": _enrich_request(conn, updated, {flag["feature_key"]: flag}, body.principal_id),
                }

            # Final stage approved!
            # M7: Apply immediately inside the decide transaction whenever nothing is scheduled for the future
            # so a dropped Temporal signal can never delay an approved change.
            scheduled_for = row.get("scheduled_for")
            is_future_sched = bool(scheduled_for and scheduled_for > datetime.now(UTC))
            next_status = "scheduled" if is_future_sched else "approved"
            updated = conn.execute(
                """
                update feature_change_request
                set status = %s, stages = %s::jsonb, current_stage = %s,
                    decision_reason = coalesce(%s, decision_reason), updated_at = now()
                where request_id = %s
                returning *
                """,
                (next_status, json.dumps(stages), len(stages), clean_reason, request_id),
            ).fetchone()

            applied = False
            if not is_future_sched:
                try:
                    updated = apply_feature_change_in_tx(conn, updated, actor=body.principal_id)
                except ValueError as exc:
                    raise HTTPException(409, str(exc)) from exc
                applied = True
                if row["requested_by"] != body.principal_id:
                    notify(
                        conn,
                        [row["requested_by"]],
                        kind="approval.decided",
                        severity="info",
                        title=f"Feature change applied: {flag['display_name']}",
                        body=f"Approved by {body.principal_id} and live now.",
                        link="/admin/features",
                        dedupe_key=f"feat_dec:{request_id}:applied",
                        source={"feature_request_id": request_id, "feature_key": flag["feature_key"]},
                    )
            settle_feature_request(
                conn, request_id, f"Approved by {decider}", notify_users=(body.principal_id,)
            )
            return {
                "applied": applied,
                "request": _enrich_request(conn, updated, {flag["feature_key"]: flag}, body.principal_id),
            }

    @router.post("/v1/feature-requests/{request_id}/apply")
    def apply_feature_request(request_id: str, _=ServiceCaller) -> dict:
        """Called by the Temporal worker activity once approved (idempotent if already applied in /decide)."""
        with db.tx() as conn:
            row = conn.execute(
                "select * from feature_change_request where request_id = %s for update", (request_id,)
            ).fetchone()
            if not row:
                raise HTTPException(404, "unknown feature request")
            if row["status"] == "applied":
                return row
            if row["status"] not in ("approved", "scheduled"):
                raise HTTPException(409, f"cannot apply feature request in status {row['status']!r}")
            flag = conn.execute("select * from feature_flag where feature_key = %s", (row["feature_key"],)).fetchone()
            stages = row.get("stages") or []
            last_decider = (stages[-1].get("decided_by") if stages else None) or row["requested_by"]
            try:
                with conn.transaction():
                    updated = apply_feature_change_in_tx(conn, row, actor=last_decider)
            except ValueError as exc:
                # It can never be applied any more, so it ends here and the person who asked hears why.
                updated = conn.execute(
                    """update feature_change_request set status = 'cancelled', decision_reason = %s, updated_at = now()
                       where request_id = %s returning *""",
                    (str(exc)[:500], request_id),
                ).fetchone()
                name = flag["display_name"] if flag else row["feature_key"]
                notify(
                    conn,
                    [row["requested_by"]],
                    kind="approval.decided",
                    severity="info",
                    title=f"Feature change could not be applied: {name}",
                    body=f"It was approved, but {exc}.",
                    link="/admin/features",
                    dedupe_key=f"feat_dec:{request_id}:cancelled",
                    source={"feature_request_id": request_id, "feature_key": row["feature_key"]},
                )
                return updated
            if flag:
                notify(
                    conn,
                    [row["requested_by"]],
                    kind="approval.decided",
                    severity="info",
                    title=f"Feature change applied: {flag['display_name']}",
                    body=f"Your change to {flag['display_name']} is now live.",
                    link="/admin/features",
                    dedupe_key=f"feat_dec:{request_id}:applied",
                    source={"feature_request_id": request_id, "feature_key": flag["feature_key"]},
                )
            return updated

    @router.post("/v1/feature-requests/{request_id}/revert")
    def revert_feature_request(request_id: str, _=ServiceCaller) -> dict:
        """Called by the Temporal worker activity (or sweeper) when a time-boxed rollout's ``expires_at`` elapses."""
        with db.tx() as conn:
            row = conn.execute(
                "select * from feature_change_request where request_id = %s for update", (request_id,)
            ).fetchone()
            if not row:
                raise HTTPException(404, "unknown feature request")
            if row.get("reverted_at") is not None or row["status"] != "applied":
                return row
            flag = conn.execute("select * from feature_flag where feature_key = %s", (row["feature_key"],)).fetchone()
            updated = revert_feature_change_in_tx(conn, row)
            if flag:
                notify(
                    conn,
                    [row["requested_by"]],
                    kind="feature.reverted",
                    severity="info",
                    title=f"Time-boxed feature rule expired: {flag['display_name']}",
                    body=f"The temporary rule for {flag['display_name']} has automatically reverted.",
                    link="/admin/features",
                    dedupe_key=f"feat_rev:{request_id}",
                    source={"feature_request_id": request_id, "feature_key": flag["feature_key"]},
                )
            return updated

    @router.post("/v1/feature-requests/{request_id}/notify")
    def notify_feature_request(request_id: str, body: FeatureNotifyIn, _=ServiceCaller) -> dict:
        """Called by the Temporal worker activity for stage notifications & SLA reminders."""
        with db.tx() as conn:
            row = conn.execute(
                "select * from feature_change_request where request_id = %s", (request_id,)
            ).fetchone()
            if not row:
                raise HTTPException(404, "unknown feature request")
            flag = conn.execute("select * from feature_flag where feature_key = %s", (row["feature_key"],)).fetchone()
            if not flag:
                return {"notified": []}
            told = notify_feature_stage_in_tx(conn, row, flag, reminder=body.reminder)
            return {"notified": told}

    @router.post("/v1/feature-requests/{request_id}/expire")
    def expire_feature_request(request_id: str, _=ServiceCaller) -> dict:
        """Called by the Temporal worker activity when an unapproved request passes its TTL."""
        with db.tx() as conn:
            row = conn.execute(
                "select * from feature_change_request where request_id = %s for update", (request_id,)
            ).fetchone()
            if not row:
                raise HTTPException(404, "unknown feature request")
            if row["status"] != "pending":
                return row
            return _expire(conn, row)

    @router.post("/v1/feature-requests/{request_id}/cancel")
    def cancel_feature_request(request_id: str, body: FeatureCancelIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            _require_active(conn, body.actor)
            row = conn.execute(
                "select * from feature_change_request where request_id = %s for update", (request_id,)
            ).fetchone()
            if not row:
                raise HTTPException(404, "unknown feature request")
            if row["status"] not in ("pending", "scheduled"):
                raise HTTPException(409, f"cannot cancel request in status {row['status']!r}")
            flag = conn.execute("select * from feature_flag where feature_key = %s", (row["feature_key"],)).fetchone()
            allowed = (
                row["requested_by"] == body.actor
                or can(conn, body.actor, "features.govern")
                or (flag is not None and is_feature_owner(conn, body.actor, flag))
            )
            if not allowed:
                raise HTTPException(403, "only the requester, feature owner, or feature governance admin can cancel this")
            updated = conn.execute(
                """
                update feature_change_request
                set status = 'cancelled', decision_reason = %s, updated_at = now()
                where request_id = %s
                returning *
                """,
                (body.reason.strip() or f"Cancelled by {body.actor}", request_id),
            ).fetchone()
            settle_feature_request(conn, request_id, "No longer needed", notify_users=(body.actor,))
            return updated

    return router
