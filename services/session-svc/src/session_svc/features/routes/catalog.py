from __future__ import annotations

from typing import Any

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, ServiceCaller
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import can
from session_svc.config.roles import _require_active
from session_svc.features.catalog import CATALOG_BY_KEY, FEATURE_CATALOG
from session_svc.features.evaluation import (
    ensure_feature_catalog,
    evaluate_features,
    get_feature_settings,
    is_feature_enabled,
)
from session_svc.features.request_rules import _enrich_request
from session_svc.features.validation import is_feature_owner


def add_catalog_routes(router: APIRouter, db: Database) -> None:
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
            ensure_feature_catalog(conn)
            settings = get_feature_settings(conn, who=True)
            flags = conn.execute("select * from feature_flag order by feature_key").fetchall()
            flags_by_key = {f["feature_key"]: f for f in flags}

            can_govern = can(conn, viewer, "features.govern")
            can_pause = can(conn, viewer, "safety.pause")
            can_comp = can(conn, viewer, "policies.compliance")
            owned_keys = {f["feature_key"] for f in flags if is_feature_owner(conn, viewer, f)}

            if not (can_govern or can_pause or can_comp or owned_keys):
                raise HTTPException(403, "you do not have permission to view feature flag governance")

            visible_flags = (
                flags
                if (can_govern or can_pause or can_comp)
                else [f for f in flags if f["feature_key"] in owned_keys]
            )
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

            roles = (
                conn.execute(
                    "select role_id, name, built_in from access_role order by built_in desc, name"
                ).fetchall()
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
