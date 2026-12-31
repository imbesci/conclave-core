from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import can, permission_scopes
from session_svc.agents.model_quality import PERIODS, model_quality
from session_svc.approvals.confirmations import person_first
from session_svc.approvals.policy_matching import evaluate_approval_policies
from session_svc.config.platform_settings import latest_platform_config
from session_svc.config.tool_arguments import canonical_tool_args
from session_svc.features.catalog import FEATURE_CATALOG
from session_svc.features.evaluation import ensure_feature_catalog, get_feature_settings
from session_svc.files.room_files import AgentsOrCoreCaller
from session_svc.platform_tools.reading.common import _require_operator_task
from session_svc.platform_tools.reading.schemas import AdminSimulateApprovalIn, AdminSpendIn
from session_svc.tasks.runs_router import _RUNNING, MAX_RUNS
from session_svc.tasks.runs_router import _readable as _readable_runs
from session_svc.tasks.runs_router import _view as _run_view
from session_svc.tasks.spend import _COST, _caps, _month


def _admin_simulate_approval_for_task(task_id: str, body: AdminSimulateApprovalIn, db: Database) -> dict:
    with db.tx() as conn:
        _task, _space, actor = _require_operator_task(
            conn,
            task_id,
            "admin.simulate_approval",
            "policies.platform",
            "policies.compliance",
            "policies.division",
        )
        sp = conn.execute("select * from space where space_id = %s", (body.space_id,)).fetchone()
        if not sp:
            raise HTTPException(404, "unknown space")
        is_comp = can(conn, actor, "policies.compliance")
        is_plat = can(conn, actor, "policies.platform")
        label_ids = list(body.label_ids)
        if not is_comp:
            if is_plat:
                if sp["kind"] != "division":
                    raise HTTPException(404, "unknown space")
            else:
                div_id = sp.get("division_id")
                if not div_id or not can(conn, actor, "policies.division", div_id):
                    raise HTTPException(404, "unknown space")
            ep = conn.execute(
                "select permitted_label_ids from epoch where space_id = %s and epoch = %s",
                (sp["space_id"], sp["current_epoch"]),
            ).fetchone()
            allowed_lids = set(ep["permitted_label_ids"]) if ep else set()
            label_ids = [lid for lid in label_ids if lid in allowed_lids]
        res = evaluate_approval_policies(
            conn,
            space=sp,
            tool=body.tool,
            label_ids=label_ids,
            untrusted_data_read=body.untrusted_data_read,
            args=canonical_tool_args(body.tool, body.args),
        )
        res = person_first(body.tool, res, conn=conn)
        if not is_comp:
            res.pop("touched_groups", None)
        return res


def _admin_spend_summary_for_task(task_id: str, body: AdminSpendIn, db: Database) -> dict:
    with db.tx() as conn:
        _task, _space, actor = _require_operator_task(
            conn, task_id, "admin.spend_summary", "spend.view", "spend.manage"
        )
        scopes = permission_scopes(conn, actor, "spend.view") | permission_scopes(conn, actor, "spend.manage")
        firm = "*" in scopes
        start, end = _month(body.month)
        args = {"start": start, "end": end, "firm": firm, "divs": sorted(scopes)}
        where = """t.parent_task_id is null and t.purpose <> 'widget'
                       and t.created_at >= %(start)s::timestamp at time zone 'utc'
                       and t.created_at < %(end)s::timestamp at time zone 'utc'
                       and (%(firm)s or s.division_id = any(%(divs)s))"""
        totals = conn.execute(
            f"select count(*)::int as runs, coalesce(sum({_COST}), 0)::float8 as usd from task t join space s using (space_id) where {where}",
            args,
        ).fetchone()
        by_division = conn.execute(
            f"""select coalesce(s.division_id, 'personal') as division_id, count(*)::int as runs,
                           coalesce(sum({_COST}), 0)::float8 as usd
                    from task t join space s using (space_id) where {where}
                    group by 1 order by usd desc limit 30""",
            args,
        ).fetchall()
        by_person = conn.execute(
            f"""select t.requested_by, coalesce(p.display_name, t.requested_by) as display_name,
                           count(*)::int as runs, coalesce(sum({_COST}), 0)::float8 as usd
                    from task t join space s using (space_id) left join principal p on p.principal_id = t.requested_by
                    where {where} group by 1, 2 order by usd desc limit 20""",
            args,
        ).fetchall()
        caps = _caps(conn, firm=firm, divisions=sorted(scopes))
        return {
            "month": start.strftime("%Y-%m"),
            "total_usd": round(float(totals["usd"]), 4),
            "total_runs": totals["runs"],
            "caps": caps,
            "by_division": by_division,
            "top_people": by_person,
        }


def _admin_runs_list_for_task(task_id: str, limit: int, db: Database) -> dict:
    cap = max(1, min(limit, MAX_RUNS))
    with db.tx() as conn:
        _task, _space, actor = _require_operator_task(conn, task_id, "admin.runs_list", "runs.manage")
        rows = conn.execute(_RUNNING, (actor, cap + 1)).fetchall()
        more = len(rows) > cap
        rows = rows[:cap]
        mine, oversight = _readable_runs(conn, rows, actor)
        return {
            "runs": [_run_view(r, r["task_id"] in mine, oversight) for r in rows],
            "count": len(rows),
            "more": more,
        }


def _admin_features_status_for_task(task_id: str, category: str, db: Database) -> dict:
    with db.tx() as conn:
        _task, _space, _actor = _require_operator_task(
            conn, task_id, "admin.features_status", "features.govern"
        )
        ensure_feature_catalog(conn)
        flags = conn.execute(
            "select feature_key, parent_key, category, display_name, default_enabled, kill_switched, kill_reason from feature_flag order by category, feature_key"
        ).fetchall()
        if category.strip():
            flags = [f for f in flags if f["category"] == category.strip()]
        rules = conn.execute(
            """select feature_key, scope_kind, scope_id, effect, expires_at
                   from feature_flag_rule where expires_at is null or expires_at > now()"""
        ).fetchall()
        pending = conn.execute(
            """select request_id, feature_key, action, status, requested_by, created_at
                   from feature_change_request where status = 'pending' order by created_at desc limit 30"""
        ).fetchall()
        return {
            "settings": get_feature_settings(conn),
            "flags": flags,
            "active_rules": rules,
            "pending_requests": pending,
            "catalog_count": len(FEATURE_CATALOG),
        }


def _admin_connectors_status_for_task(task_id: str, db: Database) -> dict:
    with db.tx() as conn:
        _task, _space, _actor = _require_operator_task(
            conn, task_id, "admin.connectors_status", "connectors.manage"
        )
        pc = latest_platform_config(conn)
        rows = conn.execute(
            """select server_id, display_name, description, url, auth_type, access_mode, rollout_scope,
                          allowed_divisions, allowed_spaces, enabled, label_groups, is_public_data,
                          allow_shared_room_reads, catalog_version, catalog_synced_at
                   from connector_config order by server_id"""
        ).fetchall()
        return {
            "actions_frozen": bool(pc.get("actions_frozen", False)),
            "disabled_servers": list(pc.get("disabled_servers") or []),
            "disabled_tools": list(pc.get("disabled_tools") or []),
            "connectors": rows,
            "count": len(rows),
        }


def add_administration_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/tasks/{task_id}/admin/simulate-approval")
    def admin_simulate_approval_for_task(
        task_id: str, body: AdminSimulateApprovalIn, _=AgentsOrCoreCaller
    ) -> dict:
        return _admin_simulate_approval_for_task(task_id, body, db)

    @router.post("/v1/tasks/{task_id}/admin/spend-summary")
    def admin_spend_summary_for_task(task_id: str, body: AdminSpendIn, _=AgentsOrCoreCaller) -> dict:
        return _admin_spend_summary_for_task(task_id, body, db)

    @router.get("/v1/tasks/{task_id}/admin/runs-list")
    def admin_runs_list_for_task(task_id: str, limit: int = 50, _=AgentsOrCoreCaller) -> dict:
        return _admin_runs_list_for_task(task_id, limit, db)

    @router.get("/v1/tasks/{task_id}/admin/model-quality")
    def admin_model_quality_for_task(task_id: str, days: int = 30, _=AgentsOrCoreCaller) -> dict:
        if days not in PERIODS:
            days = 30
        with db.tx() as conn:
            _task, _space, _actor = _require_operator_task(
                conn, task_id, "admin.model_quality", "models.manage"
            )
            return model_quality(conn, days)

    @router.get("/v1/tasks/{task_id}/admin/features-status")
    def admin_features_status_for_task(task_id: str, category: str = "", _=AgentsOrCoreCaller) -> dict:
        return _admin_features_status_for_task(task_id, category, db)

    @router.get("/v1/tasks/{task_id}/admin/connectors-status")
    def admin_connectors_status_for_task(task_id: str, _=AgentsOrCoreCaller) -> dict:
        return _admin_connectors_status_for_task(task_id, db)
