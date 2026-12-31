from __future__ import annotations

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, ServiceCaller
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import can
from session_svc.approvals.confirmations import person_first
from session_svc.approvals.gate.tool_gate import ToolGate
from session_svc.approvals.policy_matching import evaluate_approval_policies
from session_svc.approvals.policy_schemas import SimulateApprovalIn, ToolGateCheckIn, _NobodyToApprove
from session_svc.config.roles import _require_active
from session_svc.config.tool_arguments import canonical_tool_args


def add_tool_gate_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/policies/simulate-approval")
    def simulate_approval(body: SimulateApprovalIn, _=EdgeOrCoreCaller) -> dict:
        """Dry-run simulator: test which declarative approval policies & stages fire for a given call."""
        with db.tx() as conn:
            _require_active(conn, body.actor)
            is_comp = can(conn, body.actor, "policies.compliance")
            is_plat = can(conn, body.actor, "policies.platform")
            space = conn.execute("select * from space where space_id = %s", (body.space_id,)).fetchone()
            if not space:
                raise HTTPException(404, "unknown space")
            label_ids = list(body.label_ids)
            hide_groups = False
            if not is_comp:
                hide_groups = True
                if is_plat:
                    if space["kind"] != "division":
                        raise HTTPException(404, "unknown space")
                else:
                    div_id = space.get("division_id")
                    if not div_id or not can(conn, body.actor, "policies.division", div_id):
                        raise HTTPException(404, "unknown space")
                ep = conn.execute(
                    "select permitted_label_ids from epoch where space_id = %s and epoch = %s",
                    (space["space_id"], space["current_epoch"]),
                ).fetchone()
                allowed_lids = set(ep["permitted_label_ids"]) if ep else set()
                label_ids = [lid for lid in label_ids if lid in allowed_lids]
            res = evaluate_approval_policies(
                conn,
                space=space,
                tool=body.tool,
                label_ids=label_ids,
                untrusted_data_read=body.untrusted_data_read,
                args=canonical_tool_args(body.tool, body.args),
            )
            res = person_first(body.tool, res, conn=conn)
            if hide_groups:
                res.pop("touched_groups", None)
            return res

    @router.post("/v1/tasks/check-tool-approval")
    def check_tool_approval(body: ToolGateCheckIn, _=ServiceCaller) -> dict:
        """Runtime gate called before executing an MCP tool.

        Enforces live kill-switches, recipient flow checks (for actions.*), declarative approval policies,
        and per-call / content-bound digests so approvals cannot be replayed across different arguments or calls.
        """
        try:
            with db.tx() as conn:
                return ToolGate(conn, body).answer()
        except _NobodyToApprove as exc:
            return {"status": "declined", "reason": str(exc)}
