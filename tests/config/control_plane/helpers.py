"""Tests for the declarative configuration control plane:
1. Scoped admin RBAC (platform_admin vs division_admin vs compliance_admin — zero god-mode)
2. Platform config versioning, emergency kill-switches (actions_frozen, disabled_servers), connector rollout scopes
3. Declarative multi-stage approval policies (e.g. requester -> compliance / division_admin) + simulator + separation of duties
4. Self-serve division space creation, admission dry-run impact preview, live admission update & label_mode override
5. Per-room concurrency caps and versioned desk playbooks & schedules
"""

from __future__ import annotations

from tests.conftest import ok

BASE_CREDIT_TOOLS = ["store1.*", "docs.*", "sandbox.*", "actions.email_send"]


def _plat(s, actor: str, reason: str = "test", **kw):
    return s.post("/v1/config/platform", json={"actor": actor, "reason": reason, **kw})


def _div(s, actor: str, div_id: str = "div_credit", **kw):
    return s.patch(f"/v1/divisions/{div_id}", json={"actor": actor, **kw})


def _pol(s, actor: str, **kw):
    return s.post("/v1/approval-policies", json={"actor": actor, **kw})


def _gate(s, tid: str, tool: str, args: dict, **kw):
    return s.post("/v1/tasks/check-tool-approval", json={"task_id": tid, "tool": tool, "args": args, **kw})


def _decide(s, aid: str, pid: str, allow: bool = True):
    return s.post(f"/v1/approvals/{aid}/decide", json={"principal_id": pid, "allow": allow})


def _read(s, tid: str, server: str, items: list[dict]):
    ok(s.post(f"/v1/tasks/{tid}/reads", json={"server": server, "items": items}))


def _end(s, tid: str, status: str = "done"):
    ok(s.post(f"/v1/tasks/{tid}/status", json={"status": status}))
