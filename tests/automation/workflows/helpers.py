"""Integration & security tests for Autonomous Workflow Agents, Adaptable Event Bus,
Per-User OAuth Connectors, Human-Authorized Division/Service Writes, and Daily Digest."""

from __future__ import annotations

import hashlib
import hmac

from tests.conftest import ok


def _wf(s, **kw) -> dict:
    return ok(s.post("/v1/workflows", json={"actor": "wf_admin", **kw}), 200)


def _run_claim(s, wf_id: str, actor: str = "wf_admin", **kw) -> tuple[dict, str]:
    run = ok(s.post(f"/v1/workflows/{wf_id}/run", json={"actor": actor, **kw}), 200)
    claimed = ok(s.post("/v1/launches/claim", json={"limit": 10}))
    mine = [c for c in claimed if c["launch_id"] == run["launch_id"]]
    assert len(mine) == 1
    return run, mine[0]["task_id"]


def _gate(s, task_id: str, tool: str, args: dict, **kw) -> dict:
    return ok(
        s.post("/v1/tasks/check-tool-approval", json={"task_id": task_id, "tool": tool, "args": args, **kw}),
        200,
    )


def _mint(b, task_id: str, tool: str, **kw):
    return b.post("/v1/task-tokens", json={"task_id": task_id, "tool": tool, **kw})


def _connector(s, server_id: str, **kw) -> dict:
    body = {"actor": "wf_admin", "server_id": server_id, "display_name": server_id, "enabled": True, **kw}
    return ok(s.post("/v1/connectors", json=body), 200)


def _sig(secret: str, payload: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()


def _ingest(
    s,
    source_id: str,
    body: bytes,
    *,
    header: str = "X-DocuSign-Sig",
    sig: str | None = None,
    secret: str | None = None,
    extra: dict | None = None,
):
    headers = {"Content-Type": "application/json", **(extra or {})}
    if sig is not None:
        headers[header] = sig
    elif secret is not None:
        headers[header] = _sig(secret, body)
    return s.post(f"/v1/events/ingest/{source_id}", content=body, headers=headers)


def _cancel(s, task_id: str) -> None:
    s.post(f"/v1/tasks/{task_id}/status", json={"status": "cancelled"})


_BUS_EVENT_FIELDS = {
    "bus_event_id", "source_id", "event_type", "subject_ref", "space_id", "epoch", "principal_id", "label_ids", "payload",
    "trust_level", "idempotency_key", "causation_id", "chain_depth", "occurred_at", "received_at", "dispatched",
}  # fmt: skip
