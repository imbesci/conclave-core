from __future__ import annotations

import os
import time
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx
from conclave_contracts import EpochInfo
from conclave_telemetry import inject_trace_headers


def service_headers(service: str) -> dict[str, str]:
    if os.environ.get("CONCLAVE_SERVICE_AUTH", "static") == "k8s":
        token = Path(os.environ.get("CONCLAVE_PROJECTED_TOKEN", "/var/run/secrets/conclave/token")).read_text().strip()
    else:
        token = os.environ.get("CONCLAVE_SERVICE_TOKEN", "dev-service-token")
    return inject_trace_headers({"Authorization": f"Bearer {token}", "X-Conclave-Service": service})


class CoreClient:
    """Calls conclave-core as a service. Epoch lookups are cached briefly; revocation checks bypass the cache."""

    def __init__(self, service: str, session_url: str | None = None, policy_url: str | None = None,
                 transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.service = service
        self.session_url = (session_url or os.environ.get("CONCLAVE_SESSION_URL", "http://localhost:8101")).rstrip("/")
        self.policy_url = (policy_url or os.environ.get("CONCLAVE_POLICY_URL", "http://localhost:8102")).rstrip("/")
        self._transport = transport
        self._epochs: dict[tuple[str, int], tuple[float, EpochInfo]] = {}
        self._runtime_cfg: tuple[float, dict[str, Any]] | None = None

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(headers=service_headers(self.service), timeout=10, transport=self._transport)

    async def _get(self, url: str, **params: Any) -> Any:
        async with self._client() as c:
            r = await c.get(url, params=params or None)
            r.raise_for_status()
            return r.json()

    async def _post(self, url: str, body: Any) -> Any:
        async with self._client() as c:
            r = await c.post(url, json=body)
            r.raise_for_status()
            return r.json()

    async def epoch(self, space: str, epoch: int, max_age: float = 15.0) -> EpochInfo:
        key = (space, epoch)
        hit = self._epochs.get(key)
        if hit and time.monotonic() - hit[0] < max_age:
            return hit[1]
        info = EpochInfo(**await self._get(f"{self.session_url}/v1/spaces/{space}/epochs/{epoch}"))
        self._epochs[key] = (time.monotonic(), info)
        return info

    async def task(self, task_id: str) -> dict:
        return await self._get(f"{self.session_url}/v1/tasks/{task_id}")

    async def record_reads(self, task_id: str, server: str, items: list[dict]) -> None:
        if items:
            await self._post(f"{self.session_url}/v1/tasks/{task_id}/reads", {"server": server, "items": items})

    async def emit_events(self, events: list[dict[str, Any]]) -> int:
        """Report changed record or document ids and labels to core's event stream (ids and labels only)."""
        recorded = 0
        for i in range(0, len(events), 500):
            res = await self._post(f"{self.session_url}/v1/events", {"events": events[i : i + 500]})
            recorded += int(res.get("recorded", 0))
        return recorded

    async def label_set(self, task_id: str) -> list[int]:
        return (await self.label_set_info(task_id))["label_ids"]

    async def label_set_info(self, task_id: str) -> dict:
        return await self._get(f"{self.session_url}/v1/tasks/{task_id}/label-set")

    async def sandbox_scope(self, task_id: str, label_ids: list[int]) -> dict:
        """Which Python session the task belongs to, and whether its person may see everything labeled ``label_ids``."""
        return await self._post(f"{self.session_url}/v1/tasks/{task_id}/sandbox-scope", {"label_ids": label_ids})

    async def check_sandbox_scopes(self, scopes: list[dict]) -> list[dict]:
        return (await self._post(f"{self.session_url}/v1/sandbox-scopes/check", {"scopes": scopes}))["scopes"]

    async def record_sandbox_audit(
        self,
        *,
        task_id: str,
        session_id: str,
        session_kind: str,
        event_kind: str,
        sandbox_id: str | None = None,
        parent_session_id: str | None = None,
        detail: dict[str, Any] | None = None,
        source_event_id: int | None = None,
        occurred_at: datetime | None = None,
    ) -> None:
        """Put a sandbox lifecycle event in core's audit trail: ids and counts only.

        ``source_event_id`` is the sandbox's own number for the event. Sent again with the same one, it is kept once.
        ``occurred_at`` is when it happened, if that isn't now."""
        await self._post(
            f"{self.session_url}/v1/sandbox-audit",
            {
                "task_id": task_id,
                "session_id": session_id,
                "session_kind": session_kind,
                "event_kind": event_kind,
                "sandbox_id": sandbox_id,
                "parent_session_id": parent_session_id,
                "detail": detail or {},
                "source_event_id": source_event_id,
                "occurred_at": occurred_at.isoformat() if occurred_at else None,
            },
        )

    async def task_sources(self, task_id: str) -> list[dict[str, Any]]:
        return await self._get(f"{self.session_url}/v1/tasks/{task_id}/sources")

    async def intern_label(
        self,
        all_of: list[str] | None = None,
        any_of: list[str] | None = None,
        none_of: list[str] | None = None,
    ) -> int:
        body = {"all_of": all_of or [], "any_of": any_of or [], "none_of": none_of or []}
        return (await self._post(f"{self.policy_url}/v1/labels:intern", body))["label_id"]

    async def flow_allowed(self, label_ids: list[int], readers: list[str]) -> bool:
        return (await self._post(f"{self.policy_url}/v1/flow-check", {"label_ids": label_ids, "readers": readers}))["allowed"]

    async def create_artifact(self, **record: Any) -> str:
        return (await self._post(f"{self.session_url}/v1/artifacts", record))["artifact_id"]

    async def artifact(self, artifact_id: str, *, task_id: str | None = None, to_revise: bool = False) -> dict:
        """``to_revise``: 409 when a newer version was saved, as ``create_artifact`` with this parent would answer."""
        if task_id and to_revise:
            return await self._get(
                f"{self.session_url}/v1/artifacts/{artifact_id}", task_id=task_id, to_revise=True
            )
        if task_id:
            return await self._get(f"{self.session_url}/v1/artifacts/{artifact_id}", task_id=task_id)
        return await self._get(f"{self.session_url}/v1/artifacts/{artifact_id}")

    async def request_approval(self, task_id: str, tool: str, args_digest: str, summary: dict) -> dict:
        body = {"task_id": task_id, "tool": tool, "args_digest": args_digest, "summary": summary}
        return await self._post(f"{self.session_url}/v1/approvals", body)

    async def check_tool_approval(
        self, task_id: str, tool: str, args: dict[str, Any], *, call_id: str | None = None
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"task_id": task_id, "tool": tool, "args": args}
        if call_id is not None:
            body["call_id"] = call_id
        return await self._post(f"{self.session_url}/v1/tasks/check-tool-approval", body)

    async def runtime_config(self, max_age: float = 2.0) -> dict[str, Any]:
        hit = self._runtime_cfg
        if hit and time.monotonic() - hit[0] < max_age:
            return hit[1]
        cfg = await self._get(f"{self.session_url}/v1/config/runtime")
        self._runtime_cfg = (time.monotonic(), cfg)
        return cfg

    async def principal(self, principal_id: str) -> dict | None:
        async with self._client() as c:
            r = await c.get(f"{self.session_url}/v1/principals/{principal_id}")
            if r.status_code == 404:
                return None
            r.raise_for_status()
            return r.json()

    async def list_task_slide_packs(self, task_id: str) -> list[dict[str, Any]]:
        return await self._get(f"{self.session_url}/v1/tasks/{task_id}/slide-packs")

    async def resolve_task_slide_pack(self, task_id: str, ref: str | None = None) -> dict[str, Any] | None:
        params = {"ref": ref} if ref else None
        async with self._client() as c:
            r = await c.get(f"{self.session_url}/v1/tasks/{task_id}/slide-packs/resolve", params=params)
            if r.status_code == 404:
                return None
            r.raise_for_status()
            return r.json()
