from __future__ import annotations

import asyncio
import contextlib
import os
import threading
import time
import weakref
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx
from conclave_contracts import EpochInfo
from conclave_telemetry import inject_trace_headers

_TOKEN_CACHE_LOCK = threading.Lock()
_TOKEN_CACHE: dict[str, tuple[str, float, tuple[int, int, int]]] = {}
_TOKEN_STAT_TTL = 5.0
_LIVE_CLIENTS: weakref.WeakSet[CoreClient] = weakref.WeakSet()


async def close_clients() -> None:
    """Close all pooled CoreClient HTTP clients bound to the current event loop (called on ASGI lifespan shutdown)."""
    for client in list(_LIVE_CLIENTS):
        with contextlib.suppress(Exception):
            await client.aclose()


def _read_projected_token(path: Path) -> str:
    key = str(path)
    now = time.monotonic()
    with _TOKEN_CACHE_LOCK:
        hit = _TOKEN_CACHE.get(key)
        if hit is not None and now < hit[1]:
            return hit[0]
    st = path.stat()
    sig = (st.st_ino, st.st_mtime_ns, st.st_size)
    with _TOKEN_CACHE_LOCK:
        hit = _TOKEN_CACHE.get(key)
        if hit is not None and hit[2] == sig:
            _TOKEN_CACHE[key] = (hit[0], now + _TOKEN_STAT_TTL, sig)
            return hit[0]
    text = path.read_text().strip()
    with _TOKEN_CACHE_LOCK:
        _TOKEN_CACHE[key] = (text, now + _TOKEN_STAT_TTL, sig)
    return text


def service_headers(service: str) -> dict[str, str]:
    if os.environ.get("CONCLAVE_SERVICE_AUTH", "static") == "k8s":
        token = _read_projected_token(
            Path(os.environ.get("CONCLAVE_PROJECTED_TOKEN", "/var/run/secrets/conclave/token"))
        )
    else:
        token = os.environ.get("CONCLAVE_SERVICE_TOKEN", "dev-service-token")
    return inject_trace_headers({"Authorization": f"Bearer {token}", "X-Conclave-Service": service})


class CoreClient:
    """Calls conclave-core as a service with HTTP keep-alive connection pooling per event loop.

    Epoch lookups are cached briefly; revocation checks bypass the cache.
    """

    def __init__(self, service: str, session_url: str | None = None, policy_url: str | None = None,
                 transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.service = service
        self.session_url = (session_url or os.environ.get("CONCLAVE_SESSION_URL", "http://localhost:8101")).rstrip("/")
        self.policy_url = (policy_url or os.environ.get("CONCLAVE_POLICY_URL", "http://localhost:8102")).rstrip("/")
        self._transport = transport
        self._epochs: dict[tuple[str, int], tuple[float, EpochInfo]] = {}
        self._runtime_cfg: tuple[float, dict[str, Any]] | None = None
        self._clients_lock = threading.Lock()
        self._clients: dict[int, tuple[asyncio.AbstractEventLoop, httpx.AsyncClient]] = {}
        _LIVE_CLIENTS.add(self)

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(headers=service_headers(self.service), timeout=10, transport=self._transport)

    def _pooled(self) -> httpx.AsyncClient:
        loop = asyncio.get_running_loop()
        lid = id(loop)
        with self._clients_lock:
            entry = self._clients.get(lid)
            if entry is not None and entry[0] is loop and not entry[1].is_closed:
                return entry[1]
            # Drop entries bound to already-closed loops; never close another live loop's in-flight client.
            for k, (lp, _c) in list(self._clients.items()):
                if lp.is_closed():
                    self._clients.pop(k, None)
            if self._transport is not None:
                client = httpx.AsyncClient(timeout=10, transport=self._transport)
            else:
                # Idle connections expire before uvicorn's 5s default keep-alive timeout to avoid stale-socket retries.
                limits = httpx.Limits(max_connections=64, max_keepalive_connections=32, keepalive_expiry=4.0)
                client = httpx.AsyncClient(timeout=10, limits=limits)
            self._clients[lid] = (loop, client)
            return client

    async def aclose(self) -> None:
        loop = asyncio.get_running_loop()
        lid = id(loop)
        with self._clients_lock:
            entry = self._clients.pop(lid, None)
            for k, (lp, _c) in list(self._clients.items()):
                if lp.is_closed():
                    self._clients.pop(k, None)
        if entry is not None and entry[0] is loop and not entry[1].is_closed:
            await entry[1].aclose()

    async def _get(self, url: str, **params: Any) -> Any:
        r = await self._pooled().get(url, headers=service_headers(self.service), params=params or None)
        r.raise_for_status()
        return r.json()

    async def _post(self, url: str, body: Any) -> Any:
        r = await self._pooled().post(url, headers=service_headers(self.service), json=body)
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

    async def get_label(self, label_id: int) -> dict[str, Any]:
        return await self._get(f"{self.policy_url}/v1/labels/{int(label_id)}")

    async def permitted_for_declared(self, declared: list[list[str]]) -> set[int]:
        res = await self._post(f"{self.policy_url}/v1/permitted", {"declared": declared})
        return {int(x) for x in (res.get("label_ids") or [])}

    async def verify_channel_binding(
        self,
        space_id: str,
        binding_id: str,
        provider: str = "teams",
        label_ids: list[int] | None = None,
    ) -> dict[str, Any] | None:
        params: dict[str, str] = {"provider": provider}
        if label_ids:
            params["label_ids"] = ",".join(str(int(x)) for x in sorted(set(label_ids)))
        r = await self._pooled().get(
            f"{self.session_url}/v1/spaces/{space_id}/channel-bindings/{binding_id}",
            params=params,
            headers=service_headers(self.service),
        )
        if r.status_code == 404:
            return None
        if r.status_code == 403:
            try:
                detail = r.json().get("detail") or "channel bridge egress denied"
            except (ValueError, AttributeError):  # not JSON, or not an object
                detail = "channel bridge egress denied"
            return {"blocked": detail}
        r.raise_for_status()
        return r.json()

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
        r = await self._pooled().get(
            f"{self.session_url}/v1/principals/{principal_id}",
            headers=service_headers(self.service),
        )
        if r.status_code == 404:
            return None
        r.raise_for_status()
        return r.json()

    async def list_task_slide_packs(self, task_id: str) -> list[dict[str, Any]]:
        return await self._get(f"{self.session_url}/v1/tasks/{task_id}/slide-packs")

    async def resolve_task_slide_pack(self, task_id: str, ref: str | None = None) -> dict[str, Any] | None:
        params = {"ref": ref} if ref else None
        r = await self._pooled().get(
            f"{self.session_url}/v1/tasks/{task_id}/slide-packs/resolve",
            headers=service_headers(self.service),
            params=params,
        )
        if r.status_code == 404:
            return None
        r.raise_for_status()
        return r.json()
