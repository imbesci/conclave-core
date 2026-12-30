from __future__ import annotations

import asyncio
import hashlib
import json
import threading
import time
from dataclasses import dataclass
from typing import Any

import httpx
from conclave_contracts import EpochInfo, TaskTokenClaims, tool_matches
from conclave_telemetry import bind_log_context

from .auth import current_claims
from .core_client import CoreClient


def _mcp_args_digest(obj: dict[str, Any]) -> str:
    return "sha256:" + hashlib.sha256(
        json.dumps(obj, sort_keys=True, default=str, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


@dataclass(frozen=True)
class Call:
    claims: TaskTokenClaims
    epoch: EpochInfo

    @property
    def permitted(self) -> list[int]:
        return self.epoch.permitted_label_ids


class Guard:
    """Checks every call: the token names this exact tool, the task and the run it belongs to are still running, and its
    epoch has not been revoked.

    The space and epoch come from the signed token, so the epoch fetched here is the one the broker pinned.
    Both epoch revocation and task cancellation (including division-space revocation, where the space's epoch
    does not change) take effect immediately on every call, even with minutes left on the token.
    """

    def __init__(self, server: str, core: CoreClient) -> None:
        self.server = server
        self.core = core
        self._jti_lock = threading.Lock()
        self._used_promoted_jtis: dict[str, float] = {}

    async def _running(self, task_id: str) -> bool:
        try:
            return (await self.core.task(task_id)).get("status") == "running"
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                return False
            raise

    async def check(self, tool: str, *, args: dict[str, Any] | None = None) -> Call:
        claims = current_claims()
        full = f"{self.server}.{tool}"
        bind_log_context(
            task_id=claims.task_id,
            root_task_id=claims.root_task,
            space_id=claims.space,
            epoch=claims.epoch,
            principal_id=claims.requested_by,
            agent=claims.agent,
            jti=claims.jti,
            tool=full,
        )
        if not claims.allows(full):
            raise PermissionError(f"this token does not allow {full}")

        # Pass 3 #5/#6: Enforce exact args_digest binding and single-use jti on tokens minted for promoted MCP tools.
        if claims.args_digest:
            from .server import CURRENT_MCP_TOOL_ARGS

            raw_args = args if args is not None else CURRENT_MCP_TOOL_ARGS.get()
            if not isinstance(raw_args, dict):
                raise PermissionError(f"{full} token is bound to approved arguments")
            expected = (
                _mcp_args_digest({"call_id": claims.call_id, "args": raw_args})
                if claims.call_id
                else _mcp_args_digest(raw_args)
            )
            if expected != claims.args_digest:
                raise PermissionError(f"{full} arguments do not match the approved call")
            now_ts = time.time()
            with self._jti_lock:
                if len(self._used_promoted_jtis) > 4096:
                    self._used_promoted_jtis = {k: exp for k, exp in self._used_promoted_jtis.items() if exp > now_ts}
                if claims.jti in self._used_promoted_jtis:
                    raise PermissionError(f"{full} promoted approval token has already been used")
                self._used_promoted_jtis[claims.jti] = float(claims.exp) + 60.0

        has_cfg = hasattr(self.core, "runtime_config")
        prefetch_root = bool(claims.root_task and claims.root_task != claims.task_id)
        coros: list[Any] = [
            self.core.epoch(claims.space, claims.epoch, max_age=0),
            self.core.task(claims.task_id),
        ]
        if has_cfg:
            max_age = 0.0 if self.server == "actions" else 2.0
            coros.append(self.core.runtime_config(max_age=max_age))
        if prefetch_root:
            coros.append(self._running(claims.root_task))

        results = await asyncio.gather(*coros, return_exceptions=True)
        epoch_res = results[0]
        task_res = results[1]
        cfg_res = results[2] if has_cfg else None
        root_res = results[3 if has_cfg else 2] if prefetch_root else None

        if isinstance(epoch_res, BaseException):
            raise epoch_res
        epoch: EpochInfo = epoch_res
        if epoch.ended and epoch.end_reason == "revocation":
            raise PermissionError("access changed for this space; the task must stop")

        if isinstance(task_res, BaseException):
            raise task_res
        task: dict[str, Any] = task_res
        if task.get("status") != "running":
            raise PermissionError("access changed or task stopped; the task must stop")
        if task.get("space_id") != claims.space or task.get("epoch") != claims.epoch:
            raise PermissionError("token does not match task epoch")

        # A subagent stops with its run, even in the moment before core has closed the subagent's own task.
        root_id = task.get("root_task_id") or claims.root_task
        if root_id != claims.task_id:
            if prefetch_root and root_id == claims.root_task:
                if isinstance(root_res, BaseException):
                    raise root_res
                root_ok = bool(root_res)
            else:
                root_ok = await self._running(root_id)
            if not root_ok:
                raise PermissionError("access changed or task stopped; the task must stop")

        # Enforce live platform kill-switches and connector rollout scopes even for already-minted tokens (fail-closed).
        if has_cfg:
            if isinstance(cfg_res, BaseException):
                raise cfg_res
            cfg: dict[str, Any] = cfg_res
            if cfg.get("actions_frozen") and self.server == "actions":
                raise PermissionError("outbound actions are frozen by platform policy")
            if self.server in (cfg.get("disabled_servers") or []):
                raise PermissionError(f"server {self.server} is disabled by platform policy")
            if any(tool_matches(p, full) for p in (cfg.get("disabled_tools") or [])):
                raise PermissionError(f"{full} is disabled by platform policy")
            for cc in cfg.get("connectors") or []:
                if cc.get("server_id") != self.server:
                    continue
                if not cc.get("enabled", True):
                    raise PermissionError(f"connector {self.server} is disabled")
                scope = cc.get("rollout_scope", "global")
                if scope == "spaces" and claims.space not in (cc.get("allowed_spaces") or []):
                    raise PermissionError(f"connector {self.server} is not enabled for this space")
                if scope == "divisions" and epoch.division_id not in (cc.get("allowed_divisions") or []):
                    raise PermissionError(f"connector {self.server} is not enabled for this division")
                break
        return Call(claims, epoch)
