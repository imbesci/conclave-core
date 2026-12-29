from __future__ import annotations

from dataclasses import dataclass

import httpx
from conclave_contracts import EpochInfo, TaskTokenClaims, tool_matches
from conclave_telemetry import bind_log_context

from .auth import current_claims
from .core_client import CoreClient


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

    async def _running(self, task_id: str) -> bool:
        try:
            return (await self.core.task(task_id)).get("status") == "running"
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                return False
            raise

    async def check(self, tool: str) -> Call:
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
        epoch = await self.core.epoch(claims.space, claims.epoch, max_age=0)
        if epoch.ended and epoch.end_reason == "revocation":
            raise PermissionError("access changed for this space; the task must stop")
        task = await self.core.task(claims.task_id)
        if task.get("status") != "running":
            raise PermissionError("access changed or task stopped; the task must stop")
        if task.get("space_id") != claims.space or task.get("epoch") != claims.epoch:
            raise PermissionError("token does not match task epoch")
        # A subagent stops with its run, even in the moment before core has closed the subagent's own task.
        root_id = task.get("root_task_id") or claims.root_task
        if root_id != claims.task_id and not await self._running(root_id):
            raise PermissionError("access changed or task stopped; the task must stop")
        # Enforce live platform kill-switches and connector rollout scopes even for already-minted tokens (fail-closed).
        if hasattr(self.core, "runtime_config"):
            max_age = 0.0 if self.server == "actions" else 2.0
            cfg = await self.core.runtime_config(max_age=max_age)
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
