from __future__ import annotations

import re

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, ServiceCaller
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import require_permission
from session_svc.agents.model_pool import carried_defaults, check_defaults, merge_pools, runtime_models
from session_svc.config.identifiers import _MAX_SYSTEM_PROMPT_CHARS, _PROMPT_ROLES
from session_svc.config.platform.connector_probe import _select_connectors_with_secret_meta
from session_svc.config.platform.schemas import _MODEL_SETTINGS, _SAFETY_SETTINGS, PlatformConfigIn
from session_svc.config.platform.stale_forms import _settle_stale_form
from session_svc.config.platform_settings import (
    append_platform_config,
    latest_platform_config,
    lock_platform_config,
    platform_settings_view,
)
from session_svc.config.safe_regex import _validate_regex
from session_svc.config.secrets.store import load_secret
from session_svc.config.tool_policy import _NEVER_REPLAY_SAFE
from session_svc.features.evaluation import globally_disabled_feature_tools
from session_svc.spaces.epochs import start_new_epoch


def add_settings_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/config/platform")
    def get_platform_config(_=ServiceCaller) -> dict:
        with db.tx() as conn:
            return platform_settings_view(latest_platform_config(conn))

    @router.get("/v1/config/platform/history")
    def platform_config_history(limit: int = 20, _=EdgeOrCoreCaller) -> list[dict]:
        rows = db.all("select * from platform_config order by version desc limit %s", max(1, min(limit, 100)))
        return [platform_settings_view(r) for r in rows]

    @router.post("/v1/config/platform")
    def update_platform_config(body: PlatformConfigIn, _=EdgeOrCoreCaller) -> dict:
        if body.export_deny_regex is not None:
            body.export_deny_regex = body.export_deny_regex.strip()
        if body.export_deny_regex:
            _validate_regex(body.export_deny_regex, "export_deny_regex", max_len=500)
            if re.search(body.export_deny_regex, ""):
                raise HTTPException(
                    400, "this export pattern matches every text, so it would stop every export"
                )
        if body.system_prompts is not None:
            for role_key, text_val in body.system_prompts.items():
                if role_key not in _PROMPT_ROLES:
                    raise HTTPException(
                        400,
                        f"unknown agent role {role_key!r} in system_prompts (allowed: {', '.join(sorted(_PROMPT_ROLES))})",
                    )
                if len(text_val) > _MAX_SYSTEM_PROMPT_CHARS:
                    raise HTTPException(
                        400,
                        f"system_prompts[{role_key!r}] exceeds maximum length ({_MAX_SYSTEM_PROMPT_CHARS} characters)",
                    )
        with db.tx() as conn:
            require_permission(conn, body.actor, "models.manage", "safety.pause")
            lock_platform_config(conn)
            cur = latest_platform_config(conn)
            if body.base_version is not None and body.base_version != cur["version"]:
                _settle_stale_form(conn, body, cur)
            changed = {
                name
                for name in (*_MODEL_SETTINGS, *_SAFETY_SETTINGS)
                if (new := getattr(body, name)) is not None and new != cur.get(name)
            }
            if changed & _MODEL_SETTINGS:
                require_permission(conn, body.actor, "models.manage")
            relaxes = body.default_label_mode == "per_person" and cur["default_label_mode"] == "strict"
            if relaxes:
                require_permission(conn, body.actor, "sharing.relax")
            if changed & _SAFETY_SETTINGS - ({"default_label_mode"} if relaxes else set()):
                require_permission(conn, body.actor, "safety.pause")
            new_mode = (
                body.default_label_mode if body.default_label_mode is not None else cur["default_label_mode"]
            )
            eff_provider = (
                body.model_provider if body.model_provider is not None else cur.get("model_provider", "")
            )
            eff_lead = (body.lead_model if body.lead_model is not None else cur["lead_model"]).strip()
            eff_spec = (
                body.specialist_model if body.specialist_model is not None else cur["specialist_model"]
            ).strip()
            eff_pools = merge_pools(cur["model_pools"], body.model_pools)
            if eff_provider != cur.get("model_provider", ""):
                kept_lead, kept_spec = carried_defaults(eff_provider, eff_pools, eff_lead, eff_spec)
                eff_lead = kept_lead if body.lead_model is None else eff_lead
                eff_spec = kept_spec if body.specialist_model is None else eff_spec
            if changed & {"model_provider", "lead_model", "specialist_model", "model_pools"}:
                check_defaults(eff_provider, eff_pools, eff_lead, eff_spec)
            eff_prompts: dict[str, str] = {
                k: v
                for k, v in dict(cur.get("system_prompts") or {}).items()
                if isinstance(v, str) and v.strip()
            }
            if body.system_prompts is not None:
                for role_key, text_val in body.system_prompts.items():
                    if text_val.strip():
                        eff_prompts[role_key] = text_val
                    else:
                        eff_prompts.pop(role_key, None)
            row = append_platform_config(
                conn,
                {
                    "model_provider": eff_provider,
                    "lead_model": eff_lead,
                    "specialist_model": eff_spec,
                    "default_label_mode": new_mode,
                    "max_task_runtime_seconds": body.max_task_runtime_seconds
                    if body.max_task_runtime_seconds is not None
                    else cur["max_task_runtime_seconds"],
                    "max_concurrent_tasks_per_room": body.max_concurrent_tasks_per_room
                    if body.max_concurrent_tasks_per_room is not None
                    else cur["max_concurrent_tasks_per_room"],
                    "actions_frozen": body.actions_frozen
                    if body.actions_frozen is not None
                    else cur["actions_frozen"],
                    "disabled_servers": body.disabled_servers
                    if body.disabled_servers is not None
                    else cur["disabled_servers"],
                    "disabled_tools": body.disabled_tools
                    if body.disabled_tools is not None
                    else cur["disabled_tools"],
                    "export_deny_regex": body.export_deny_regex
                    if body.export_deny_regex is not None
                    else cur["export_deny_regex"],
                    "verification_floor": body.verification_floor
                    if body.verification_floor is not None
                    else cur["verification_floor"],
                    "system_prompts": eff_prompts,
                    "model_pools": eff_pools,
                    "max_subagent_turns": body.max_subagent_turns
                    if body.max_subagent_turns is not None
                    else cur["max_subagent_turns"],
                    "max_concurrent_subagents": body.max_concurrent_subagents
                    if body.max_concurrent_subagents is not None
                    else cur["max_concurrent_subagents"],
                    "lead_thinking_level": body.lead_thinking_level or cur["lead_thinking_level"],
                    "subagent_thinking_level": body.subagent_thinking_level or cur["subagent_thinking_level"],
                    "unrestricted_sensitivity_labels": sorted(
                        {s.strip() for s in body.unrestricted_sensitivity_labels if s and s.strip()}
                    )
                    if body.unrestricted_sensitivity_labels is not None
                    else list(cur.get("unrestricted_sensitivity_labels") or []),
                },
                changed_by=body.actor,
                reason=body.reason,
            )
            if new_mode == "strict" and cur["default_label_mode"] != "strict":
                bad_priv = conn.execute(
                    """select space_id from space
                       where kind = 'private' and archived_at is null
                         and jsonb_array_length(admission) > 1"""
                ).fetchall()
                if bad_priv:
                    raise HTTPException(
                        409,
                        "cannot tighten platform to strict mode while private rooms with multiple admission alternatives exist",
                    )
                for sp in conn.execute("select * from space order by space_id for update").fetchall():
                    start_new_epoch(conn, sp, "revocation")
        return platform_settings_view(row)

    @router.get("/v1/config/runtime")
    def runtime_config(_=ServiceCaller) -> dict:
        """Read-only runtime config snapshot consumed by conclave-agents, conclave-data, and conclave-sandbox (no secrets)."""
        with db.tx() as conn:
            pc = latest_platform_config(conn)
            connectors_raw = _select_connectors_with_secret_meta(conn)
            replay_safe = sorted(
                {
                    (t if "." in t else f"{c['server_id']}.{t}")
                    for c in connectors_raw
                    for t in (c["replay_safe_tools"] or [])
                    if not t.startswith("actions.") and t not in _NEVER_REPLAY_SAFE
                }
            )
            connectors = [
                {k: v for k, v in c.items() if k not in ("secret_hint", "catalog_tools")}
                for c in connectors_raw
            ]
            has_openrouter = load_secret(conn, "provider", provider="openrouter") is not None
            div_rows = conn.execute("select division_id, token_budget_per_task from division").fetchall()
            division_budgets = {
                r["division_id"]: int(r["token_budget_per_task"])
                for r in div_rows
                if r.get("token_budget_per_task")
            }
            disabled_feature_tools = globally_disabled_feature_tools(conn)
        return {
            "version": pc["version"],
            "model_provider": pc.get("model_provider", ""),
            "lead_model": pc["lead_model"],
            "specialist_model": pc["specialist_model"],
            "openrouter_secret_stored": has_openrouter,
            "max_task_runtime_seconds": pc["max_task_runtime_seconds"],
            "actions_frozen": pc["actions_frozen"],
            "disabled_servers": pc["disabled_servers"],
            "disabled_tools": pc["disabled_tools"],
            "disabled_feature_tools": disabled_feature_tools,
            "export_deny_regex": pc["export_deny_regex"],
            "system_prompts": pc.get("system_prompts") or {},
            "enabled_models": runtime_models(pc),
            "model_pools": pc["model_pools"],
            "max_subagent_turns": pc["max_subagent_turns"],
            "max_concurrent_subagents": pc["max_concurrent_subagents"],
            "lead_thinking_level": pc["lead_thinking_level"],
            "subagent_thinking_level": pc["subagent_thinking_level"],
            "connectors": connectors,
            "replay_safe_tools": replay_safe,
            "division_budgets": division_budgets,
        }
