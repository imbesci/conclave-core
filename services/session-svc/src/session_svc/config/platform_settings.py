from __future__ import annotations

import json

from session_svc.agents.model_pool import DEFAULT_MODEL_POOLS


def latest_platform_config(conn) -> dict:
    row = conn.execute("select * from platform_config order by version desc limit 1").fetchone()
    if not row:
        return {
            "version": 0,
            "model_provider": "",
            "lead_model": "us.anthropic.claude-sonnet-4-5-20250929-v1:0",
            "specialist_model": "",
            "default_label_mode": "per_person",
            "max_task_runtime_seconds": 1800,
            "max_concurrent_tasks_per_room": 20,
            "actions_frozen": False,
            "disabled_servers": [],
            "disabled_tools": [],
            "export_deny_regex": "",
            "unrestricted_sensitivity_labels": [],
            "verification_floor": "off",
            "system_prompts": {},
            "model_pools": DEFAULT_MODEL_POOLS,
            "max_subagent_turns": 40,
            "max_concurrent_subagents": 3,
            "lead_thinking_level": "medium",
            "subagent_thinking_level": "medium",
            "room_keep_days": None,
            "feature_private_room_policy": "acting_user",
            "firm_monthly_spend_cap_usd": None,
        }
    return row


FOLDED_SETTINGS = ("room_keep_days", "feature_private_room_policy", "firm_monthly_spend_cap_usd")


def platform_settings_view(row: dict) -> dict:
    """A version of the platform settings as the platform settings page and other services get it."""
    return {k: v for k, v in row.items() if k not in FOLDED_SETTINGS}


def lock_platform_config(conn) -> None:
    """One change at a time: each version starts from the one before, so two at once would undo each other."""
    conn.execute("select pg_advisory_xact_lock(hashtext('conclave.platform_config'))")


def append_platform_config(conn, changes: dict, *, changed_by: str, reason: str) -> dict:
    """Write the next version of the platform settings: the latest one with ``changes``, which must be JSON values.

    Everything not named is carried over, whatever columns the table has by then, so no caller can reset a setting it
    does not know about. Call ``lock_platform_config`` first, before reading what the change is based on.
    """
    latest = "select * from platform_config order by version desc limit 1"
    row = conn.execute(latest).fetchone()
    if not row:
        conn.execute("insert into platform_config (changed_by, reason) values ('system', 'initial defaults')")
        row = conn.execute(latest).fetchone()
    cols = [c for c in row if c not in ("version", "created_at")]
    unknown = set(changes) - set(cols)
    if unknown:
        raise ValueError(f"not a platform setting: {', '.join(sorted(unknown))}")
    names = ", ".join(cols)
    return conn.execute(
        f"""insert into platform_config ({names})
            select {names} from jsonb_populate_record(
              null::platform_config,
              (select to_jsonb(c) from platform_config c order by version desc limit 1) || %s::jsonb)
            returning *""",
        (json.dumps({**changes, "changed_by": changed_by, "reason": reason}),),
    ).fetchone()
