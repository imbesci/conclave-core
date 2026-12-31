from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Any

from conclave_service import new_id
from fastapi import HTTPException

from session_svc.automation.cron import next_cron_time
from session_svc.automation.cron import validate_cron as _validate_cron
from session_svc.automation.cron import validate_timezone as _validate_timezone
from session_svc.automation.workflows.schemas import TriggerSpecIn


def _slugify(name: str) -> str:
    s = re.sub(r"[^a-z0-9_-]+", "-", name.strip().lower()).strip("-_")[:46]
    if len(s) < 2 or not s[0].isalnum():
        s = f"wf-{s or 'agent'}"
    return s


def _validate_triggers(triggers: list[TriggerSpecIn]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    now = datetime.now(UTC)
    for t in triggers:
        tz = _validate_timezone(t.timezone)
        nxt = None
        cron_expr = (t.cron_expr or "").strip() or None
        if t.kind == "cron":
            if not cron_expr:
                raise HTTPException(400, "cron trigger requires cron_expr")
            _validate_cron(cron_expr)
            try:
                nxt = next_cron_time(cron_expr, tz, after=now)
            except ValueError as exc:
                raise HTTPException(400, str(exc)) from exc
        elif t.kind == "event" and not (t.event_pattern or "").strip():
            raise HTTPException(400, "event trigger requires event_pattern")
        out.append(
            {
                "kind": t.kind,
                "cron_expr": cron_expr,
                "timezone": tz,
                "next_run_at": nxt,
                "event_pattern": t.event_pattern.strip()[:200],
                "source_filter": t.source_filter.strip().lower()[:64],
                "match_rules": t.match_rules or {},
                "debounce_seconds": t.debounce_seconds,
                "max_runs_per_hour": t.max_runs_per_hour,
                "concurrency_mode": t.concurrency_mode,
                "enabled": t.enabled,
            }
        )
    return out


def _trigger_view(row: dict) -> dict:
    """A trigger as the API gives it. The events waiting on it (its ``batch_*`` columns) are the dispatcher's own
    business, not part of what a workflow is."""
    return {k: v for k, v in row.items() if not k.startswith("batch_")}


def _replace_triggers(conn, workflow_id: str, specs: list[dict[str, Any]]) -> list[dict]:
    conn.execute("delete from workflow_trigger where workflow_id = %s", (workflow_id,))
    inserted: list[dict] = []
    for sp in specs:
        row = conn.execute(
            """
            insert into workflow_trigger (
              trigger_id, workflow_id, kind, cron_expr, timezone, next_run_at,
              event_pattern, source_filter, match_rules, debounce_seconds,
              max_runs_per_hour, concurrency_mode, enabled
            )
            values (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s)
            returning *
            """,
            (
                new_id("wft"),
                workflow_id,
                sp["kind"],
                sp["cron_expr"],
                sp["timezone"],
                sp["next_run_at"],
                sp["event_pattern"],
                sp["source_filter"],
                json.dumps(sp["match_rules"], default=str),
                sp["debounce_seconds"],
                sp["max_runs_per_hour"],
                sp["concurrency_mode"],
                sp["enabled"],
            ),
        ).fetchone()
        inserted.append(_trigger_view(row))
    return inserted


def _restart_schedules(conn, workflow_id: str) -> None:
    """Count each schedule from now: what came due while the workflow was paused is not made up for on resuming."""
    now = datetime.now(UTC)
    for t in conn.execute(
        "select trigger_id, cron_expr, timezone from workflow_trigger where workflow_id = %s and kind = 'cron' and cron_expr is not null",
        (workflow_id,),
    ).fetchall():
        conn.execute(
            "update workflow_trigger set next_run_at = %s, updated_at = now() where trigger_id = %s",
            (
                next_cron_time(
                    t["cron_expr"], t["timezone"] or "America/New_York", after=now, raise_if_none=False
                ),
                t["trigger_id"],
            ),
        )
