from __future__ import annotations

import json
from typing import Any

import jsonschema
from conclave_service import new_id

from session_svc.tasks.launches.outcomes import MAX_SCHEMA_BYTES, Outcome, on_result


def enqueue_run(
    conn,
    *,
    space_id: str,
    requested_by: str,
    role: str,
    prompt: str,
    purpose: str,
    purpose_ref: str,
    result_schema: dict[str, Any],
    group_key: str,
    group_limit: int = 6,
    allowed_tools: list[str] | None = None,
    source_artifact_ids: list[str] | None = None,
    model_id: str | None = None,
    thinking_level: str | None = None,
    budget_ms: int | None = None,
    extra_spec: dict[str, Any] | None = None,
    delay_seconds: float = 0,
) -> str:
    """Queue one agent run that must answer with JSON matching ``result_schema`` (a JSON schema for an object).

    ``requested_by`` must be a person in the space, or the space's own service account: the run gets exactly their
    space's access. Returns the launch id.
    """
    if purpose in ("chat", "unstarted"):
        raise ValueError(f"a queued run can't have the purpose {purpose!r}")
    if result_schema.get("type") != "object" or len(json.dumps(result_schema)) > MAX_SCHEMA_BYTES:
        raise ValueError("result_schema must describe an object and stay under 40 KB")
    jsonschema.Draft202012Validator.check_schema(result_schema)
    spec = {
        **(extra_spec or {}),
        "allowed_tools": allowed_tools,
        "source_artifact_ids": source_artifact_ids or [],
        "model_id": model_id,
        "thinking_level": thinking_level,
        **({"budget_ms": int(budget_ms)} if budget_ms is not None and budget_ms > 0 else {}),
    }
    launch_id = new_id("lnc")
    conn.execute(
        """insert into agent_launch
             (launch_id, space_id, requested_by, role, prompt, purpose, purpose_ref, result_schema, spec, group_key,
              group_limit, not_before)
           values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, now() + make_interval(secs => %s))""",
        (
            launch_id,
            space_id,
            requested_by,
            role,
            prompt,
            purpose,
            purpose_ref,
            json.dumps(result_schema),
            json.dumps(spec),
            group_key,
            group_limit,
            delay_seconds,
        ),
    )
    return launch_id


def enqueue_workflow_run(
    conn,
    *,
    space_id: str,
    requested_by: str,
    role: str,
    prompt: str,
    purpose_ref: str,
    group_key: str,
    group_limit: int = 1,
    allowed_tools: list[str] | None = None,
    model_id: str | None = None,
    thinking_level: str | None = None,
    untrusted: bool = False,
    event_label_ids: list[int] | None = None,
    workflow_id: str | None = None,
    chain_depth: int = 0,
    delay_seconds: float = 0,
) -> str:
    """Queue an autonomous workflow agent run (full interactive tool access, approvals, persistent state, no fixed JSON schema)."""
    spec = {
        "allowed_tools": allowed_tools,
        "source_artifact_ids": [],
        "model_id": model_id,
        "thinking_level": thinking_level,
        "untrusted": bool(untrusted),
        "event_label_ids": sorted({int(x) for x in (event_label_ids or [])}),
        "workflow_id": workflow_id,
        "chain_depth": int(chain_depth),
    }
    launch_id = new_id("lnc")
    conn.execute(
        """insert into agent_launch
             (launch_id, space_id, requested_by, role, prompt, purpose, purpose_ref, result_schema, spec, group_key,
              group_limit, not_before)
           values (%s, %s, %s, %s, %s, 'workflow', %s, null, %s, %s, %s, now() + make_interval(secs => %s))""",
        (
            launch_id,
            space_id,
            requested_by,
            role,
            prompt,
            purpose_ref,
            json.dumps(spec),
            group_key,
            group_limit,
            delay_seconds,
        ),
    )
    return launch_id


@on_result("workflow")
def _handle_workflow_outcome(conn, outcome: Outcome) -> None:
    """Finalize workflow_run when a launch fails before task creation or a task fails/cancels without delivering."""
    if outcome.status == "done":
        return
    err = (outcome.error or "workflow run failed")[:500]
    if outcome.purpose_ref:
        conn.execute(
            """update workflow_run
               set status = %s, error = case when %s <> '' then %s else error end, completed_at = now()
               where run_id = %s and status in ('queued', 'running')""",
            (outcome.status, err, err, outcome.purpose_ref),
        )


def cancel_runs(conn, *, group_key: str | None = None, purpose_ref: str | None = None) -> list[str]:
    """Drop queued runs and cancel claimed or running ones. A cancelled agent is refused its next tool and stops."""
    if (group_key is None) == (purpose_ref is None):
        raise ValueError("give either group_key or purpose_ref")
    column, value = ("group_key", group_key) if group_key is not None else ("purpose_ref", purpose_ref)
    cancelled_launches = conn.execute(
        f"update agent_launch set status = 'cancelled' where {column} = %s and status in ('queued', 'claimed', 'started') returning launch_id, purpose, purpose_ref",
        (value,),
    ).fetchall()
    wf_run_ids = [
        r["purpose_ref"] for r in cancelled_launches if r["purpose"] == "workflow" and r.get("purpose_ref")
    ]
    if wf_run_ids:
        conn.execute(
            "update workflow_run set status = 'cancelled', completed_at = now() where run_id = any(%s) and status in ('queued', 'running')",
            (wf_run_ids,),
        )
    rows = conn.execute(
        f"""update task set status = 'cancelled', ended_at = now()
            where status = 'running' and root_task_id in (select task_id from agent_launch where {column} = %s and task_id is not null)
            returning task_id""",
        (value,),
    ).fetchall()
    return [r["task_id"] for r in rows]
