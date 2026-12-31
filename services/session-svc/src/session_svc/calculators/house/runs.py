from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from typing import Any

from conclave_service import new_id

from session_svc.calculators.formula import runtime
from session_svc.calculators.house.figures import in_rank
from session_svc.calculators.library import task_library
from session_svc.calculators.model import document, formats
from session_svc.config.tool_policy import check_tool_policy_allowed
from session_svc.features.evaluation import is_feature_enabled


def rules_for_task(
    conn, task: dict, space: dict, *, min_ep: int, permitted: set[int]
) -> list[tuple[str, dict[str, Any]]]:
    """The required figures that apply to this run, where its agent may use calculators at all."""
    if not is_feature_enabled(conn, "calculators", task["requested_by"], space_id=space["space_id"]):
        return []
    if check_tool_policy_allowed(conn, task, space, "scenarios.run") is not None:
        return []
    any_rule = conn.execute(
        "select 1 from calculator_def where cardinality(required_for) > 0 and agent_discoverable and status = 'active' limit 1"
    ).fetchone()
    if not any_rule:
        return []
    return in_rank(
        task_library.visible_library_for_task(conn, task, space, min_ep=min_ep, permitted=permitted)
    )


def record_run(
    conn,
    task: dict,
    model: document.Model,
    run: runtime.Run,
    *,
    given: dict[str, Any],
    source: str,
    ref_id: str,
    calc_id: str | None,
    slug: str | None,
    version: int,
    title: str,
    sha: str,
    label_ids: Iterable[int],
    case_label: str = "",
    warnings: list[str] | None = None,
) -> str:
    """Keep what a calculator was run with and what came out. The same run again gets the same id."""
    used = {**model.starting(), **given}
    inputs = [
        {
            "name": n,
            "label": inp["label"],
            "text": formats.format_input(inp, used[n])[:300],
            **({"example": True} if n not in given else {}),
        }
        for n, inp in model.inputs.items()
    ]
    results = [
        {
            "name": r.name,
            "label": r.label,
            "value": r.value,
            "text": r.text,
            "format": model.outputs[r.name]["format"],
            "unit": model.outputs[r.name].get("unit", ""),
        }
        for r in model.results(run)
    ]
    labels = sorted(set(label_ids))
    row = conn.execute(
        """
        insert into calculation_run (run_id, task_id, root_task_id, space_id, epoch, source, ref_id, calc_id, slug, version,
                                     title, sha256, case_label, inputs, results, warnings, label_ids, input_key)
        values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s::jsonb, %s, %s)
        on conflict (root_task_id, ref_id, input_key) do update set root_task_id = excluded.root_task_id
        returning run_id
        """,
        (
            new_id("calc"), task["task_id"], task["root_task_id"], task["space_id"], task["epoch"], source, ref_id, calc_id,
            slug, version, title, sha, case_label, json.dumps(inputs), json.dumps(results), json.dumps(warnings or []), labels,
            hashlib.sha256(json.dumps([used, sorted(given), labels], sort_keys=True, default=str).encode()).hexdigest(),
        ),
    ).fetchone()  # fmt: skip
    return row["run_id"]


def example_notice(model: document.Model, given: dict[str, Any]) -> str | None:
    """Says which inputs nobody gave, so that an example never passes for the deal's own number."""
    left = [
        f"{inp['label']} ({formats.format_input(inp, model.starting()[n])[:60]})"
        for n, inp in model.inputs.items()
        if n not in given
    ]
    if not left:
        return None
    shown = ", ".join(left[:12]) + (f" and {len(left) - 12} more" if len(left) > 12 else "")
    return (
        f"You gave no value for {shown}. The calculator used its own starting value for each, which is an example and not a "
        "figure from this deal. Run it again with the real values, or say in your answer which ones are examples."
    )
