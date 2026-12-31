from __future__ import annotations

import json
import math
from typing import Any, Literal

from session_svc.automation.scheduler.metrics import _NON_DIFF_SOURCE_SERVERS, extract_metrics


def _filter_diff_sources(src_list: list[str]) -> list[str]:
    return [s for s in src_list if not any(s.startswith(f"{srv}:") for srv in _NON_DIFF_SOURCE_SERVERS)]


def _compare_metrics(
    prev_metrics: dict[str, Any] | None,
    cur_metrics: dict[str, Any],
    threshold_pct: float,
    cur_items,
    cur_sources,
) -> dict[str, Any]:
    prev_items = list(prev_metrics.get("items") or [])
    prev_sources = _filter_diff_sources(list(prev_metrics.get("sources") or []))
    prev_nums: dict[str, float] = dict(prev_metrics.get("numbers") or {})
    cur_nums: dict[str, float] = dict(cur_metrics.get("numbers") or {})

    added_items = sorted(set(cur_items) - set(prev_items))
    removed_items = sorted(set(prev_items) - set(cur_items))
    added_sources = sorted(set(cur_sources) - set(prev_sources))
    removed_sources = sorted(set(prev_sources) - set(cur_sources))

    numeric_deltas: list[dict[str, Any]] = []
    for k in sorted(set(prev_nums.keys()) & set(cur_nums.keys())):
        try:
            before = float(prev_nums[k])
            after = float(cur_nums[k])
        except (TypeError, ValueError):
            continue
        if not (math.isfinite(before) and math.isfinite(after)):
            continue
        if before == after:
            continue
        delta = after - before
        if not math.isfinite(delta):
            continue
        if before == 0:
            numeric_deltas.append(
                {
                    "metric": k,
                    "before": before,
                    "after": after,
                    "delta": round(delta, 4),
                    "pct_change": None,
                }
            )
            continue
        pct = abs(delta) / abs(before) * 100.0
        if not math.isfinite(pct):
            continue
        if pct >= threshold_pct:
            numeric_deltas.append(
                {
                    "metric": k,
                    "before": before,
                    "after": after,
                    "delta": round(delta, 4),
                    "pct_change": round(pct, 2),
                }
            )

    reasons: list[str] = []
    if added_items:
        reasons.append(f"+{len(added_items)} new finding{'s' if len(added_items) != 1 else ''}")
    if removed_items:
        reasons.append(
            f"-{len(removed_items)} resolved/removed finding{'s' if len(removed_items) != 1 else ''}"
        )
    if added_sources:
        reasons.append(f"+{len(added_sources)} new source{'s' if len(added_sources) != 1 else ''} cited")
    if removed_sources:
        reasons.append(
            f"-{len(removed_sources)} prior source{'s' if len(removed_sources) != 1 else ''} absent"
        )
    for nd in numeric_deltas[:4]:
        if nd["pct_change"] is None:
            reasons.append(f"{nd['metric']}: new ({nd['before']:g} → {nd['after']:g})")
        else:
            sign = "+" if nd["delta"] > 0 else "-"
            reasons.append(f"{nd['metric']}: {sign}{nd['pct_change']}% ({nd['before']:g} → {nd['after']:g})")

    material = bool(added_items or removed_items or added_sources or removed_sources or numeric_deltas)
    changed = material or (prev_metrics.get("content_sha256") != cur_metrics.get("content_sha256"))
    if not material:
        reasons = ["No material change since previous brief"]

    return {
        "baseline": False,
        "changed": changed,
        "material": material,
        "reasons": reasons,
        "added_items": added_items[:15],
        "removed_items": removed_items[:15],
        "added_sources": added_sources[:15],
        "removed_sources": removed_sources[:15],
        "numeric_deltas": numeric_deltas[:10],
    }


def compute_run_diff(
    prev_metrics: dict[str, Any] | None,
    cur_metrics: dict[str, Any],
    threshold_pct: float = 5.0,
) -> dict[str, Any]:
    """Compare current brief metrics against the prior completed run and decide if a material change occurred."""
    cur_items = list(cur_metrics.get("items") or [])
    cur_sources = _filter_diff_sources(list(cur_metrics.get("sources") or []))
    if not prev_metrics:
        return {
            "baseline": True,
            "changed": True,
            "material": True,
            "reasons": ["Initial baseline brief generated"],
            "added_items": cur_items[:10],
            "removed_items": [],
            "added_sources": cur_sources[:10],
            "removed_sources": [],
            "numeric_deltas": [],
        }

    return _compare_metrics(prev_metrics, cur_metrics, threshold_pct, cur_items, cur_sources)


def _store_run_diff(
    conn,
    message_id: str | None,
    summary_text: str | None,
    sources: list[dict[str, Any]] | None,
    epoch: int | None,
    label_ids: list[int] | None,
    run,
) -> dict[str, Any] | None:
    pb = conn.execute(
        "select playbook_id, slug, name, diff_threshold_pct from playbook where playbook_id = %s",
        (run["playbook_id"],),
    ).fetchone()
    threshold = float(pb["diff_threshold_pct"]) if pb else 5.0
    cur_metrics = extract_metrics(summary_text or "", sources)

    prev = conn.execute(
        """
        select run_id, extracted_metrics
        from playbook_run
        where coalesce(division_id, '') = %s
          and playbook_slug = %s
          and space_id = %s
          and status = 'done'
          and run_id <> %s
        order by completed_seq desc nulls last, completed_at desc nulls last, started_at desc
        limit 1
        """,
        (run["division_id"] or "", run["playbook_slug"], run["space_id"], run["run_id"]),
    ).fetchone()
    diff = compute_run_diff(prev["extracted_metrics"] if prev else None, cur_metrics, threshold)
    material = bool(diff["material"])

    updated = conn.execute(
        """
        update playbook_run
        set status = 'done',
            delivered_message_id = %s,
            summary_text = %s,
            extracted_metrics = %s,
            previous_run_id = %s,
            diff_summary = %s,
            material_change = %s,
            epoch = coalesce(%s, epoch),
            label_ids = %s,
            completed_seq = nextval('playbook_run_completed_seq'),
            completed_at = clock_timestamp()
        where run_id = %s
        returning *
        """,
        (
            message_id,
            (summary_text or "")[:16000],
            json.dumps(cur_metrics, allow_nan=False),
            prev["run_id"] if prev else None,
            json.dumps(diff, allow_nan=False),
            material,
            epoch,
            list(label_ids or []),
            run["run_id"],
        ),
    ).fetchone()
    conn.execute(
        "update playbook set last_run_at = clock_timestamp() where playbook_id = %s", (run["playbook_id"],)
    )

    if message_id:
        msg = conn.execute(
            "select body from message where message_id = %s for update", (message_id,)
        ).fetchone()
        if msg:
            body = dict(msg["body"] or {})
            body["playbook_id"] = run["playbook_id"]
            body["playbook_run_id"] = run["run_id"]
            if prev:
                body["previous_run_id"] = prev["run_id"]
            body["playbook_slug"] = run["playbook_slug"]
            body["playbook_name"] = pb["name"] if pb else run["playbook_slug"]
            body["trigger_kind"] = run["trigger_kind"]
            body["material_change"] = material
            body["playbook_diff"] = diff
            conn.execute(
                "update message set body = %s where message_id = %s",
                (json.dumps(body, allow_nan=False), message_id),
            )

    return updated


def finalize_playbook_run(
    conn,
    task_id: str,
    *,
    status: Literal["done", "failed", "cancelled"],
    message_id: str | None = None,
    summary_text: str | None = None,
    sources: list[dict[str, Any]] | None = None,
    epoch: int | None = None,
    label_ids: list[int] | None = None,
) -> dict[str, Any] | None:
    """Atomically finalize a playbook_run when its task delivers or terminates, computing the run-over-run diff."""
    run = conn.execute(
        "select * from playbook_run where task_id = %s and status = 'running' for update", (task_id,)
    ).fetchone()
    if not run:
        return None

    if status != "done":
        return conn.execute(
            """update playbook_run
               set status = %s, completed_at = clock_timestamp(), epoch = coalesce(%s, epoch)
               where run_id = %s returning *""",
            (status, epoch, run["run_id"]),
        ).fetchone()

    return _store_run_diff(conn, message_id, summary_text, sources, epoch, label_ids, run)
