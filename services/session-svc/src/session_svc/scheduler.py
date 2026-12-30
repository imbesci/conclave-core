"""Playbook Scheduler, Scoped Desk Service Principals & Run-over-Run Diff Escalation Engine.

Security invariants:
- Scheduled playbooks ONLY target division spaces (whose scope is declared by `space.admission`, independent of
  participants) and run as a per-space non-human service principal (`svc:space:<space_id>`, `is_service=true`,
  `can_act=false`, no role, zero personal groups). Cedar therefore mathematically blocks outbound
  `actions.*` calls on every unattended scheduled run, and per-space scoping prevents cross-space barrier thrashing.
- Run-over-run diffs compare each completed brief against the previous completed run for the same
  `(division_id, slug, space_id)` ordered by monotonic `completed_seq`. Only runs with `material_change=true`
  escalate into members' Inboxes, and every Inbox alert & run-history read is strictly filtered by explicit
  `space_member`, private-room `joined_epoch`, and `viewer_permitted` on the delivered message labels.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any, Literal

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller, new_id, require_caller_roles
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .compliance import expire_wall_crossings
from .config_api import _require_active, can_view_playbook, latest_platform_config

_ITEM_LINE_RE = re.compile(r"^\s*[-*•]\s+(.+?)\s*$")
_LIST_PREFIX_RE = re.compile(r"^\s*(?:[-*•]|\d+[.)])\s+")
_ID_REF_RE = re.compile(r"\(([a-z][a-z0-9_-]{2,40})\)", re.IGNORECASE)
_NUM_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_.])(?:"
    r"\((?P<p_cur>\$)?(?P<p_num>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)\s*(?P<p_unit>trillion|billion|million|thousand|bn|mn|mm|bps|bp|b|m|k|%|x)?\)"
    r"|"
    r"(?P<sign>[+-])?(?P<cur>\$)?(?P<sign2>[+-])?(?P<num>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)\s*(?P<unit>trillion|billion|million|thousand|bn|mn|mm|bps|bp|b|m|k|%|x)?"
    r")(?![A-Za-z0-9_]|\.\d)",
    re.IGNORECASE,
)
_UNIT_MULT = {
    "k": 1_000.0,
    "thousand": 1_000.0,
    "m": 1_000_000.0,
    "mn": 1_000_000.0,
    "mm": 1_000_000.0,
    "million": 1_000_000.0,
    "b": 1_000_000_000.0,
    "bn": 1_000_000_000.0,
    "billion": 1_000_000_000.0,
    "trillion": 1_000_000_000_000.0,
}

_MAX_EXTRACT_CHARS = 16_000
_MAX_ITEMS = 100
_MAX_NUMBERS = 100

TriggerCaller = require_caller_roles("edge:conclave-edge-api", "core:conclave-core", "agents:conclave-agents")


def service_principal_id(space_id: str) -> str:
    return f"svc:space:{space_id}"


def ensure_scheduler_principal(
    conn, space_id: str, division_id: str | None = None, barriers: list[str] | None = None
) -> str:
    """Idempotently provision an isolated, read-only non-human service principal for one division space."""
    pid = service_principal_id(space_id)
    norm_barriers = sorted({b.strip().lower() for b in (barriers or []) if b and b.strip()}) or ["public"]
    primary_barrier = norm_barriers[0]
    display = f"{division_id.title()} Brief Scheduler ({space_id})" if division_id else f"Brief Scheduler ({space_id})"
    conn.execute(
        """
        insert into principal (principal_id, display_name, barrier, can_act, active, is_service)
        values (%s, %s, %s, false, true, true)
        on conflict (principal_id) do update
          set can_act = false, active = true, is_service = true, barrier = excluded.barrier
        """,
        (pid, display, primary_barrier),
    )
    # Keep principal_barrier synchronized with ALL space barriers (not just barriers[0]).
    conn.execute(
        "delete from principal_barrier where principal_id = %s and not (barrier = any(%s))",
        (pid, norm_barriers),
    )
    for b in norm_barriers:
        conn.execute(
            """insert into principal_barrier (principal_id, barrier, source)
               values (%s, %s, 'manual')
               on conflict (principal_id, barrier, source) do nothing""",
            (pid, b),
        )
    conn.execute("delete from principal_group where principal_id = %s", (pid,))
    conn.execute("delete from principal_role where principal_id = %s", (pid,))
    return pid


def _normalize_label(raw: str) -> str:
    cleaned = re.sub(r"[^a-z0-9]+", " ", raw.lower()).strip()
    return cleaned[:48]


def _normalize_bullet_item(raw: str) -> str:
    """Strip numeric quantities from a bullet line so small numeric moves are governed by diff_threshold_pct."""
    without_nums = _NUM_TOKEN_RE.sub("", raw)
    cleaned = re.sub(r"\s+", " ", without_nums).strip(" :-•*()")
    return cleaned.lower()[:160]


def _pick_primary_number(line: str) -> tuple[re.Match[str], float, str] | None:
    """Select the primary numeric metric on a line, preferring currency/unit-bearing tokens over bare years/IDs."""
    best: tuple[int, int, re.Match[str], float, str] | None = None
    for m in _NUM_TOKEN_RE.finditer(line):
        if m.group("p_num") is not None:
            raw_num = m.group("p_num")
            cur = m.group("p_cur")
            unit = (m.group("p_unit") or "").lower()
            neg = True
        else:
            s1, s2 = m.group("sign"), m.group("sign2")
            if s1 and s2:
                continue
            raw_num = m.group("num")
            cur = m.group("cur")
            unit = (m.group("unit") or "").lower()
            neg = (s1 == "-") or (s2 == "-")
        try:
            val = float(raw_num.replace(",", ""))
        except ValueError:
            continue
        if not math.isfinite(val):
            continue
        if unit in _UNIT_MULT:
            val *= _UNIT_MULT[unit]
        if neg:
            val = -val
        if not math.isfinite(val):
            continue
        # Priority: currency + unit (3), currency or unit (2), bare number (1).
        priority = (2 if cur else 0) + (1 if unit else 0)
        cand = (priority, m.start(), m, val, unit)
        if best is None or (cand[0], cand[1]) > (best[0], best[1]):
            best = cand
    if best is None:
        return None
    return best[2], best[3], best[4]


_NON_DIFF_SOURCE_SERVERS = frozenset({"memory", "skills"})


def extract_metrics(
    summary_text: str,
    sources: list[dict[str, Any]] | None = None,
    *,
    max_chars: int = _MAX_EXTRACT_CHARS,
) -> dict[str, Any]:
    """Deterministically extract cited sources, structured items, labeled numeric metrics, and content hash."""
    text = (summary_text or "")[:max_chars].strip()
    norm_text = re.sub(r"\s+", " ", text).strip()
    digest = "sha256:" + hashlib.sha256(norm_text.encode("utf-8")).hexdigest()

    src_keys = sorted(
        {
            f"{s['server']}:{s['object_ref']}"
            for s in (sources or [])
            if s.get("server")
            and s.get("object_ref")
            and s.get("server") not in _NON_DIFF_SOURCE_SERVERS
        }
    )[:_MAX_ITEMS]

    items: set[str] = set()
    numbers: dict[str, float] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m_item = _ITEM_LINE_RE.match(line)
        if m_item and len(items) < _MAX_ITEMS:
            norm_item = _normalize_bullet_item(m_item.group(1))
            if norm_item:
                items.add(norm_item)
        for ref in _ID_REF_RE.findall(line):
            if len(items) < _MAX_ITEMS:
                items.add(ref.lower())

        # Strip leading bullet or numbered-list marker before extracting numeric figures.
        clean_line = _LIST_PREFIX_RE.sub("", line)
        picked = _pick_primary_number(clean_line)
        if picked and len(numbers) < _MAX_NUMBERS:
            m_num, val, unit = picked
            prefix = clean_line[: m_num.start()].strip(" :-•*")
            suffix = clean_line[m_num.end() :].strip(" :-•*")
            key_base = _normalize_label(prefix or suffix)
            if key_base and len(key_base) >= 3:
                key = f"{key_base} ({unit})" if unit in ("%", "bp", "bps", "x") else key_base
                rounded = round(val, 4)
                if math.isfinite(rounded) and key not in numbers:
                    numbers[key] = rounded

    return {
        "content_sha256": digest,
        "sources": src_keys,
        "items": sorted(items)[:_MAX_ITEMS],
        "numbers": numbers,
    }


def _filter_diff_sources(src_list: list[str]) -> list[str]:
    return [
        s
        for s in src_list
        if not any(s.startswith(f"{srv}:") for srv in _NON_DIFF_SOURCE_SERVERS)
    ]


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
        reasons.append(f"-{len(removed_items)} resolved/removed finding{'s' if len(removed_items) != 1 else ''}")
    if added_sources:
        reasons.append(f"+{len(added_sources)} new source{'s' if len(added_sources) != 1 else ''} cited")
    if removed_sources:
        reasons.append(f"-{len(removed_sources)} prior source{'s' if len(removed_sources) != 1 else ''} absent")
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
    conn.execute("update playbook set last_run_at = clock_timestamp() where playbook_id = %s", (run["playbook_id"],))

    # Stamp the structured diff metadata right onto the delivered room message so the UI renders change banners.
    if message_id:
        msg = conn.execute("select body from message where message_id = %s for update", (message_id,)).fetchone()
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


class PlaybookTriggerIn(BaseModel):
    trigger_kind: Literal["scheduled", "manual"] = "scheduled"
    triggered_by: str | None = None
    space_id: str | None = None
    input: str = Field(default="", max_length=4000)
    idempotency_key: str | None = Field(default=None, max_length=200)


def _build_playbook_prompt(pb: dict, user_input: str) -> str:
    prompt = pb["prompt_template"].replace("{input}", user_input.strip() or "the current portfolio")
    steps = pb.get("steps") or []
    if any(isinstance(st, dict) and st.get("kind") == "review_gate" for st in steps):
        prompt += (
            "\n\nBefore delivering the final answer, delegate a review pass to the reviewer agent "
            "to verify every figure and citation."
        )
    return prompt


def _run_visible_to_viewer(conn, r: dict, viewer: str, mine: frozenset[int]) -> bool:
    """Enforce strict space membership, private-room epoch, personal-owner, and fail-closed label checks."""
    if r["space_kind"] == "personal" and r["triggered_by"] != viewer:
        return False
    if r["status"] == "done":
        # Fail-closed: completed runs must have a delivered message whose labels and epoch the viewer can read.
        if not r.get("delivered_message_id") or r.get("msg_exists") is None:
            return False
        msg_epoch = r.get("msg_epoch")
        if r["space_kind"] == "private" and (msg_epoch is None or msg_epoch < r["joined_epoch"]):
            return False
        lids = r.get("message_label_ids") if r.get("message_label_ids") is not None else r.get("label_ids")
        if lids is None:
            return False
        return label_set_readable(lids, mine)
    # Non-done runs (running / failed / cancelled): still enforce private-room joined_epoch!
    run_epoch = r.get("epoch") if r.get("epoch") is not None else r.get("task_epoch")
    return not (r["space_kind"] == "private" and (run_epoch is None or run_epoch < r["joined_epoch"]))


def _strip_run_join_fields(r: dict) -> dict:
    for k in ("message_label_ids", "msg_epoch", "msg_exists", "space_kind", "joined_epoch", "task_epoch"):
        r.pop(k, None)
    return r


def build_scheduler_router(db: Database, create_task_fn, post_task_message_fn) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/playbooks/{playbook_id}/trigger")
    def trigger_playbook(playbook_id: str, body: PlaybookTriggerIn, _=TriggerCaller) -> dict:
        """Create a tracked playbook_run + core task pinned to the target space's current epoch.

        * `scheduled`: verifies `schedule_enabled=true` and `space.kind == 'division'`, runs under a per-space
          read-only non-human service principal (`svc:space:<space_id>`, `can_act=false`, zero personal groups).
        * `manual`: verifies active human `triggered_by` can view the playbook and is a member of `space_id`.
        * Idempotent when `idempotency_key` is supplied so Temporal activity retries never spawn duplicate tasks.
        """
        with db.tx() as conn:
            from .features import is_firm_feature_enabled

            if not is_firm_feature_enabled(conn, "playbooks"):
                return {"skipped": True, "reason": "Scheduled playbooks feature is disabled"}
            if body.idempotency_key:
                lock_key = int.from_bytes(
                    hashlib.sha256(f"pbr_idem:{body.idempotency_key}".encode()).digest()[:8],
                    "big",
                    signed=True,
                )
                conn.execute("select pg_advisory_xact_lock(%s)", (lock_key,))
                existing = conn.execute(
                    "select * from playbook_run where idempotency_key = %s",
                    (body.idempotency_key,),
                ).fetchone()
                if existing:
                    t_row = conn.execute(
                        "select * from task where task_id = %s", (existing["task_id"],)
                    ).fetchone()
                    pb_row = conn.execute(
                        "select * from playbook where playbook_id = %s", (existing["playbook_id"],)
                    ).fetchone()
                    msg_row = conn.execute(
                        "select body->>'prompt' as prompt from message where task_id = %s and kind = 'task' order by created_at limit 1",
                        (existing["task_id"],),
                    ).fetchone()
                    return {
                        "skipped": False,
                        "run_id": existing["run_id"],
                        "playbook_id": existing["playbook_id"],
                        "task_id": existing["task_id"],
                        "space_id": existing["space_id"],
                        "epoch": t_row["epoch"] if t_row else (existing.get("epoch") or 1),
                        "prompt": (msg_row["prompt"] if msg_row else None)
                        or (_build_playbook_prompt(pb_row, body.input) if pb_row else ""),
                        "role": (pb_row.get("role") if pb_row else None) or "lead",
                        "allowed_tools": list(pb_row.get("allowed_tools") or []) if pb_row else [],
                    }

            pb = conn.execute("select * from playbook where playbook_id = %s", (playbook_id,)).fetchone()
            if not pb:
                raise HTTPException(404, "unknown playbook")
            # Always resolve the latest version for this (division_id, slug) on scheduled fires.
            if body.trigger_kind == "scheduled":
                latest = conn.execute(
                    """
                    select * from playbook
                    where coalesce(division_id, '') = %s and slug = %s
                    order by version desc limit 1
                    """,
                    (pb["division_id"] or "", pb["slug"]),
                ).fetchone()
                if latest:
                    pb = latest
                if not pb.get("schedule_enabled"):
                    return {"skipped": True, "reason": "playbook schedule is paused"}

            if pb.get("space_id") and body.space_id and body.space_id != pb["space_id"]:
                raise HTTPException(403, "cannot override pinned playbook space_id")
            target_space_id = body.space_id or pb.get("space_id")
            if not target_space_id:
                raise HTTPException(400, "playbook has no target space_id")
            space = conn.execute(
                "select * from space where space_id = %s for update", (target_space_id,)
            ).fetchone()
            if not space:
                raise HTTPException(404, "unknown space")

            if body.trigger_kind == "scheduled":
                if space["kind"] != "division":
                    return {"skipped": True, "reason": "scheduled playbooks may only run in division spaces"}
                if pb.get("division_id") and space.get("division_id") != pb["division_id"]:
                    return {"skipped": True, "reason": "playbook division does not match space division"}
                if not pb.get("division_id") and space.get("division_id") is not None:
                    return {
                        "skipped": True,
                        "reason": "firmwide scheduled playbooks cannot target a division-owned space",
                    }
                # Respect room concurrency cap cleanly without hard-failing the schedule.
                pc = latest_platform_config(conn)
                cap = int(pc["max_concurrent_tasks_per_room"])
                if space.get("division_id"):
                    div = conn.execute(
                        "select max_concurrent_tasks_per_room from division where division_id = %s",
                        (space["division_id"],),
                    ).fetchone()
                    if div:
                        cap = min(cap, int(div["max_concurrent_tasks_per_room"]))
                active_n = conn.execute(
                    "select count(*)::int as n from task where space_id = %s and parent_task_id is null and status = 'running'",
                    (target_space_id,),
                ).fetchone()["n"]
                if active_n >= cap:
                    # "busy" asks the workflow to come back: there is no place now, but there will be.
                    return {"skipped": True, "busy": True, "reason": f"room concurrency limit ({cap}) reached"}
                requester = ensure_scheduler_principal(
                    conn, target_space_id, space.get("division_id"), space.get("barriers")
                )
                triggered_by = requester
                from .features import is_feature_enabled

                if not is_feature_enabled(conn, "playbooks", requester, space_id=target_space_id):
                    return {"skipped": True, "reason": "Scheduled playbooks feature is disabled for this space"}
            else:
                if not body.triggered_by:
                    raise HTTPException(400, "triggered_by is required for manual playbook runs")
                person = _require_active(conn, body.triggered_by)
                if person.get("is_service"):
                    raise HTTPException(403, "service principals cannot trigger manual playbook runs")
                from .features import is_feature_enabled

                if not is_feature_enabled(conn, "playbooks", body.triggered_by, space_id=target_space_id):
                    raise HTTPException(403, "Scheduled playbooks are disabled by feature flag policy.")
                if not can_view_playbook(conn, pb, body.triggered_by):
                    raise HTTPException(404, "unknown playbook")
                if pb.get("division_id") and (
                    space["kind"] != "division" or space.get("division_id") != pb["division_id"]
                ):
                    raise HTTPException(
                        403, "division playbooks may only be executed in spaces belonging to their division"
                    )
                requester = body.triggered_by
                triggered_by = body.triggered_by

            prompt = _build_playbook_prompt(pb, body.input)
            role = pb.get("role") or "lead"
            allowed_tools = list(pb.get("allowed_tools") or []) or None
            task = create_task_fn(
                conn,
                space_id=target_space_id,
                requested_by=requester,
                agent_role=role,
                allowed_tools=allowed_tools,
                allow_service_requester=(body.trigger_kind == "scheduled"),
            )
            run_id = new_id("pbr")
            conn.execute(
                """
                insert into playbook_run (
                  run_id, playbook_id, playbook_slug, division_id, space_id, task_id,
                  trigger_kind, triggered_by, epoch, idempotency_key
                )
                values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    run_id,
                    pb["playbook_id"],
                    pb["slug"],
                    pb.get("division_id"),
                    target_space_id,
                    task["task_id"],
                    body.trigger_kind,
                    triggered_by,
                    task["epoch"],
                    body.idempotency_key,
                ),
            )
            post_task_message_fn(
                conn,
                space_id=target_space_id,
                epoch=task["epoch"],
                author=requester,
                task_id=task["task_id"],
                body={
                    "prompt": prompt,
                    "role": role,
                    "playbook": pb["slug"],
                    "playbook_name": pb["name"],
                    "playbook_run_id": run_id,
                    "trigger_kind": body.trigger_kind,
                },
            )
        return {
            "skipped": False,
            "run_id": run_id,
            "playbook_id": pb["playbook_id"],
            "task_id": task["task_id"],
            "space_id": target_space_id,
            "epoch": task["epoch"],
            "prompt": prompt,
            "role": role,
            "allowed_tools": allowed_tools or [],
        }

    @router.get("/v1/playbooks/{playbook_id}/runs")
    def list_playbook_runs(
        playbook_id: str, viewer: str, limit: int = 20, _=EdgeOrCoreCaller
    ) -> list[dict]:
        with db.tx() as conn:
            _require_active(conn, viewer)
            expire_wall_crossings(conn, principal_id=viewer)
            pb = conn.execute("select * from playbook where playbook_id = %s", (playbook_id,)).fetchone()
            if not pb or not can_view_playbook(conn, pb, viewer):
                raise HTTPException(404, "unknown playbook")
            from .features import is_feature_enabled

            if pb.get("space_id") and not is_feature_enabled(conn, "playbooks", viewer, space_id=pb["space_id"]):
                raise HTTPException(403, "Scheduled playbooks are disabled by feature flag policy.")
            rows = conn.execute(
                """
                select r.*,
                       s.kind as space_kind,
                       sm.joined_epoch as joined_epoch,
                       t.epoch as task_epoch,
                       m.message_id as msg_exists,
                       m.epoch as msg_epoch,
                       m.label_ids as message_label_ids
                from playbook_run r
                join space s on s.space_id = r.space_id
                join space_member sm on sm.space_id = r.space_id and sm.principal_id = %s
                left join task t on t.task_id = r.task_id
                left join message m on m.message_id = r.delivered_message_id
                where coalesce(r.division_id, '') = %s and r.playbook_slug = %s
                order by r.started_at desc
                limit %s
                """,
                (viewer, pb["division_id"] or "", pb["slug"], max(1, min(limit, 100))),
            ).fetchall()
            mine = viewer_permitted(conn, viewer)
            return [
                _strip_run_join_fields(r)
                for r in rows
                if _run_visible_to_viewer(conn, r, viewer, mine)
                and is_feature_enabled(conn, "playbooks", viewer, space_id=r["space_id"])
            ]

    @router.get("/v1/playbook-runs/{run_id}")
    def get_playbook_run(run_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            _require_active(conn, viewer)
            expire_wall_crossings(conn, principal_id=viewer)
            row = conn.execute(
                """
                select r.*,
                       s.kind as space_kind,
                       sm.joined_epoch as joined_epoch,
                       t.epoch as task_epoch,
                       m.message_id as msg_exists,
                       m.epoch as msg_epoch,
                       m.label_ids as message_label_ids
                from playbook_run r
                join space s on s.space_id = r.space_id
                join space_member sm on sm.space_id = r.space_id and sm.principal_id = %s
                left join task t on t.task_id = r.task_id
                left join message m on m.message_id = r.delivered_message_id
                where r.run_id = %s
                """,
                (viewer, run_id),
            ).fetchone()
            if not row:
                raise HTTPException(404, "unknown playbook run")
            pb = conn.execute(
                "select * from playbook where playbook_id = %s", (row["playbook_id"],)
            ).fetchone()
            if not pb or not can_view_playbook(conn, pb, viewer):
                raise HTTPException(404, "unknown playbook run")
            mine = viewer_permitted(conn, viewer)
            if not _run_visible_to_viewer(conn, row, viewer, mine):
                raise HTTPException(404, "unknown playbook run")
            return _strip_run_join_fields(row)

    return router
