"""Adaptable multi-source Event Bus, HMAC/bearer webhook ingress, and cron/event trigger dispatcher.

Design goals ("don't care where you connect from and what you want the connection to lead to"):
- Any external system (Outlook/Graph, DealCloud, DocuSign, Datasite VDR, RSS/news, Jira, Slack, custom HTTP)
  can register as a dynamic ``event_source`` with configurable header names, HMAC-SHA256 or bearer secret,
  and dot-path JSON payload mapping.
- Internal Conclave domain events (``file.uploaded``, ``artifact.created``, ``approval.decided``,
  ``message.posted``, ``data.changed``, ``document.added``, ``document.changed``) are bridged into the exact
  same canonical ``bus_event`` table so any workflow can react to internal OR external triggers uniformly.
- Security invariants:
  * External ``webhook`` sources NEVER allow ``auth_mode = 'none'``.
  * Secrets are AES-256-GCM encrypted in ``event_source_secret`` (write-only, no WORM trigger).
  * Scope containment: a source with ``allowed_spaces`` or ``division_id`` cannot target spaces outside it
    (and missing/deleted sources fail closed).
  * IFC containment: ``bus_event.label_ids`` must be readable by the target space's current epoch before firing,
    and private-room events carry ``epoch`` so late joiners never read pre-join events.
  * Anti-loop protection: ``chain_depth`` is capped at ``MAX_CHAIN_DEPTH = 3`` across both direct emissions
    and bridged domain events, with self-trigger prevention.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import re
import time
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from zoneinfo import ZoneInfo

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller, ServiceIdentity, new_id, require_caller_roles
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from . import events
from .compliance import expire_wall_crossings
from .config_common import has_role, workflow_for_task
from .epochs import epoch_info
from .helpers import _context_label_set, _task
from .jobs import periodic
from .secrets_crypto import (
    _mask_secret_hint,
    decrypt_event_source_secret,
    encrypt_event_source_secret,
)
from .viewer_access import require_active_principal

log = logging.getLogger("conclave.event_bus")

_SOURCE_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{1,47}$")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_EVENT_TYPE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,95}$")
_RESERVED_INTERNAL_PREFIXES = ("room.", "approval.", "workflow.", "data.", "document.")
_EMIT_CALLER = require_caller_roles("agents:conclave-agents-worker", "core:conclave-core")
MAX_WEBHOOK_BYTES = 262_144
MAX_CHAIN_DEPTH = 3
MAX_TIMESTAMP_SKEW_SECONDS = 300

_BRIDGED_DOMAIN_KINDS = {
    "file.uploaded": "room.file_uploaded",
    "artifact.created": "room.artifact_created",
    "approval.decided": "approval.decided",
    "message.posted": "room.message_posted",
    "data.changed": "data.changed",
    "document.added": "document.added",
    "document.changed": "document.changed",
}


# ---------------------------------------------------------------- cron helper


def _expand_cron_field(field: str, lo: int, hi: int, *, is_dow: bool = False) -> set[int]:
    vals: set[int] = set()
    for part in field.split(","):
        step = 1
        base = part
        if "/" in part:
            base, s_str = part.split("/", 1)
            step = int(s_str)
        if base == "*":
            a, b = lo, hi
        elif "-" in base:
            a_s, b_s = base.split("-", 1)
            a, b = int(a_s), int(b_s)
        else:
            v = int(base)
            a, b = v, v
        for v in range(a, b + 1, step):
            vals.add(0 if (is_dow and v == 7) else v)
    return vals


def next_cron_time(expr: str, tz_name: str = "America/New_York", *, after: datetime | None = None) -> datetime:
    """Compute the next UTC datetime strictly after ``after`` matching a 5-field cron expression."""
    parts = expr.strip().split()
    if len(parts) != 5:
        raise ValueError(f"invalid cron expression: {expr!r}")
    minutes = _expand_cron_field(parts[0], 0, 59)
    hours = _expand_cron_field(parts[1], 0, 23)
    doms = _expand_cron_field(parts[2], 1, 31)
    months = _expand_cron_field(parts[3], 1, 12)
    dows = _expand_cron_field(parts[4], 0, 7, is_dow=True)
    dom_any = parts[2] == "*"
    dow_any = parts[4] == "*"

    tz = ZoneInfo(tz_name or "America/New_York")
    base = (after or datetime.now(UTC)).astimezone(tz).replace(second=0, microsecond=0) + timedelta(minutes=1)
    limit = base + timedelta(days=366)
    cur = base
    while cur < limit:
        if cur.month not in months:
            if cur.month == 12:
                cur = cur.replace(year=cur.year + 1, month=1, day=1, hour=0, minute=0)
            else:
                cur = cur.replace(month=cur.month + 1, day=1, hour=0, minute=0)
            continue
        cron_dow = (cur.weekday() + 1) % 7
        dom_match = cur.day in doms
        dow_match = cron_dow in dows
        day_ok = (dom_match and dow_match) if (dom_any or dow_any) else (dom_match or dow_match)
        if not day_ok:
            cur = (cur + timedelta(days=1)).replace(hour=0, minute=0)
            continue
        if cur.hour not in hours:
            cur = (cur + timedelta(hours=1)).replace(minute=0)
            continue
        if cur.minute not in minutes:
            cur = cur + timedelta(minutes=1)
            continue
        return cur.astimezone(UTC)
    raise ValueError(f"cron expression {expr!r} has no firing time within 366 days")


# ---------------------------------------------------------------- JSON path & matching helpers


def _extract_path(obj: Any, path: str | None) -> Any:
    """Safely traverse a dot-separated JSON path (e.g. 'data.deal.id')."""
    if not path or not isinstance(path, str):
        return None
    cur: Any = obj
    for seg in path.strip().split("."):
        if not seg:
            continue
        if isinstance(cur, dict) and seg in cur:
            cur = cur[seg]
        elif isinstance(cur, list) and seg.isdigit():
            idx = int(seg)
            if 0 <= idx < len(cur):
                cur = cur[idx]
            else:
                return None
        else:
            return None
    return cur


def _event_pattern_matches(pattern: str, event_type: str) -> bool:
    pat = (pattern or "").strip()
    if not pat or pat == "*":
        return True
    for raw in pat.split(","):
        p = raw.strip()
        if not p:
            continue
        if p == "*" or p == event_type:
            return True
        if p.endswith(".*") and event_type.startswith(p[:-1]):
            return True
    return False


def _match_rules_pass(rules: dict[str, Any], event_doc: dict[str, Any]) -> bool:
    """Evaluate declarative, non-regex dot-path match rules against an event."""
    if not rules:
        return True
    for key, expected in rules.items():
        actual = _extract_path(event_doc, key)
        if isinstance(expected, dict):
            if "eq" in expected and actual != expected["eq"]:
                return False
            if "in" in expected:
                allowed = expected["in"]
                if not isinstance(allowed, list) or actual not in allowed:
                    return False
            if "contains" in expected:
                needle = str(expected["contains"]).lower()
                if isinstance(actual, str):
                    if needle not in actual.lower():
                        return False
                elif isinstance(actual, list):
                    if not any(needle == str(x).lower() for x in actual):
                        return False
                else:
                    return False
            if "exists" in expected:
                want = bool(expected["exists"])
                if (actual is not None) != want:
                    return False
        elif isinstance(expected, list):
            if actual not in expected:
                return False
        else:
            if actual != expected:
                return False
    return True


def _verify_webhook_auth(
    source: dict,
    secret: str,
    raw_body: bytes,
    headers: dict[str, str],
    *,
    via_edge: bool = False,
) -> bool:
    """Verify HMAC-SHA256 or constant-time bearer token for an incoming webhook (UTF-8 safe, no info leaks)."""
    lower_headers = {k.lower(): v for k, v in headers.items()}
    mode = source.get("auth_mode") or "hmac_sha256"
    if mode == "none":
        return False
    if mode == "bearer_secret":
        auth = (
            lower_headers.get("x-conclave-webhook-authorization", "")
            if via_edge
            else (lower_headers.get("x-conclave-webhook-authorization") or lower_headers.get("authorization") or "")
        ).strip()
        if not auth.lower().startswith("bearer "):
            return False
        presented = auth[7:].strip()
        return bool(presented) and hmac.compare_digest(presented.encode("utf-8"), secret.encode("utf-8"))

    sig_hdr = (source.get("signature_header") or "X-Conclave-Signature").strip().lower()
    raw_sig = (lower_headers.get(sig_hdr) or "").strip()
    if not raw_sig:
        return False
    ts_hdr = (source.get("timestamp_header") or "").strip().lower()
    signed_payload = raw_body
    if ts_hdr:
        ts_val = (lower_headers.get(ts_hdr) or "").strip()
        if not ts_val:
            return False
        try:
            ts_num = int(ts_val)
        except ValueError:
            return False
        if abs(int(time.time()) - ts_num) > MAX_TIMESTAMP_SKEW_SECONDS:
            return False
        signed_payload = f"{ts_val}.".encode() + raw_body

    expected_digest = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).digest()
    expected_hex_b = expected_digest.hex().encode("ascii")
    expected_b64_b = base64.b64encode(expected_digest)
    candidates = [raw_sig]
    if raw_sig.lower().startswith("sha256="):
        candidates.append(raw_sig[7:].strip())
    for part in raw_sig.split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            if k.strip().lower() in ("v1", "sha256", "sig"):
                candidates.append(v.strip())
    for cand in candidates:
        cand_b = cand.encode("utf-8")
        if hmac.compare_digest(cand.lower().encode("utf-8"), expected_hex_b) or hmac.compare_digest(
            cand_b, expected_b64_b
        ):
            return True
    return False


# ---------------------------------------------------------------- event bus dispatcher


def _domain_event_causation(conn, row: dict) -> tuple[int, str, bool]:
    """Propagate workflow chain_depth & untrusted taint from domain events produced by workflow tasks (M2)."""
    kind = row["kind"]
    ref_id = row.get("ref_id") or ""
    task_id: str | None = None
    if kind == "message.posted" and ref_id:
        m = conn.execute("select task_id from message where message_id = %s", (ref_id,)).fetchone()
        task_id = m["task_id"] if m else None
    elif kind in ("artifact.created", "file.uploaded") and ref_id:
        a = conn.execute("select task_id from artifact where artifact_id = %s", (ref_id,)).fetchone()
        task_id = a["task_id"] if a else None
    elif kind == "approval.decided" and ref_id:
        ap = conn.execute("select task_id from approval where approval_id = %s", (ref_id,)).fetchone()
        task_id = ap["task_id"] if ap else None
    if not task_id:
        return 0, "", False
    wfr = conn.execute(
        "select workflow_id, chain_depth, untrusted_trigger from workflow_run where task_id = %s", (task_id,)
    ).fetchone()
    if not wfr:
        return 0, task_id, False
    tainted = bool(wfr["untrusted_trigger"])
    if not tainted:
        tr = conn.execute(
            """select exists (
                 select 1 from read_log
                 where root_task_id = %s
                   and (server <> 'memory' or coalesce((evidence->>'untrusted')::boolean, false) = true)
               ) as u""",
            (task_id,),
        ).fetchone()
        tainted = bool(tr and tr["u"])
    return min(MAX_CHAIN_DEPTH + 1, int(wfr["chain_depth"] or 0) + 1), f"wf:{wfr['workflow_id']}:{task_id}", tainted


def _bridge_domain_events(conn) -> int:
    """Drain internal domain_event rows and mirror them into canonical bus_event rows (carrying epoch & chain_depth)."""
    rows = events.drain(conn, "event-bus-bridge", kinds=set(_BRIDGED_DOMAIN_KINDS.keys()), limit=100)
    count = 0
    for row in rows:
        ev_type = _BRIDGED_DOMAIN_KINDS.get(row["kind"])
        if not ev_type:
            continue
        idemp = f"dom:{row['event_id']}"
        chain_depth, causation_id, tainted = _domain_event_causation(conn, row)
        raw_actor = row.get("actor")
        principal_id: str | None = None
        if raw_actor and raw_actor != "system" and not str(raw_actor).startswith("agent:"):
            p = conn.execute("select principal_id from principal where principal_id = %s", (raw_actor,)).fetchone()
            principal_id = p["principal_id"] if p else None
        payload = {
            "ref_id": row["ref_id"],
            "actor": row["actor"],
            "epoch": row["epoch"],
            **(row["payload"] if isinstance(row["payload"], dict) else {}),
        }
        inserted = conn.execute(
            """
            insert into bus_event (
              bus_event_id, source_id, event_type, subject_ref, space_id, epoch, principal_id,
              label_ids, payload, trust_level, idempotency_key, causation_id, chain_depth, occurred_at
            )
            values (%s, 'internal', %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s)
            on conflict (source_id, coalesce(space_id, ''), idempotency_key) where idempotency_key <> '' do nothing
            returning bus_event_id
            """,
            (
                new_id("bev"),
                ev_type,
                str(row["ref_id"] or "")[:200],
                row.get("space_id"),
                row.get("epoch"),
                principal_id,
                list(row.get("label_ids") or []),
                json.dumps(payload, default=str),
                "external_untrusted" if tainted else "internal_verified",
                idemp,
                causation_id,
                chain_depth,
                row["created_at"],
            ),
        ).fetchone()
        if inserted:
            count += 1
    return count


def _can_trigger_fire_for_event(conn, trig: dict, wf: dict, ev: dict) -> bool:
    if not _event_pattern_matches(trig.get("event_pattern") or "", ev["event_type"]):
        return False
    sf = (trig.get("source_filter") or "").strip()
    if sf and sf != ev["source_id"]:
        return False
    wf_space = wf.get("space_id")
    if not wf_space:
        return False
    # Prevent direct self-triggering loops from bridged events or workflow.completed (M2).
    causation = str(ev.get("causation_id") or "")
    if causation.startswith(f"wf:{wf['workflow_id']}:"):
        return False
    if ev["event_type"] == "workflow.completed" and (ev.get("payload") or {}).get("workflow_id") == wf["workflow_id"]:
        return False

    sp = conn.execute(
        "select space_id, kind, division_id, current_epoch from space where space_id = %s",
        (wf_space,),
    ).fetchone()
    if not sp:
        return False
    eff_div_id = sp.get("division_id") or wf.get("division_id")

    # Space containment: if the event is scoped to a space, only fire workflows bound to that exact space.
    ev_space = ev.get("space_id")
    if ev_space and ev_space != wf_space:
        return False

    # Principal containment (H3): principal-targeted events without a space ONLY fire that principal's user workflows.
    if ev.get("principal_id") and not ev_space:
        if wf["scope"] != "user" or wf.get("owner_principal_id") != ev["principal_id"]:
            return False
    elif ev.get("principal_id") and wf["scope"] == "user" and wf.get("owner_principal_id") != ev["principal_id"]:
        return False

    # External source containment (H3): fail closed if source is missing, or if division/space doesn't match!
    if ev["source_id"] not in ("internal", "agent"):
        src = conn.execute(
            "select division_id, allowed_spaces, enabled from event_source where source_id = %s",
            (ev["source_id"],),
        ).fetchone()
        if not src or not src.get("enabled"):
            return False
        if src["allowed_spaces"] and wf_space not in src["allowed_spaces"]:
            return False
        if src["division_id"] and eff_div_id != src["division_id"]:
            return False

    # IFC check: event's labels must be readable by target space's current epoch!
    ev_labels = list(ev.get("label_ids") or [])
    if ev_labels:
        ep = epoch_info(conn, sp["space_id"], sp["current_epoch"])
        if not ep or not label_set_readable(ev_labels, set(ep["permitted_label_ids"])):
            return False

    event_doc = {
        "source_id": ev["source_id"],
        "event_type": ev["event_type"],
        "subject_ref": ev["subject_ref"],
        "space_id": ev["space_id"],
        "principal_id": ev["principal_id"],
        "trust_level": ev["trust_level"],
        "payload": ev.get("payload") or {},
    }
    return _match_rules_pass(trig.get("match_rules") or {}, event_doc)


def _check_trigger_limits(conn, trig: dict, wf_id: str) -> str | None:
    """Return a skip reason if trigger rate or concurrency limits disallow launching right now, else None."""
    recent = conn.execute(
        """select count(*)::int as n from workflow_run
           where trigger_id = %s and started_at >= now() - interval '1 hour'
             and status <> 'skipped'""",
        (trig["trigger_id"],),
    ).fetchone()["n"]
    if recent >= int(trig.get("max_runs_per_hour") or 12):
        return "rate_limit_exceeded"
    mode = trig.get("concurrency_mode") or "coalesce"
    if mode in ("coalesce", "drop"):
        active = conn.execute(
            """select 1 from workflow_run
               where workflow_id = %s and status in ('queued', 'running') limit 1""",
            (wf_id,),
        ).fetchone()
        if active:
            return "coalesce_active" if mode == "coalesce" else "dropped_active_run"
    return None


def _record_skipped_run(
    conn, wf: dict, *, trigger_id: str | None, trigger_kind: str, event_ids: list[str], reason: str
) -> None:
    space_id = wf.get("space_id")
    requested_by = wf.get("owner_principal_id") or (f"svc:space:{space_id}" if space_id else None)
    if not space_id or not requested_by:
        return
    if not conn.execute("select 1 from principal where principal_id = %s", (requested_by,)).fetchone():
        return
    conn.execute(
        """insert into workflow_run (
             run_id, workflow_id, workflow_version, trigger_id, trigger_kind, space_id,
             requested_by, event_ids, status, error, completed_at
           )
           values (%s, %s, %s, %s, %s, %s, %s, %s, 'skipped', %s, now())""",
        (
            new_id("wfr"),
            wf["workflow_id"],
            int(wf.get("version") or 1),
            trigger_id,
            trigger_kind,
            space_id,
            requested_by,
            event_ids,
            reason[:300],
        ),
    )


def _enqueue_batch(conn, trigger_id: str, event_ids: list[str], chain_depth: int, untrusted: bool, delay_secs: int) -> None:
    conn.execute(
        """
        insert into workflow_trigger_batch (trigger_id, event_ids, max_chain_depth, untrusted, due_at, updated_at)
        values (%s, %s, %s, %s, now() + make_interval(secs => %s), now())
        on conflict (trigger_id) do update
          set event_ids = (
                select array_agg(distinct x)
                from unnest(workflow_trigger_batch.event_ids || excluded.event_ids) as x
              ),
              max_chain_depth = greatest(workflow_trigger_batch.max_chain_depth, excluded.max_chain_depth),
              untrusted = workflow_trigger_batch.untrusted or excluded.untrusted,
              updated_at = now()
        """,
        (trigger_id, event_ids, chain_depth, untrusted, delay_secs),
    )


def dispatch_event_bus(conn) -> int:
    """Bridge internal events, match event triggers, flush due debounce batches, and fire due cron triggers."""
    from .workflows_api import launch_workflow_run

    launched = 0
    _bridge_domain_events(conn)

    # 1. Match undispatched bus events against enabled event triggers.
    pending_events = conn.execute(
        """
        select * from bus_event
        where not dispatched
        order by received_at, bus_event_id
        limit 50
        for update skip locked
        """
    ).fetchall()
    if pending_events:
        triggers = conn.execute(
            """
            select t.*, w.workflow_id, w.name as wf_name, w.scope, w.owner_principal_id,
                   w.division_id, w.space_id, w.run_as, w.instructions, w.allowed_tools,
                   w.write_policy, w.approver_mode, w.output_mode, w.model_id, w.thinking_level,
                   w.token_budget, w.version as wf_version, w.enabled as wf_enabled
            from workflow_trigger t
            join workflow_agent w using (workflow_id)
            where t.kind = 'event' and t.enabled = true and w.enabled = true and w.scope <> 'template'
            """
        ).fetchall()
        for ev in pending_events:
            conn.execute("update bus_event set dispatched = true where bus_event_id = %s", (ev["bus_event_id"],))
            if int(ev.get("chain_depth") or 0) > MAX_CHAIN_DEPTH:
                log.warning("bus_event %s exceeded max chain depth; skipping", ev["bus_event_id"])
                continue
            is_untrusted = ev.get("trust_level") != "internal_verified"
            for trig in triggers:
                if not _can_trigger_fire_for_event(conn, trig, trig, ev):
                    continue
                debounce = int(trig.get("debounce_seconds") or 0)
                if debounce > 0:
                    _enqueue_batch(
                        conn, trig["trigger_id"], [ev["bus_event_id"]], int(ev.get("chain_depth") or 0), is_untrusted, debounce
                    )
                    continue
                skip_reason = _check_trigger_limits(conn, trig, trig["workflow_id"])
                if skip_reason == "coalesce_active":
                    # Re-batch instead of silently dropping while an active run finishes (M10).
                    _enqueue_batch(
                        conn, trig["trigger_id"], [ev["bus_event_id"]], int(ev.get("chain_depth") or 0), is_untrusted, 15
                    )
                    continue
                if skip_reason:
                    wf_row = conn.execute(
                        "select * from workflow_agent where workflow_id = %s", (trig["workflow_id"],)
                    ).fetchone()
                    if wf_row:
                        _record_skipped_run(
                            conn,
                            wf_row,
                            trigger_id=trig["trigger_id"],
                            trigger_kind="event",
                            event_ids=[ev["bus_event_id"]],
                            reason=skip_reason,
                        )
                    continue
                try:
                    with conn.transaction():
                        wf_row = conn.execute(
                            "select * from workflow_agent where workflow_id = %s", (trig["workflow_id"],)
                        ).fetchone()
                        if wf_row and wf_row["enabled"]:
                            launch_workflow_run(
                                conn,
                                wf_row,
                                trigger_id=trig["trigger_id"],
                                trigger_kind="event",
                                event_ids=[ev["bus_event_id"]],
                                chain_depth=int(ev.get("chain_depth") or 0),
                                untrusted=is_untrusted,
                            )
                            launched += 1
                except Exception:
                    log.exception("failed launching workflow %s for event %s", trig["workflow_id"], ev["bus_event_id"])

    # 2. Flush due debounced batches.
    batches = conn.execute(
        """
        select b.*, t.workflow_id, t.max_runs_per_hour, t.concurrency_mode
        from workflow_trigger_batch b
        join workflow_trigger t using (trigger_id)
        where b.due_at <= now()
        order by b.due_at
        limit 25
        for update of b skip locked
        """
    ).fetchall()
    for batch in batches:
        skip_reason = _check_trigger_limits(conn, batch, batch["workflow_id"])
        if skip_reason == "coalesce_active":
            # Defer batch cleanly until active run finishes rather than dropping events (M10).
            conn.execute(
                "update workflow_trigger_batch set due_at = now() + interval '15 seconds', updated_at = now() where trigger_id = %s",
                (batch["trigger_id"],),
            )
            continue
        conn.execute("delete from workflow_trigger_batch where trigger_id = %s", (batch["trigger_id"],))
        if skip_reason:
            wf_row = conn.execute(
                "select * from workflow_agent where workflow_id = %s", (batch["workflow_id"],)
            ).fetchone()
            if wf_row:
                _record_skipped_run(
                    conn,
                    wf_row,
                    trigger_id=batch["trigger_id"],
                    trigger_kind="event",
                    event_ids=list(batch["event_ids"] or []),
                    reason=skip_reason,
                )
            continue
        try:
            with conn.transaction():
                wf_row = conn.execute(
                    "select * from workflow_agent where workflow_id = %s and enabled = true",
                    (batch["workflow_id"],),
                ).fetchone()
                if wf_row:
                    launch_workflow_run(
                        conn,
                        wf_row,
                        trigger_id=batch["trigger_id"],
                        trigger_kind="event",
                        event_ids=list(batch["event_ids"] or []),
                        chain_depth=int(batch["max_chain_depth"] or 0),
                        untrusted=bool(batch["untrusted"]),
                    )
                    launched += 1
        except Exception:
            log.exception("failed flushing debounced batch for trigger %s", batch["trigger_id"])

    # 3. Fire due cron triggers.
    now = datetime.now(UTC)
    due_crons = conn.execute(
        """
        select t.* from workflow_trigger t
        join workflow_agent w using (workflow_id)
        where t.kind = 'cron' and t.enabled = true and w.enabled = true and w.scope <> 'template'
          and t.cron_expr is not null and t.next_run_at is not null and t.next_run_at <= now()
        order by t.next_run_at
        limit 25
        for update of t skip locked
        """
    ).fetchall()
    for ct in due_crons:
        try:
            nxt = next_cron_time(ct["cron_expr"], ct.get("timezone") or "America/New_York", after=now)
        except ValueError:
            conn.execute("update workflow_trigger set enabled = false where trigger_id = %s", (ct["trigger_id"],))
            continue
        conn.execute(
            "update workflow_trigger set next_run_at = %s, updated_at = now() where trigger_id = %s",
            (nxt, ct["trigger_id"]),
        )
        skip_reason = _check_trigger_limits(conn, ct, ct["workflow_id"])
        if skip_reason:
            wf_row = conn.execute(
                "select * from workflow_agent where workflow_id = %s", (ct["workflow_id"],)
            ).fetchone()
            if wf_row:
                _record_skipped_run(
                    conn, wf_row, trigger_id=ct["trigger_id"], trigger_kind="cron", event_ids=[], reason=skip_reason
                )
            continue
        try:
            with conn.transaction():
                wf_row = conn.execute(
                    "select * from workflow_agent where workflow_id = %s and enabled = true",
                    (ct["workflow_id"],),
                ).fetchone()
                if wf_row:
                    launch_workflow_run(
                        conn,
                        wf_row,
                        trigger_id=ct["trigger_id"],
                        trigger_kind="cron",
                        event_ids=[],
                        chain_depth=0,
                        untrusted=False,
                    )
                    launched += 1
        except Exception:
            log.exception("failed firing cron trigger %s for workflow %s", ct["trigger_id"], ct["workflow_id"])

    return launched


@periodic("event-bus-dispatch", seconds=2)
def _periodic_dispatch_event_bus(conn) -> int:
    return dispatch_event_bus(conn)


# ---------------------------------------------------------------- API schemas & router


class EventSourceIn(BaseModel):
    actor: str
    source_id: str | None = None
    display_name: str = Field(min_length=2, max_length=120)
    kind: Literal["webhook", "internal", "mcp_poll"] = "webhook"
    auth_mode: Literal["hmac_sha256", "bearer_secret", "none"] = "hmac_sha256"
    signature_header: str = Field(default="X-Conclave-Signature", max_length=64)
    timestamp_header: str = Field(default="", max_length=64)
    trust_level: Literal["external_untrusted", "internal_verified"] = "external_untrusted"
    mapping: dict[str, Any] = Field(default_factory=dict)
    division_id: str | None = None
    allowed_spaces: list[str] | None = Field(default=None, max_length=50)
    enabled: bool | None = None


class EventSourceSecretIn(BaseModel):
    actor: str
    secret: str = Field(min_length=8, max_length=2048)


class BusEventEmitIn(BaseModel):
    task_id: str | None = None
    event_type: str = Field(min_length=2, max_length=96)
    subject_ref: str = Field(default="", max_length=200)
    space_id: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)
    idempotency_key: str = Field(default="", max_length=200)


def _require_event_source_admin(conn, actor: str, division_id: str | None) -> None:
    require_active_principal(conn, actor)
    if has_role(conn, actor, "platform_admin"):
        return
    if division_id and has_role(conn, actor, "division_admin", division_id):
        return
    raise HTTPException(403, "platform_admin (or division_admin for this division) required")


def build_event_bus_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/event-sources")
    def list_event_sources(viewer: str, _=EdgeOrCoreCaller) -> list[dict]:
        with db.tx() as conn:
            require_active_principal(conn, viewer)
            rows = conn.execute(
                """
                select e.*, (s.source_id is not null) as has_secret, coalesce(s.key_hint, '') as secret_hint
                from event_source e
                left join event_source_secret s using (source_id)
                order by e.display_name, e.source_id
                """
            ).fetchall()
            if has_role(conn, viewer, "platform_admin") or has_role(conn, viewer, "compliance_admin"):
                return rows
            my_admin_divs = {
                r["scope_id"]
                for r in conn.execute(
                    "select scope_id from principal_role where principal_id = %s and role = 'division_admin'",
                    (viewer,),
                ).fetchall()
            }
            out: list[dict] = []
            for r in rows:
                if r["division_id"] and r["division_id"] in my_admin_divs:
                    out.append(r)
                elif r["enabled"] and not r["division_id"]:
                    # Non-admins see minimal directory metadata only — never secret hints, headers, or mappings (L1).
                    out.append(
                        {
                            "source_id": r["source_id"],
                            "display_name": r["display_name"],
                            "kind": r["kind"],
                            "division_id": r["division_id"],
                            "enabled": r["enabled"],
                        }
                    )
            return out

    @router.post("/v1/event-sources")
    def upsert_event_source(body: EventSourceIn, _=EdgeOrCoreCaller) -> dict:
        if body.kind == "webhook" and body.auth_mode == "none":
            raise HTTPException(400, "external webhook event sources require hmac_sha256 or bearer_secret auth")
        if body.kind == "webhook" and body.trust_level == "internal_verified":
            raise HTTPException(400, "external webhook sources must have trust_level='external_untrusted'")
        sig_hdr = body.signature_header.strip() or "X-Conclave-Signature"
        ts_hdr = body.timestamp_header.strip()
        if not _HEADER_NAME_RE.fullmatch(sig_hdr):
            raise HTTPException(400, "invalid signature_header")
        if ts_hdr and not _HEADER_NAME_RE.fullmatch(ts_hdr):
            raise HTTPException(400, "invalid timestamp_header")
        sid = (body.source_id or "").strip().lower()
        if sid:
            if sid in ("internal", "agent") or not _SOURCE_ID_RE.fullmatch(sid):
                raise HTTPException(400, f"invalid source_id {body.source_id!r}")
        else:
            sid = new_id("src")
        clean_mapping = {
            k: str(v).strip()[:200]
            for k, v in (body.mapping or {}).items()
            if k
            in (
                "event_type_path",
                "default_event_type",
                "subject_path",
                "space_id_path",
                "default_space_id",
                "principal_id_path",
                "idempotency_path",
                "occurred_at_path",
            )
            and isinstance(v, str)
            and v.strip()
        }
        with db.tx() as conn:
            prev = conn.execute("select * from event_source where source_id = %s for update", (sid,)).fetchone()
            # Preserve existing containment & enabled state on patch-style re-save when omitted (M7).
            eff_div = body.division_id if body.division_id is not None else (prev["division_id"] if prev else None)
            eff_spaces = (
                list(body.allowed_spaces)
                if body.allowed_spaces is not None
                else (list(prev["allowed_spaces"] or []) if prev else [])
            )
            eff_enabled = body.enabled if body.enabled is not None else (bool(prev["enabled"]) if prev else True)
            if prev:
                _require_event_source_admin(conn, body.actor, prev.get("division_id"))
            _require_event_source_admin(conn, body.actor, eff_div)
            if eff_div and not conn.execute(
                "select 1 from division where division_id = %s", (eff_div,)
            ).fetchone():
                raise HTTPException(404, f"unknown division {eff_div!r}")
            for sp_id in eff_spaces:
                sp = conn.execute("select space_id, division_id from space where space_id = %s", (sp_id,)).fetchone()
                if not sp:
                    raise HTTPException(404, f"unknown space {sp_id!r}")
                if eff_div and sp.get("division_id") != eff_div:
                    raise HTTPException(403, f"space {sp_id!r} does not belong to division {eff_div!r}")
            conn.execute(
                """
                insert into event_source (
                  source_id, display_name, kind, auth_mode, signature_header, timestamp_header,
                  trust_level, mapping, division_id, allowed_spaces, enabled, created_by
                )
                values (%s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s)
                on conflict (source_id) do update
                  set display_name = excluded.display_name,
                      kind = excluded.kind,
                      auth_mode = excluded.auth_mode,
                      signature_header = excluded.signature_header,
                      timestamp_header = excluded.timestamp_header,
                      trust_level = excluded.trust_level,
                      mapping = excluded.mapping,
                      division_id = excluded.division_id,
                      allowed_spaces = excluded.allowed_spaces,
                      enabled = excluded.enabled,
                      updated_at = now()
                """,
                (
                    sid,
                    body.display_name.strip(),
                    body.kind,
                    body.auth_mode,
                    sig_hdr,
                    ts_hdr,
                    body.trust_level,
                    json.dumps(clean_mapping),
                    eff_div,
                    eff_spaces,
                    eff_enabled,
                    body.actor,
                ),
            )
            row = conn.execute(
                """
                select e.*, (s.source_id is not null) as has_secret, coalesce(s.key_hint, '') as secret_hint
                from event_source e left join event_source_secret s using (source_id)
                where e.source_id = %s
                """,
                (sid,),
            ).fetchone()
        return row

    @router.delete("/v1/event-sources/{source_id}")
    def delete_event_source(source_id: str, actor: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            src = conn.execute("select * from event_source where source_id = %s for update", (source_id,)).fetchone()
            if not src:
                raise HTTPException(404, "unknown event source")
            _require_event_source_admin(conn, actor, src.get("division_id"))
            conn.execute("delete from event_source where source_id = %s", (source_id,))
        return {"deleted": True, "source_id": source_id}

    @router.put("/v1/event-sources/{source_id}/secret")
    def put_event_source_secret(source_id: str, body: EventSourceSecretIn, _=EdgeOrCoreCaller) -> dict:
        cleaned = body.secret.strip()
        if len(cleaned) < 8 or any(ord(c) < 32 or c in "\r\n" for c in cleaned):
            raise HTTPException(400, "webhook secret must be at least 8 printable characters without line breaks")
        with db.tx() as conn:
            src = conn.execute("select * from event_source where source_id = %s", (source_id,)).fetchone()
            if not src:
                raise HTTPException(404, "unknown event source")
            _require_event_source_admin(conn, body.actor, src.get("division_id"))
            ct, nonce = encrypt_event_source_secret(source_id, cleaned)
            hint = _mask_secret_hint(cleaned)
            row = conn.execute(
                """
                insert into event_source_secret (source_id, ciphertext, nonce, key_hint, updated_by, updated_at)
                values (%s, %s, %s, %s, %s, now())
                on conflict (source_id) do update
                  set ciphertext = excluded.ciphertext, nonce = excluded.nonce,
                      key_hint = excluded.key_hint, updated_by = excluded.updated_by, updated_at = now()
                returning source_id, key_hint, updated_by, updated_at
                """,
                (source_id, ct, nonce, hint, body.actor),
            ).fetchone()
            conn.execute(
                """
                insert into audit_event (stream, record_id, op, record)
                values ('event_source_secret', %s, 'upsert', %s)
                """,
                (source_id, json.dumps({"source_id": source_id, "key_hint": hint, "actor": body.actor})),
            )
        return {"source_id": row["source_id"], "has_secret": True, "secret_hint": row["key_hint"], "updated_at": row["updated_at"]}

    @router.delete("/v1/event-sources/{source_id}/secret")
    def delete_event_source_secret(source_id: str, actor: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            src = conn.execute("select * from event_source where source_id = %s", (source_id,)).fetchone()
            if not src:
                raise HTTPException(404, "unknown event source")
            _require_event_source_admin(conn, actor, src.get("division_id"))
            conn.execute("delete from event_source_secret where source_id = %s", (source_id,))
        return {"source_id": source_id, "has_secret": False, "secret_hint": ""}

    @router.post("/v1/events/ingest/{source_id}")
    async def ingest_webhook_event(source_id: str, request: Request, caller=EdgeOrCoreCaller) -> dict:
        """Source-agnostic authenticated webhook receiver: uniform 401 on auth failure, signed-body dedup, namespace isolation."""
        raw_body = await request.body()
        if len(raw_body) > MAX_WEBHOOK_BYTES:
            raise HTTPException(413, "webhook payload exceeds 256 KB limit")
        headers = dict(request.headers)
        via_edge = getattr(caller, "name", "") in ("edge", "conclave-edge-api")
        with db.tx() as conn:
            src = conn.execute("select * from event_source where source_id = %s", (source_id,)).fetchone()
            if not src or not src.get("enabled") or src["kind"] != "webhook":
                # Uniform 401 prevents unauthenticated enumeration of configured source IDs (L2).
                raise HTTPException(401, "invalid webhook credentials")
            sec_row = conn.execute(
                "select ciphertext, nonce from event_source_secret where source_id = %s", (source_id,)
            ).fetchone()
            if not sec_row:
                raise HTTPException(401, "invalid webhook credentials")
            secret = decrypt_event_source_secret(source_id, sec_row["ciphertext"], sec_row["nonce"])
            if not _verify_webhook_auth(src, secret, raw_body, headers, via_edge=via_edge):
                raise HTTPException(401, "invalid webhook credentials")

            try:
                body_json = json.loads(raw_body.decode("utf-8")) if raw_body.strip() else {}
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise HTTPException(400, "webhook body must be valid UTF-8 JSON") from exc
            from conclave_service import _validate_json_tree

            tree_err = _validate_json_tree(body_json)
            if tree_err:
                raise HTTPException(400, tree_err)
            if not isinstance(body_json, dict):
                body_json = {"data": body_json}

            mapping = src.get("mapping") or {}
            raw_type = (
                _extract_path(body_json, mapping.get("event_type_path"))
                or body_json.get("event_type")
                or body_json.get("type")
                or mapping.get("default_event_type")
                or "webhook.received"
            )
            event_type = re.sub(r"[^a-z0-9._-]+", "_", str(raw_type).strip().lower()).strip("._-")[:96] or "webhook.received"
            # Prevent external webhooks from spoofing reserved internal event namespaces (M4).
            if event_type.startswith(_RESERVED_INTERNAL_PREFIXES):
                event_type = f"ext.{source_id}.{event_type}"[:96]
            subject_ref = str(
                _extract_path(body_json, mapping.get("subject_path"))
                or body_json.get("subject_ref")
                or body_json.get("id")
                or ""
            )[:200]
            space_id = (
                _extract_path(body_json, mapping.get("space_id_path"))
                or mapping.get("default_space_id")
                or body_json.get("space_id")
            )
            space_id = str(space_id).strip() if space_id else None
            principal_id = _extract_path(body_json, mapping.get("principal_id_path")) or body_json.get("principal_id")
            principal_id = str(principal_id).strip() if principal_id else None
            # Take idempotency ONLY from signed body content (falling back to sha256(raw_body)) to stop header replay (M3).
            raw_idemp = _extract_path(body_json, mapping.get("idempotency_path")) or body_json.get("idempotency_key")
            idemp = (
                str(raw_idemp).strip()[:200]
                if raw_idemp
                else ("sha256:" + hashlib.sha256(raw_body).hexdigest())
            )

            allowed_spaces = list(src.get("allowed_spaces") or [])
            sp_epoch: int | None = None
            if space_id:
                if allowed_spaces and space_id not in allowed_spaces:
                    raise HTTPException(403, "event source is not permitted to target this space")
                sp = conn.execute(
                    "select space_id, division_id, current_epoch from space where space_id = %s", (space_id,)
                ).fetchone()
                if not sp:
                    raise HTTPException(400, "unknown target space_id")
                if src.get("division_id") and sp.get("division_id") != src["division_id"]:
                    raise HTTPException(403, "event source division does not match target space")
                sp_epoch = int(sp["current_epoch"])
            if principal_id and not conn.execute(
                "select 1 from principal where principal_id = %s and active = true and not is_service",
                (principal_id,),
            ).fetchone():
                principal_id = None

            bid = new_id("bev")
            inserted = conn.execute(
                """
                insert into bus_event (
                  bus_event_id, source_id, event_type, subject_ref, space_id, epoch, principal_id,
                  label_ids, payload, trust_level, idempotency_key, chain_depth
                )
                values (%s, %s, %s, %s, %s, %s, %s, '{}', %s::jsonb, 'external_untrusted', %s, 0)
                on conflict (source_id, coalesce(space_id, ''), idempotency_key) where idempotency_key <> '' do nothing
                returning bus_event_id, event_type, received_at
                """,
                (bid, source_id, event_type, subject_ref, space_id, sp_epoch, principal_id, json.dumps(body_json, default=str), idemp),
            ).fetchone()
            if not inserted:
                return {"accepted": True, "duplicate": True, "source_id": source_id, "event_type": event_type}
        return {
            "accepted": True,
            "duplicate": False,
            "bus_event_id": inserted["bus_event_id"],
            "source_id": source_id,
            "event_type": inserted["event_type"],
        }

    @router.post("/v1/bus-events/emit")
    def emit_bus_event(body: BusEventEmitIn, caller: ServiceIdentity = _EMIT_CALLER) -> dict:
        """Emit a canonical bus event from a running agent task or core (enforces chain_depth, namespace, and IFC taint)."""
        if caller.name in ("edge", "conclave-edge-api", "data", "sandbox", "conclave-sandbox-mcp"):
            raise HTTPException(403, f"service {caller.name!r} is not authorized to emit bus events")
        et = body.event_type.strip().lower()
        if not _EVENT_TYPE_RE.fullmatch(et):
            raise HTTPException(400, "event_type must be 2-96 lowercase letters, digits, '.', '-' or '_'")
        raw_payload = json.dumps(body.payload or {}, default=str)
        if len(raw_payload) > 32_000:
            raise HTTPException(400, "event payload exceeds 32 KB limit")
        if not body.task_id and caller.name not in ("core", "conclave-core", "tests"):
            raise HTTPException(400, "task_id is required when emitting events from agent workers")
        with db.tx() as conn:
            label_ids: list[int] = []
            trust_level = "internal_verified"
            chain_depth = 0
            space_id = body.space_id
            sp_epoch: int | None = None
            principal_id: str | None = None
            causation_id = ""
            source_id = "internal"
            if body.task_id:
                if et.startswith(_RESERVED_INTERNAL_PREFIXES):
                    raise HTTPException(400, f"event_type {et!r} uses a reserved internal prefix")
                source_id = "agent"
                task = _task(conn, body.task_id)
                if task["status"] != "running":
                    raise HTTPException(409, f"task is {task['status']}")
                space_id = task["space_id"]
                sp_epoch = int(task["epoch"])
                causation_id = task["task_id"]
                label_ids = _context_label_set(conn, task)
                tainted = conn.execute(
                    """select exists (
                         select 1 from read_log
                         where root_task_id = %s
                           and (server <> 'memory' or coalesce((evidence->>'untrusted')::boolean, false) = true)
                       ) as u""",
                    (task["root_task_id"],),
                ).fetchone()
                p = conn.execute(
                    "select is_service from principal where principal_id = %s", (task["requested_by"],)
                ).fetchone()
                wf = workflow_for_task(conn, task)
                if wf:
                    causation_id = f"wf:{wf['workflow_id']}:{task['task_id']}"
                    chain_depth = int(wf.get("chain_depth") or 0) + 1
                    if chain_depth > MAX_CHAIN_DEPTH:
                        raise HTTPException(409, f"workflow event chain depth limit ({MAX_CHAIN_DEPTH}) exceeded")
                # Only clean service-workflow tasks emit internal_verified events; member-run tasks are external_untrusted (H1).
                is_clean_service_wf = bool(
                    p and p.get("is_service") and wf and not wf.get("untrusted_trigger") and not (tainted and tainted["u"])
                )
                trust_level = "internal_verified" if is_clean_service_wf else "external_untrusted"
                if p and not p.get("is_service"):
                    principal_id = task["requested_by"]
            elif space_id:
                sp_row = conn.execute("select current_epoch from space where space_id = %s", (space_id,)).fetchone()
                sp_epoch = int(sp_row["current_epoch"]) if sp_row else None

            bid = new_id("bev")
            row = conn.execute(
                """
                insert into bus_event (
                  bus_event_id, source_id, event_type, subject_ref, space_id, epoch, principal_id,
                  label_ids, payload, trust_level, idempotency_key, causation_id, chain_depth
                )
                values (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s)
                on conflict (source_id, coalesce(space_id, ''), idempotency_key) where idempotency_key <> '' do nothing
                returning bus_event_id, event_type, chain_depth, received_at
                """,
                (
                    bid,
                    source_id,
                    et,
                    body.subject_ref[:200],
                    space_id,
                    sp_epoch,
                    principal_id,
                    label_ids,
                    raw_payload,
                    trust_level,
                    body.idempotency_key[:200],
                    causation_id,
                    chain_depth,
                ),
            ).fetchone()
            if not row:
                return {"ok": True, "duplicate": True, "event_type": et}
        return {"ok": True, "duplicate": False, **row}

    @router.get("/v1/bus-events")
    def list_bus_events(
        viewer: str,
        event_type: str | None = None,
        source_id: str | None = None,
        limit: int = 50,
        _=EdgeOrCoreCaller,
    ) -> list[dict]:
        """List recent bus events visible to ``viewer`` (strict membership, private joined_epoch, division & IFC filtering)."""
        cap = max(1, min(limit, 100))
        with db.tx() as conn:
            require_active_principal(conn, viewer)
            expire_wall_crossings(conn, principal_id=viewer)
            is_plat_or_comp = has_role(conn, viewer, "platform_admin") or has_role(conn, viewer, "compliance_admin")
            my_admin_divs = {
                r["scope_id"]
                for r in conn.execute(
                    "select scope_id from principal_role where principal_id = %s and role = 'division_admin'",
                    (viewer,),
                ).fetchall()
            }
            mine = viewer_permitted(conn, viewer)
            my_memberships = {
                r["space_id"]: (r["kind"], int(r["joined_epoch"]))
                for r in conn.execute(
                    """select sm.space_id, s.kind, sm.joined_epoch
                       from space_member sm join space s using (space_id)
                       where sm.principal_id = %s""",
                    (viewer,),
                ).fetchall()
            }
            source_divs = {
                r["source_id"]: r["division_id"]
                for r in conn.execute("select source_id, division_id from event_source").fetchall()
            }
            clauses = ["true"]
            params: list[Any] = []
            if event_type:
                clauses.append("event_type = %s")
                params.append(event_type.strip().lower())
            if source_id:
                clauses.append("source_id = %s")
                params.append(source_id.strip().lower())
            params.append(cap * 4)
            rows = conn.execute(
                f"select * from bus_event where {' and '.join(clauses)} order by received_at desc limit %s",
                tuple(params),
            ).fetchall()
            out: list[dict] = []
            for r in rows:
                if r["space_id"]:
                    mem = my_memberships.get(r["space_id"])
                    if not mem:
                        continue
                    sp_kind, joined_ep = mem
                    # Enforce private-room joined_epoch floor (H4).
                    if sp_kind == "private" and (r.get("epoch") is None or int(r["epoch"]) < joined_ep):
                        continue
                    if not label_set_readable(r["label_ids"], mine):
                        continue
                else:
                    # Space-less events (H3):
                    if r.get("principal_id"):
                        if r["principal_id"] != viewer:
                            continue
                    else:
                        if r["source_id"] not in source_divs:
                            # Missing/deleted source fails closed (or internal space-less only for platform/compliance).
                            if not (r["source_id"] == "internal" and is_plat_or_comp):
                                continue
                        else:
                            src_div = source_divs[r["source_id"]]
                            if src_div:
                                if not (is_plat_or_comp or src_div in my_admin_divs):
                                    continue
                            elif not is_plat_or_comp:
                                continue
                    if not label_set_readable(r["label_ids"], mine):
                        continue
                out.append(r)
                if len(out) >= cap:
                    break
            return out

    return router
