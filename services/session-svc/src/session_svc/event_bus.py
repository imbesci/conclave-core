"""Adaptable multi-source Event Bus, HMAC/bearer webhook ingress, and cron/event trigger dispatcher.

Design goals ("don't care where you connect from and what you want the connection to lead to"):
- Any external system (Outlook/Graph, DealCloud, DocuSign, Datasite VDR, RSS/news, Jira, Slack, custom HTTP)
  can register as a dynamic ``event_source`` with configurable header names, HMAC-SHA256 or bearer secret,
  and dot-path JSON payload mapping.
- Internal Conclave domain events (``file.uploaded``, ``artifact.created``, ``approval.decided``,
  ``message.posted``, ``data.changed``, ``document.added``, ``document.changed``) and external events are rows of
  the same ``domain_event`` stream, read through one projection (``as_bus_event``), so any workflow can react to
  internal OR external triggers uniformly.
- Security invariants:
  * External ``webhook`` sources NEVER allow ``auth_mode = 'none'``.
  * Secrets are AES-256-GCM encrypted in ``encrypted_secret`` (write-only, no WORM trigger).
  * Scope containment: a source with ``allowed_spaces`` or ``division_id`` cannot target spaces outside it
    (and missing/deleted sources fail closed).
  * Namespace separation: whatever comes from outside (a webhook, an agent's own event) is kind ``bus.external``
    with its sender's type in ``bus_event_type``; a database check keeps it from ever carrying an internal kind.
  * IFC containment: an event's ``label_ids`` must be readable by the target space's current epoch before firing,
    and private-room events carry ``epoch`` so late joiners never read pre-join events.
  * Anti-loop protection: ``chain_depth`` is capped at ``MAX_CHAIN_DEPTH = 3`` across both direct emissions
    and internal domain events, with self-trigger prevention.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import re
import time
from datetime import UTC, datetime
from typing import Any, Literal

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller, ServiceIdentity, new_id, require_caller_roles
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from . import events
from .compliance import expire_wall_crossings
from .config_common import workflow_for_task
from .epochs import epoch_info
from .helpers import _context_label_set, _task, task_has_untrusted_reads, tasks_with_untrusted_reads
from .jobs import periodic
from .permissions import can_any, permission_scopes, require_permission
from .secrets_crypto import (
    _mask_secret_hint,
    decrypt_event_source_secret,
    drop_secret,
    encrypt_event_source_secret,
    load_secret,
    store_secret,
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
MAX_LAUNCH_ATTEMPTS = 20  # with the waits below, about four hours
MAX_LAUNCH_DELAY_SECONDS = 900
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
# The only kinds of ``domain_event`` that the dispatcher reads and that ``GET /v1/bus-events`` lists: the seven above,
# a finished workflow, and what comes from outside. No trigger pattern, however wide, reaches any other kind.
_BUS_VISIBLE_KINDS = set(_BRIDGED_DOMAIN_KINDS.keys()) | {"workflow.completed", "bus.external"}
DISPATCHER = "workflow-dispatcher"


from .cron import next_cron_time
from .scheduler import ensure_scheduler_principal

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


# Where an event of the room names the run it came from: the table its ``ref_id`` is a row of, and that table's key.
_TASK_OF = {
    "message.posted": ("message", "message_id"),
    "artifact.created": ("artifact", "artifact_id"),
    "file.uploaded": ("artifact", "artifact_id"),
    "approval.decided": ("approval", "approval_id"),
}


def _domain_event_causation(conn, rows: list[dict]) -> dict[int, tuple[int, str, bool]]:
    """Propagate workflow chain_depth & untrusted taint from domain events produced by workflow tasks (M2).

    For each event of the room in ``rows``, by ``event_id``: the chain depth, what caused it and whether it is
    tainted. One query for each table the events point into, one for the workflow runs and one for what those runs
    read, however many events there are.
    """
    refs: dict[tuple[str, str], set[str]] = {}
    for row in rows:
        if row["kind"] in _TASK_OF and row.get("ref_id"):
            refs.setdefault(_TASK_OF[row["kind"]], set()).add(row["ref_id"])
    task_of: dict[tuple[str, str], str] = {}
    for (table, key), ids in refs.items():
        for r in conn.execute(f"select {key} as id, task_id from {table} where {key} = any(%s)", (sorted(ids),)).fetchall():
            if r["task_id"]:
                task_of[(table, r["id"])] = r["task_id"]
    runs: dict[str, dict] = {}
    if task_of:
        runs = {
            r["task_id"]: r
            for r in conn.execute(
                """select distinct on (task_id) task_id, workflow_id, chain_depth, untrusted_trigger
                   from workflow_run where task_id = any(%s) order by task_id, started_at, run_id""",
                (sorted(set(task_of.values())),),
            ).fetchall()
        }
    # A run that a trusted event started is tainted all the same once it has read anything from outside its memory.
    unsure = sorted(task_id for task_id, r in runs.items() if not r["untrusted_trigger"])
    read_outside = tasks_with_untrusted_reads(conn, unsure, exempt_history=False)
    out: dict[int, tuple[int, str, bool]] = {}
    for row in rows:
        table = _TASK_OF.get(row["kind"], ("", ""))[0]
        task_id = task_of.get((table, row.get("ref_id") or ""))
        run = runs.get(task_id) if task_id else None
        if not task_id:
            out[row["event_id"]] = (0, "", False)
        elif not run:
            out[row["event_id"]] = (0, task_id, False)
        else:
            out[row["event_id"]] = (
                min(MAX_CHAIN_DEPTH + 1, int(run["chain_depth"] or 0) + 1),
                f"wf:{run['workflow_id']}:{task_id}",
                bool(run["untrusted_trigger"]) or task_id in read_outside,
            )
    return out


def _is_room_event(row: dict) -> bool:
    return row["source_id"] == "internal" and row["kind"] in _BRIDGED_DOMAIN_KINDS


def as_bus_events(conn, rows: list[dict]) -> list[dict]:
    """Read ``domain_event`` rows as the bus events that triggers, prompts and ``GET /v1/bus-events`` work with.

    What came from outside and a finished workflow were written with these fields, so they are read as they are. An
    event of the room has them worked out here, as the job that used to copy such events did: its type, who did it
    (so that a person's own workflow only fires on what they did themselves), and whether it comes from a workflow's
    run, with that run's chain depth and taint. The taint is read now, not when the event was written: ``read_log``
    only grows, so a run can only turn out less trusted later, never more.

    The rows are looked up together: six queries at most, whether there is one row or a page of them.
    """
    room = [row for row in rows if _is_room_event(row)]
    causation = _domain_event_causation(conn, room) if room else {}
    actors = sorted({
        row["actor"] for row in room
        if row.get("actor") and row["actor"] != "system" and not str(row["actor"]).startswith("agent:")
    })  # fmt: skip
    people: set[str] = set()
    if actors:
        people = {
            r["principal_id"]
            for r in conn.execute("select principal_id from principal where principal_id = any(%s)", (actors,)).fetchall()
        }
    events: list[dict] = []
    for row in rows:
        out = {
            "bus_event_id": row.get("bus_event_id") or f"dom:{row['event_id']}",
            "source_id": row["source_id"],
            "space_id": row.get("space_id"),
            "epoch": row.get("epoch"),
            "label_ids": list(row.get("label_ids") or []),
            "received_at": row["created_at"],
            "dispatched": bool(row.get("dispatched", True)),
        }
        if _is_room_event(row):
            chain_depth, causation_id, tainted = causation[row["event_id"]]
            events.append({
                **out,
                "event_type": _BRIDGED_DOMAIN_KINDS[row["kind"]],
                "subject_ref": str(row["ref_id"] or "")[:200],
                "principal_id": row["actor"] if row.get("actor") in people else None,
                "payload": {
                    "ref_id": row["ref_id"],
                    "actor": row["actor"],
                    "epoch": row["epoch"],
                    **(row["payload"] if isinstance(row["payload"], dict) else {}),
                },
                "trust_level": "external_untrusted" if tainted else "internal_verified",
                "idempotency_key": f"dom:{row['event_id']}",
                "causation_id": causation_id,
                "chain_depth": chain_depth,
                "occurred_at": row["created_at"],
            })  # fmt: skip
        else:
            events.append({
                **out,
                "event_type": row["bus_event_type"] or row["kind"],
                "subject_ref": row["subject_ref"],
                "principal_id": row.get("principal_id"),
                "payload": row["payload"] if isinstance(row["payload"], dict) else {},
                "trust_level": row["trust_level"],
                "idempotency_key": row["idempotency_key"],
                "causation_id": row["causation_id"],
                "chain_depth": int(row.get("chain_depth") or 0),
                "occurred_at": row["occurred_at"],
            })  # fmt: skip
    return events


def as_bus_event(conn, row: dict) -> dict:
    """One ``domain_event`` row as a bus event (see ``as_bus_events``)."""
    return as_bus_events(conn, [row])[0]


# Rows for ``as_bus_events`` when they are not handed out by ``events.consume``. An event is dispatched once the
# dispatcher has read past it and has nothing recorded against it: it is neither waiting to be tried again
# (``retry``) nor given up on after its last attempt (``failed``). An attempt that succeeds removes that record.
_BUS_ROWS = """
    select e.*, coalesce(
             (e.txid, e.event_id) <= (c.last_txid, c.last_event)
             and not exists (select 1 from domain_event_failure f
                             where f.consumer = c.consumer and f.event_id = e.event_id
                               and f.status in ('retry', 'failed')),
             false) as dispatched
    from domain_event e
    left join domain_event_cursor c on c.consumer = 'workflow-dispatcher'
"""


def bus_events_by_id(conn, bus_event_ids: list[str]) -> list[dict]:
    """The events a workflow run names in ``event_ids``, oldest first."""
    if not bus_event_ids:
        return []
    rows = conn.execute(f"{_BUS_ROWS} where e.bus_event_id = any(%s) order by e.created_at, e.event_id", (bus_event_ids,))
    return sorted(as_bus_events(conn, rows.fetchall()), key=lambda ev: ev["occurred_at"])


def _name_event(conn, row: dict, ev: dict) -> str:
    """The id a run names this event by. An event of the room gets one the first time a trigger matches it, and from
    then on it is kept (``events.prune``)."""
    if not row.get("bus_event_id"):
        row["bus_event_id"] = conn.execute(
            "update domain_event set bus_event_id = coalesce(bus_event_id, %s) where event_id = %s returning bus_event_id",
            (new_id("bev"), row["event_id"]),
        ).fetchone()["bus_event_id"]
    ev["bus_event_id"] = row["bus_event_id"]
    return row["bus_event_id"]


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
    conn, wf: dict, *, trigger_id: str | None, trigger_kind: str, event_ids: list[str], reason: str,
    status: str = "skipped"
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
           values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, now())""",
        (
            new_id("wfr"),
            wf["workflow_id"],
            int(wf.get("version") or 1),
            trigger_id,
            trigger_kind,
            space_id,
            requested_by,
            event_ids,
            status,
            reason[:300],
        ),
    )


def _record_failed_run(conn, wf: dict, *, trigger_id: str, trigger_kind: str, event_ids: list[str], reason: str) -> None:
    """Show in the workflow's history that a trigger fired and nothing could be started."""
    try:
        with conn.transaction():
            if not wf.get("owner_principal_id"):  # the room's service account may not be there before its first run
                space = conn.execute("select * from space where space_id = %s", (wf["space_id"],)).fetchone()
                if space:
                    ensure_scheduler_principal(conn, space["space_id"], space.get("division_id"), space.get("barriers"))
            _record_skipped_run(
                conn, wf, trigger_id=trigger_id, trigger_kind=trigger_kind, event_ids=event_ids, reason=reason, status="failed"
            )
    except Exception:
        log.exception("could not record the failed launch of workflow %s", wf["workflow_id"])


def _launch(conn, workflow_id: str, *, trigger_id: str, trigger_kind: str, event_ids: list[str], chain_depth: int,
            untrusted: bool, attempts: int = 0) -> bool:
    """Queue the run a trigger asks for. What cannot work (the room is archived, the owner left it) is shown as a failed
    run. After any other error the trigger's batch tries again later, so nothing that fired is lost."""
    from contextlib import nullcontext

    from conclave_db import set_tx_trace_context
    from conclave_telemetry import current_trace_headers, current_trace_id, with_extracted_context

    from .workflows_api import launch_workflow_run

    wf = conn.execute("select * from workflow_agent where workflow_id = %s and enabled = true", (workflow_id,)).fetchone()
    if not wf:
        return False
    from .features import is_feature_enabled

    wf_actor = wf.get("owner_id") or wf.get("created_by") or "system"
    if not is_feature_enabled(conn, "workflows", wf_actor, space_id=wf.get("space_id")):
        _record_skipped_run(
            conn,
            wf,
            trigger_id=trigger_id,
            trigger_kind=trigger_kind,
            event_ids=event_ids,
            reason="Autonomous workflows are disabled by feature flag policy",
        )
        return False
    parent_row = (
        conn.execute(
            """select trace_id, traceparent from domain_event
               where bus_event_id = any(%s) and traceparent is not null
               order by event_id desc limit 1""",
            (event_ids,),
        ).fetchone()
        if event_ids
        else None
    )
    parent_carrier = {"traceparent": parent_row["traceparent"]} if parent_row and parent_row.get("traceparent") else None
    try:
        with (
            with_extracted_context(parent_carrier) if parent_carrier else nullcontext(),
            conn.transaction(),
        ):
            if parent_row:
                set_tx_trace_context(
                    conn,
                    trace_id=parent_row.get("trace_id"),
                    traceparent=parent_row.get("traceparent"),
                )
            launch_workflow_run(
                conn,
                wf,
                trigger_id=trigger_id,
                trigger_kind=trigger_kind,
                event_ids=event_ids,
                chain_depth=chain_depth,
                untrusted=untrusted,
            )
        return True
    except HTTPException as exc:
        if exc.status_code < 500 and exc.status_code != 429:
            log.warning("workflow %s can't run: %s", workflow_id, exc.detail)
            with with_extracted_context(parent_carrier) if parent_carrier else nullcontext():
                if parent_row:
                    set_tx_trace_context(
                        conn,
                        trace_id=parent_row.get("trace_id"),
                        traceparent=parent_row.get("traceparent"),
                    )
                _record_failed_run(
                    conn, wf, trigger_id=trigger_id, trigger_kind=trigger_kind, event_ids=event_ids, reason=str(exc.detail)
                )
            return False
        error: Exception = exc
    except Exception as exc:  # noqa: BLE001  logged and tried again below
        error = exc
    finally:
        if parent_row:
            outer_tid = current_trace_id()
            outer_hdrs = current_trace_headers() if outer_tid else {}
            set_tx_trace_context(
                conn,
                trace_id=outer_tid or "",
                traceparent=outer_hdrs.get("traceparent", ""),
            )
    if attempts + 1 >= MAX_LAUNCH_ATTEMPTS:
        log.error("giving up on launching workflow %s for trigger %s", workflow_id, trigger_id, exc_info=error)
        _record_failed_run(
            conn, wf, trigger_id=trigger_id, trigger_kind=trigger_kind, event_ids=event_ids, reason="it could not be started"
        )
        return False
    log.warning("could not launch workflow %s for trigger %s; it is tried again", workflow_id, trigger_id, exc_info=error)
    delay = min(MAX_LAUNCH_DELAY_SECONDS, 15 * 2 ** min(attempts, 10))
    _enqueue_batch(conn, trigger_id, event_ids, chain_depth, untrusted, delay, attempts=attempts + 1)
    return False


def _enqueue_batch(conn, trigger_id: str, event_ids: list[str], chain_depth: int, untrusted: bool, delay_secs: int, *,
                   attempts: int = 0) -> None:
    """Add events to the trigger's waiting batch, or start one. The batch is the trigger's own `batch_*` columns, and
    one is waiting while `batch_due_at` is set. A batch that is already waiting keeps its time."""
    conn.execute(
        """
        update workflow_trigger
          set batch_event_ids = case when batch_due_at is null then %(ids)s::text[] else (
                select coalesce(array_agg(distinct x), '{}') from unnest(batch_event_ids || %(ids)s::text[]) as x
              ) end,
              batch_max_chain_depth = case when batch_due_at is null then %(depth)s
                                           else greatest(batch_max_chain_depth, %(depth)s) end,
              batch_untrusted = case when batch_due_at is null then %(untrusted)s else batch_untrusted or %(untrusted)s end,
              batch_attempts = case when batch_due_at is null then %(attempts)s else greatest(batch_attempts, %(attempts)s) end,
              batch_due_at = coalesce(batch_due_at, now() + make_interval(secs => %(delay)s)),
              batch_updated_at = now()
        where trigger_id = %(trigger)s
        """,
        {"trigger": trigger_id, "ids": event_ids, "depth": chain_depth, "untrusted": untrusted, "attempts": attempts,
         "delay": delay_secs},
    )


# No batch is waiting on a trigger with these.
CLEAR_BATCH = """batch_event_ids = '{}', batch_max_chain_depth = 0, batch_untrusted = false, batch_attempts = 0,
                 batch_due_at = null, batch_updated_at = null"""


def _dispatch_events(conn) -> int:
    """Match what is new in the stream against the enabled event triggers. Each event is tried on its own: one that
    fails is tried again later (``events.consume``) and holds up none of the others."""
    launched = 0
    triggers: list[dict] | None = None

    def _one(c, row: dict) -> None:
        nonlocal launched, triggers
        if row["kind"] not in _BUS_VISIBLE_KINDS:
            return
        ev = as_bus_event(c, row)
        chain_depth = int(ev.get("chain_depth") or 0)
        if chain_depth > MAX_CHAIN_DEPTH:
            log.warning("event %s (%s) exceeded max chain depth; skipping", row["event_id"], ev["event_type"])
            return
        if triggers is None:
            triggers = c.execute(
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
        is_untrusted = ev.get("trust_level") != "internal_verified"
        for trig in triggers:
            if not _can_trigger_fire_for_event(c, trig, trig, ev):
                continue
            event_ids = [_name_event(c, row, ev)]
            debounce = int(trig.get("debounce_seconds") or 0)
            if debounce > 0:
                _enqueue_batch(c, trig["trigger_id"], event_ids, chain_depth, is_untrusted, debounce)
                continue
            skip_reason = _check_trigger_limits(c, trig, trig["workflow_id"])
            if skip_reason == "coalesce_active":
                # Re-batch instead of silently dropping while an active run finishes (M10).
                _enqueue_batch(c, trig["trigger_id"], event_ids, chain_depth, is_untrusted, 15)
                continue
            if skip_reason:
                wf_row = c.execute("select * from workflow_agent where workflow_id = %s", (trig["workflow_id"],)).fetchone()
                if wf_row:
                    _record_skipped_run(
                        c, wf_row, trigger_id=trig["trigger_id"], trigger_kind="event", event_ids=event_ids, reason=skip_reason
                    )
                continue
            launched += _launch(
                c,
                trig["workflow_id"],
                trigger_id=trig["trigger_id"],
                trigger_kind="event",
                event_ids=event_ids,
                chain_depth=chain_depth,
                untrusted=is_untrusted,
            )

    events.consume(conn, DISPATCHER, _one, kinds=_BUS_VISIBLE_KINDS, include_external=True, limit=50)
    return launched


def dispatch_event_bus(conn) -> int:
    """Match event triggers, flush due debounce batches, and fire due cron triggers."""
    # 1. Match new events against enabled event triggers.
    launched = _dispatch_events(conn)

    # 2. Flush due batches: debounced events, and launches that are tried again.
    batches = conn.execute(
        """
        select t.trigger_id, t.workflow_id, t.kind, t.max_runs_per_hour, t.concurrency_mode,
               t.batch_event_ids as event_ids, t.batch_max_chain_depth as max_chain_depth,
               t.batch_untrusted as untrusted, t.batch_attempts as attempts
        from workflow_trigger t
        where t.batch_due_at <= now()
        order by t.batch_due_at
        limit 25
        for update of t skip locked
        """
    ).fetchall()
    for batch in batches:
        skip_reason = _check_trigger_limits(conn, batch, batch["workflow_id"])
        if skip_reason == "coalesce_active":
            # Defer batch cleanly until active run finishes rather than dropping events (M10).
            conn.execute(
                """update workflow_trigger set batch_due_at = now() + interval '15 seconds', batch_updated_at = now()
                   where trigger_id = %s""",
                (batch["trigger_id"],),
            )
            continue
        conn.execute(f"update workflow_trigger set {CLEAR_BATCH} where trigger_id = %s", (batch["trigger_id"],))
        if skip_reason:
            wf_row = conn.execute(
                "select * from workflow_agent where workflow_id = %s", (batch["workflow_id"],)
            ).fetchone()
            if wf_row:
                _record_skipped_run(
                    conn,
                    wf_row,
                    trigger_id=batch["trigger_id"],
                    trigger_kind=batch["kind"],
                    event_ids=list(batch["event_ids"] or []),
                    reason=skip_reason,
                )
            continue
        launched += _launch(
            conn,
            batch["workflow_id"],
            trigger_id=batch["trigger_id"],
            trigger_kind=batch["kind"],
            event_ids=list(batch["event_ids"] or []),
            chain_depth=int(batch["max_chain_depth"] or 0),
            untrusted=bool(batch["untrusted"]),
            attempts=int(batch["attempts"]),
        )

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
        launched += _launch(
            conn,
            ct["workflow_id"],
            trigger_id=ct["trigger_id"],
            trigger_kind="cron",
            event_ids=[],
            chain_depth=0,
            untrusted=False,
        )

    return launched


def _pass_over_events(conn) -> None:
    """Workflows are switched off: read past what happened, and forget what was waiting to be tried again or to run as
    a batch, so that none of it fires once they are switched on again."""
    for _ in range(20):
        if len(events.drain(conn, DISPATCHER, kinds=_BUS_VISIBLE_KINDS, include_external=True, limit=500)) < 500:
            break
    conn.execute("delete from domain_event_failure where consumer = %s", (DISPATCHER,))
    conn.execute(f"update workflow_trigger set {CLEAR_BATCH} where batch_due_at is not null")


def _pass_over_due_crons(conn) -> None:
    due = conn.execute(
        """select trigger_id, cron_expr, timezone from workflow_trigger
           where kind = 'cron' and enabled and cron_expr is not null and next_run_at <= now()
           order by next_run_at limit 100 for update skip locked"""
    ).fetchall()
    for t in due:
        conn.execute(
            "update workflow_trigger set next_run_at = %s, updated_at = now() where trigger_id = %s",
            (next_cron_time(t["cron_expr"], t["timezone"] or "America/New_York", after=datetime.now(UTC), raise_if_none=False),
             t["trigger_id"]),
        )


@periodic("event-bus-dispatch", seconds=2)
def _periodic_dispatch_event_bus(conn) -> int:
    from .features import is_firm_feature_enabled

    if not is_firm_feature_enabled(conn, "workflows"):
        # What comes due while workflows are switched off is passed over, not saved up for when they are back on.
        _pass_over_due_crons(conn)
        _pass_over_events(conn)
        return 0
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
    require_permission(conn, actor, "automations.manage", division_id=division_id)


def build_event_bus_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.get("/v1/event-sources")
    def list_event_sources(viewer: str, _=EdgeOrCoreCaller) -> list[dict]:
        with db.tx() as conn:
            require_active_principal(conn, viewer)
            rows = conn.execute(
                """
                select e.*, (s.secret_id is not null) as has_secret, coalesce(s.key_hint, '') as secret_hint
                from event_source e
                left join encrypted_secret s on s.scope_kind = 'event_source' and s.event_source_id = e.source_id
                order by e.display_name, e.source_id
                """
            ).fetchall()
            if can_any(conn, viewer, "automations.manage", "audit.view"):
                return rows
            my_admin_divs = permission_scopes(conn, viewer, "automations.manage")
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
                select e.*, (s.secret_id is not null) as has_secret, coalesce(s.key_hint, '') as secret_hint
                from event_source e
                left join encrypted_secret s on s.scope_kind = 'event_source' and s.event_source_id = e.source_id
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
            row = store_secret(
                conn, "event_source", event_source_id=source_id, ciphertext=ct, nonce=nonce, key_hint=hint, updated_by=body.actor
            )
            conn.execute(
                """
                insert into audit_event (stream, record_id, op, record)
                values ('event_source_secret', %s, 'upsert', %s)
                """,
                (source_id, json.dumps({"source_id": source_id, "key_hint": hint, "actor": body.actor})),
            )
        return {"source_id": source_id, "has_secret": True, "secret_hint": row["key_hint"], "updated_at": row["updated_at"]}

    @router.delete("/v1/event-sources/{source_id}/secret")
    def delete_event_source_secret(source_id: str, actor: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            src = conn.execute("select * from event_source where source_id = %s", (source_id,)).fetchone()
            if not src:
                raise HTTPException(404, "unknown event source")
            _require_event_source_admin(conn, actor, src.get("division_id"))
            drop_secret(conn, "event_source", event_source_id=source_id)
        return {"source_id": source_id, "has_secret": False, "secret_hint": ""}

    @router.post("/v1/events/ingest/{source_id}")
    async def ingest_webhook_event(source_id: str, request: Request, caller=EdgeOrCoreCaller) -> dict:
        """Source-agnostic authenticated webhook receiver: uniform 401 on auth failure, signed-body dedup, namespace isolation."""
        import asyncio

        raw_body = await request.body()
        if len(raw_body) > MAX_WEBHOOK_BYTES:
            raise HTTPException(413, "webhook payload exceeds 256 KB limit")
        headers = dict(request.headers)
        via_edge = getattr(caller, "name", "") in ("edge", "conclave-edge-api")

        def _process_ingest() -> dict:
            with db.tx() as conn:
                src = conn.execute("select * from event_source where source_id = %s", (source_id,)).fetchone()
                if not src or not src.get("enabled") or src["kind"] != "webhook":
                    # Uniform 401 prevents unauthenticated enumeration of configured source IDs (L2).
                    raise HTTPException(401, "invalid webhook credentials")
                sec_row = load_secret(conn, "event_source", event_source_id=source_id)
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

                inserted = conn.execute(
                    """
                    insert into domain_event (
                      kind, bus_event_id, source_id, bus_event_type, subject_ref, space_id, epoch, principal_id,
                      label_ids, payload, trust_level, idempotency_key, chain_depth
                    )
                    values ('bus.external', %s, %s, %s, %s, %s, %s, %s, '{}', %s::jsonb, 'external_untrusted', %s, 0)
                    on conflict (source_id, coalesce(space_id, ''), idempotency_key) where idempotency_key <> '' do nothing
                    returning bus_event_id, bus_event_type as event_type, created_at as received_at
                    """,
                    (new_id("bev"), source_id, event_type, subject_ref, space_id, sp_epoch, principal_id,
                     json.dumps(body_json, default=str), idemp),
                ).fetchone()  # fmt: skip
                if not inserted:
                    return {"accepted": True, "duplicate": True, "source_id": source_id, "event_type": event_type}
            return {
                "accepted": True,
                "duplicate": False,
                "bus_event_id": inserted["bus_event_id"],
                "source_id": source_id,
                "event_type": inserted["event_type"],
            }

        return await asyncio.to_thread(_process_ingest)

    @router.post("/v1/bus-events/emit")
    def emit_bus_event(body: BusEventEmitIn, caller: ServiceIdentity = _EMIT_CALLER) -> dict:
        """Emit a bus event from a running agent task (enforces chain_depth, namespace, and IFC taint).

        Always for a task, and always as source ``agent``: there is no way to write an event of the platform's own
        through here."""
        if caller.name in ("edge", "conclave-edge-api", "data", "sandbox", "conclave-sandbox-mcp"):
            raise HTTPException(403, f"service {caller.name!r} is not authorized to emit bus events")
        et = body.event_type.strip().lower()
        if not _EVENT_TYPE_RE.fullmatch(et):
            raise HTTPException(400, "event_type must be 2-96 lowercase letters, digits, '.', '-' or '_'")
        raw_payload = json.dumps(body.payload or {}, default=str)
        if len(raw_payload) > 32_000:
            raise HTTPException(400, "event payload exceeds 32 KB limit")
        if not body.task_id:
            raise HTTPException(400, "task_id is required: a bus event is emitted for a running task")
        if et.startswith(_RESERVED_INTERNAL_PREFIXES):
            raise HTTPException(400, f"event_type {et!r} uses a reserved internal prefix")
        with db.tx() as conn:
            chain_depth = 0
            principal_id: str | None = None
            task = _task(conn, body.task_id)
            if task["status"] != "running":
                raise HTTPException(409, f"task is {task['status']}")
            space = conn.execute("select * from space where space_id = %s", (task["space_id"],)).fetchone()
            if not space:
                raise HTTPException(404, "unknown space")
            from .config_common import check_tool_policy_allowed

            blocked = check_tool_policy_allowed(conn, task, space, "events.emit", check_scope=False)
            if blocked:
                raise HTTPException(403, blocked)
            causation_id = task["task_id"]
            label_ids = _context_label_set(conn, task)
            tainted = task_has_untrusted_reads(conn, task["root_task_id"], exempt_history=False)
            p = conn.execute("select is_service from principal where principal_id = %s", (task["requested_by"],)).fetchone()
            wf = workflow_for_task(conn, task)
            if wf:
                causation_id = f"wf:{wf['workflow_id']}:{task['task_id']}"
                chain_depth = int(wf.get("chain_depth") or 0) + 1
                if chain_depth > MAX_CHAIN_DEPTH:
                    raise HTTPException(409, f"workflow event chain depth limit ({MAX_CHAIN_DEPTH}) exceeded")
            # Only clean service-workflow tasks emit internal_verified events; member-run tasks are external_untrusted (H1).
            is_clean_service_wf = bool(
                p and p.get("is_service") and wf and not wf.get("untrusted_trigger") and not tainted
            )
            trust_level = "internal_verified" if is_clean_service_wf else "external_untrusted"
            if p and not p.get("is_service"):
                principal_id = task["requested_by"]

            row = conn.execute(
                """
                insert into domain_event (
                  kind, bus_event_id, source_id, bus_event_type, subject_ref, space_id, epoch, principal_id,
                  label_ids, payload, trust_level, idempotency_key, causation_id, chain_depth
                )
                values ('bus.external', %s, 'agent', %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s)
                on conflict (source_id, coalesce(space_id, ''), idempotency_key) where idempotency_key <> '' do nothing
                returning bus_event_id, bus_event_type as event_type, chain_depth, created_at as received_at
                """,
                (
                    new_id("bev"),
                    et,
                    body.subject_ref[:200],
                    task["space_id"],
                    int(task["epoch"]),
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
            is_plat_or_comp = can_any(conn, viewer, "automations.manage", "audit.view")
            my_admin_divs = permission_scopes(conn, viewer, "automations.manage")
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
            clauses = ["e.kind = any(%s)"]
            params: list[Any] = [sorted(_BUS_VISIBLE_KINDS)]
            if event_type:
                # The type its sender gave an event from outside, or the kinds of our own that are shown under this name.
                et = event_type.strip().lower()
                own = [k for k, shown in _BRIDGED_DOMAIN_KINDS.items() if shown == et]
                clauses.append("((e.kind = 'bus.external' and e.bus_event_type = %s) or e.kind = any(%s))")
                params += [et, own + (["workflow.completed"] if et == "workflow.completed" else [])]
            if source_id:
                clauses.append("e.source_id = %s")
                params.append(source_id.strip().lower())
            params.append(cap * 4)
            rows = conn.execute(
                f"{_BUS_ROWS} where {' and '.join(clauses)} order by e.created_at desc, e.event_id desc limit %s",
                tuple(params),
            ).fetchall()
            # The checks that need nothing worked out come first, so that only what may be shown is projected, and all
            # of that together.
            shown: list[dict] = []
            for row in rows:
                if not label_set_readable(row["label_ids"], mine):
                    continue
                if row["space_id"]:
                    mem = my_memberships.get(row["space_id"])
                    if not mem:
                        continue
                    sp_kind, joined_ep = mem
                    # Enforce private-room joined_epoch floor (H4).
                    if sp_kind == "private" and (row.get("epoch") is None or int(row["epoch"]) < joined_ep):
                        continue
                shown.append(row)
            out: list[dict] = []
            for r in as_bus_events(conn, shown):
                if not r["space_id"]:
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
                out.append(r)
                if len(out) >= cap:
                    break
            return out

    return router
