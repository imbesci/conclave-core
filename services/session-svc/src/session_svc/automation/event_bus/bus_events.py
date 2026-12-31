from __future__ import annotations

from session_svc.automation.event_bus.matching import _BRIDGED_DOMAIN_KINDS, MAX_CHAIN_DEPTH
from session_svc.spaces.membership.untrusted_reads import tasks_with_untrusted_reads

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
        for r in conn.execute(
            f"select {key} as id, task_id from {table} where {key} = any(%s)", (sorted(ids),)
        ).fetchall():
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
    actors = sorted(
        {
            row["actor"]
            for row in room
            if row.get("actor") and row["actor"] != "system" and not str(row["actor"]).startswith("agent:")
        }
    )
    people: set[str] = set()
    if actors:
        people = {
            r["principal_id"]
            for r in conn.execute(
                "select principal_id from principal where principal_id = any(%s)", (actors,)
            ).fetchall()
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
            events.append(
                {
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
                }
            )
        else:
            events.append(
                {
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
                }
            )
    return events


def as_bus_event(conn, row: dict) -> dict:
    """One ``domain_event`` row as a bus event (see ``as_bus_events``)."""
    return as_bus_events(conn, [row])[0]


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
    rows = conn.execute(
        f"{_BUS_ROWS} where e.bus_event_id = any(%s) order by e.created_at, e.event_id", (bus_event_ids,)
    )
    return sorted(as_bus_events(conn, rows.fetchall()), key=lambda ev: ev["occurred_at"])
