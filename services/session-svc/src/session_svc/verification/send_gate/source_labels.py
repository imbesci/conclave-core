from __future__ import annotations

from conclave_labels import label_set_readable
from conclave_policy import flow_allowed

from session_svc.claims.model import PASSING
from session_svc.spaces.epochs import epoch_info


def _cited_source_labels(conn, check: dict) -> set[int]:
    """Return every read_log label_id cited by any passing claim in ``check``."""
    rows = conn.execute(
        """select evidence, calculations from content_claim
           where check_id = %s and verdict = any(%s)""",
        (check["check_id"], list(PASSING)),
    ).fetchall()
    refs: list[dict] = []
    for r in rows:
        for ev in r["evidence"] or []:
            if isinstance(ev, dict):
                refs.append(ev)
        for calc in r["calculations"] or []:
            if isinstance(calc, dict):
                for inp in calc.get("inputs") or []:
                    if isinstance(inp, dict) and isinstance(inp.get("evidence"), dict):
                        refs.append(inp["evidence"])
    if not refs:
        return set()
    task_ids = [t for t in (check.get("root_task_id"), check.get("agent_task_id")) if t]
    for ev in refs:
        if ev.get("task_id") and ev["task_id"] not in task_ids:
            task_ids.append(ev["task_id"])
    if not task_ids:
        return set()
    cited_labels: set[int] = set()
    for ev in refs:
        srv, obj, art = str(ev.get("server") or ""), str(ev.get("object_ref") or ""), ev.get("artifact_id")
        if not srv or not (obj or art):
            continue
        found = conn.execute(
            """select distinct label_id from read_log
               where (root_task_id = any(%s) or task_id = any(%s)) and server = %s
                 and (object_ref = %s or (%s::text is not null and evidence->>'artifact_id' = %s))""",
            (task_ids, task_ids, srv, obj, art, art),
        ).fetchall()
        cited_labels.update(int(x["label_id"]) for x in found)
    return cited_labels


def _claims_rest_on_unreadable_sources(conn, check: dict, recipients: list[str]) -> bool:
    """True if any passing claim in ``check`` cites a source whose read_log label is unreadable by ``recipients``."""
    cited_labels = _cited_source_labels(conn, check)
    return bool(cited_labels) and not flow_allowed(conn, cited_labels, recipients)


def _space_permitted_labels(conn, space_id: str) -> set[int] | None:
    target = conn.execute(
        "select space_id, current_epoch from space where space_id = %s", (space_id,)
    ).fetchone()
    if not target:
        return None
    info = epoch_info(conn, target["space_id"], target["current_epoch"])
    return set(info["permitted_label_ids"]) if info else set()


def _check_used_labels(conn, check: dict) -> set[int]:
    return _cited_source_labels(conn, check) | set(check.get("label_ids") or ())


def _claims_rest_on_unreadable_sources_for_space(conn, check: dict, target_space_id: str) -> bool:
    """True if ``check`` (or its passing claims' sources) rests on labels unreadable by ``target_space_id``'s current epoch."""
    permitted = _space_permitted_labels(conn, target_space_id)
    if permitted is None:
        return True
    used_labels = _check_used_labels(conn, check)
    return bool(used_labels) and not label_set_readable(used_labels, permitted)
