from __future__ import annotations

import logging
from collections.abc import Callable, Iterable
from typing import Any

from conclave_labels import label_set_readable

from session_svc.claims.evidence.sources import run_sources
from session_svc.claims.model import PASSING
from session_svc.claims.ready_source.candidates import is_primary
from session_svc.claims.rechecking.verdict import recheck
from session_svc.claims.splitting import split_claims
from session_svc.claims.vocabulary import Finding
from session_svc.spaces.epochs import epoch_info
from session_svc.tasks.launches.outcomes import Outcome, on_result
from session_svc.tasks.launches.queueing import cancel_runs
from session_svc.verification.checks.prompting import _columns, _locator, _utf16
from session_svc.verification.checks.recipients import _recipient_permitted_labels
from session_svc.verification.checks.settings import _BATCH_FAILED_NOTE, _TOO_LONG, PURPOSE

log = logging.getLogger("conclave.verification")

_CONTENT: dict[str, Callable[[Any, str], tuple[str, str, list[str]] | None]] = {}


def _leave_unchecked(conn, check_id: str, only: Iterable[int] | None = None) -> None:
    """Say of claims that still wait that their batch stopped: of these, or of all."""
    conn.execute(
        """update content_claim set verdict = %s, method = %s, evidence = %s, calculations = %s, note = %s
           where check_id = %s and method is null and (%s::int[] is null or n = any(%s::int[]))""",
        (
            *_columns(Finding("unchecked", "agent", note=_BATCH_FAILED_NOTE)),
            check_id,
            *([None if only is None else sorted(only)] * 2),
        ),
    )


def _claims_waiting(conn, check_id: str) -> bool:
    return bool(
        conn.execute(
            "select 1 from content_claim where check_id = %s and method is null limit 1", (check_id,)
        ).fetchone()
    )


def _give_up(conn, check_id: str, why: str = _TOO_LONG) -> None:
    """End a check that won't get its last answers: with what the other batches found, or as failed if none did."""
    answered = conn.execute(
        "select 1 from content_claim where check_id = %s and method = 'agent' and note <> %s limit 1",
        (check_id, _BATCH_FAILED_NOTE),
    ).fetchone()
    if answered:
        _leave_unchecked(conn, check_id)
        _finish(conn, check_id)
    else:
        _fail(conn, check_id, why)


def _fail(conn, check_id: str, why: str) -> None:
    conn.execute(
        "update content_check set status = 'failed', error = %s, finished_at = now() where check_id = %s",
        (why, check_id),
    )


def _include_fenced(check: dict) -> bool:
    return check["subject_kind"] in ("approval", "release") or bool(check.get("required"))


@on_result(PURPOSE)
def _agent_done(conn, o: Outcome) -> None:
    check = conn.execute(
        "select * from content_check where check_id = %s for update", (o.purpose_ref,)
    ).fetchone()
    if not check or not check["current"] or check["status"] != "checking":
        return

    launch_row = None
    if o.launch_id:
        launch_row = conn.execute(
            "select launch_id, spec from agent_launch where launch_id = %s", (o.launch_id,)
        ).fetchone()
    elif o.task_id:
        launch_row = conn.execute(
            "select launch_id, spec from agent_launch where task_id = %s order by created_at desc limit 1",
            (o.task_id,),
        ).fetchone()
    spec = launch_row["spec"] if launch_row and isinstance(launch_row["spec"], dict) else {}
    raw_owned = spec.get("claim_ns")
    owned_ns: set[int] | None = (
        {int(x) for x in raw_owned if isinstance(x, int)}
        if isinstance(raw_owned, list) and raw_owned
        else None
    )
    batch_count = int(spec.get("batch_count") or 1)

    if o.status != "done":
        log.warning("checker run for %s ended %s: %s", check["check_id"], o.status, o.error)
        if owned_ns and batch_count > 1:
            _leave_unchecked(conn, check["check_id"], owned_ns)
            if not _claims_waiting(conn, check["check_id"]):
                _give_up(conn, check["check_id"], "The check stopped before it finished. Try again.")
            return
        cancel_runs(conn, purpose_ref=check["check_id"])
        _fail(conn, check["check_id"], "The check stopped before it finished. Try again.")
        return

    content = _CONTENT[check["subject_kind"]](conn, check["subject_id"])
    if content is None or content[1] != check["content_sha256"]:
        cancel_runs(conn, purpose_ref=check["check_id"])
        _fail(conn, check["check_id"], "This was changed while it was being checked. Check it again.")
        return
    seen = epoch_info(conn, check["space_id"], o.epoch) if o.epoch is not None else None
    if not seen or not label_set_readable(check["label_ids"], set(seen["permitted_label_ids"])):
        cancel_runs(conn, purpose_ref=check["check_id"])
        _fail(conn, check["check_id"], "Access to this room changed during the check. Try again.")
        return
    mine = run_sources(conn, o.task_id) if o.task_id else []
    earlier = run_sources(conn, check["root_task_id"]) if check["root_task_id"] else []
    rec_perm = _recipient_permitted_labels(conn, check)
    usable_earlier = [s for s in earlier if rec_perm is None or s.label_id in rec_perm]
    usable_mine = [s for s in mine if rec_perm is None or s.label_id in rec_perm]
    text, _, _ = content
    ids = {
        i
        for s in usable_earlier
        if is_primary(s)
        for i in (s.object_ref, s.artifact_id, s.doc.split(":", 1)[-1])
        if i
    }
    claims = {
        (_utf16(text, c.start), _utf16(text, c.end)): c
        for c in split_claims(text, ids, include_fenced=_include_fenced(check))
    }
    locate = _locator([*usable_mine, *usable_earlier])
    answers = {
        a["n"]: a for a in reversed(o.result.get("claims") or []) if owned_ns is None or a["n"] in owned_ns
    }
    waiting = conn.execute(
        "select n, start_at, end_at from content_claim where check_id = %s and method is null order by n",
        (check["check_id"],),
    ).fetchall()
    merged_labels = sorted({*check["label_ids"], *o.label_ids})

    target_rows = [row for row in waiting if owned_ns is None or row["n"] in owned_ns]
    for row in target_rows:
        said = answers.get(row["n"])
        claim = claims.get((row["start_at"], row["end_at"]))
        found = (
            recheck(claim, said, locate)
            if claim and said
            else Finding("unchecked", "agent", note="The checker gave no answer for this.")
        )
        conn.execute(
            """update content_claim set verdict = %s, method = %s, evidence = %s, calculations = %s, note = %s
               where check_id = %s and n = %s""",
            (*_columns(found), check["check_id"], row["n"]),
        )
    still_waiting = conn.execute(
        "select 1 from content_claim where check_id = %s and method is null limit 1",
        (check["check_id"],),
    ).fetchone()
    if still_waiting:
        conn.execute(
            "update content_check set label_ids = %s where check_id = %s",
            (merged_labels, check["check_id"]),
        )
        return
    _finish(conn, check["check_id"], labels=merged_labels, agent_task_id=o.task_id)


def _finish(
    conn, check_id: str, *, labels: Iterable[int] | None = None, agent_task_id: str | None = None
) -> None:
    conn.execute(
        """update content_check c set status = 'done', finished_at = now(), error = null,
                  label_ids = coalesce(%s, c.label_ids), agent_task_id = coalesce(%s, c.agent_task_id),
                  claims_total = t.total, claims_passed = t.passed, claims_by_agent = t.by_agent
           from (select count(*)::int as total, (count(*) filter (where verdict = any(%s)))::int as passed,
                        (count(*) filter (where verdict = any(%s) and method = 'agent'))::int as by_agent
                 from content_claim where check_id = %s) t
           where c.check_id = %s""",
        (
            sorted(set(labels)) if labels is not None else None,
            agent_task_id,
            list(PASSING),
            list(PASSING),
            check_id,
            check_id,
        ),
    )
