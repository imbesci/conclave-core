from __future__ import annotations

import logging
import time

from session_svc.claims.evidence.sources import run_sources
from session_svc.claims.ready_source.candidates import is_primary
from session_svc.claims.ready_source.preparing import ready
from session_svc.claims.rule_check import check_by_rule
from session_svc.claims.splitting import split_claims
from session_svc.claims.vocabulary import Claim, Finding
from session_svc.tasks.launches.queueing import enqueue_run
from session_svc.verification.checks.agent_results import _CONTENT, _fail, _finish, _include_fenced
from session_svc.verification.checks.prompting import _agent_allowed, _clean, _columns, _prompt, _utf16
from session_svc.verification.checks.recipients import (
    _is_trivial_confirmation,
    _recipient_permitted_labels,
    _visible_calculator_identities,
)
from session_svc.verification.checks.settings import (
    AGENT_BATCH_BUDGET_MS,
    AGENT_BATCH_SIZE,
    MAX_FOR_AGENT,
    PURPOSE,
    RESULT_SCHEMA,
    RULE_BUDGET_SECONDS,
)

log = logging.getLogger("conclave.verification")


def _check_claims_by_rule(conn, check: dict, rec_perm, usable_sources, claims):
    deadline = time.monotonic() + RULE_BUDGET_SECONDS
    timed_out = time.monotonic() >= deadline
    known = [] if timed_out else ready(usable_sources, deadline=deadline)
    has_figure_claims = any(c.figures for c in claims)
    calc_identities = (
        () if (timed_out or not has_figure_claims) else _visible_calculator_identities(conn, check, rec_perm)
    )
    if not timed_out and time.monotonic() >= deadline:
        timed_out = True
    found: dict[int, Finding] = {}
    used_calc_labels: set[int] = set()
    for c in claims:
        if c.kind == "file":
            found[c.n] = Finding(
                "unchecked", "rule", note="Attached files aren't checked. Open the file and look."
            )
            continue
        if c.kind == "rest":
            found[c.n] = Finding("unchecked", "rule", note="Too long to check in one go.")
            continue
        if not timed_out and time.monotonic() >= deadline:
            timed_out = True
        if timed_out:
            continue
        try:
            done = check_by_rule(c, known, identities=calc_identities, deadline=deadline)
        except Exception:
            log.warning(
                "rule check raised on claim %d for %s; deferring to checker",
                c.n,
                check["check_id"],
                exc_info=True,
            )
            done = None
        if done:
            found[c.n] = done
            if done.extra_label_ids:
                used_calc_labels.update(done.extra_label_ids)
        elif time.monotonic() >= deadline:
            timed_out = True
    existing_labels = set(check.get("label_ids") or [])
    if used_calc_labels - existing_labels:
        merged_labels = sorted(existing_labels | used_calc_labels)
        conn.execute(
            "update content_check set label_ids = %s where check_id = %s", (merged_labels, check["check_id"])
        )
        check = {**check, "label_ids": merged_labels}
    if timed_out:
        log.info(
            "rule check for %s hit %.1fs budget; %d/%d claims left for checker",
            check["check_id"],
            RULE_BUDGET_SECONDS,
            len(claims) - len(found),
            len(claims),
        )
    return check, found


def _first_pass(conn, check: dict) -> None:
    """Split the content into claims, settle what the rules can, and hand only genuine exceptions to bounded
    parallel checker batches."""
    content = _CONTENT[check["subject_kind"]](conn, check["subject_id"])
    if content is None or content[1] != check["content_sha256"]:
        _fail(conn, check["check_id"], "This was changed after the check started. Check it again.")
        return
    text, _, attached = content
    sources = run_sources(conn, check["root_task_id"]) if check["root_task_id"] else []
    rec_perm = _recipient_permitted_labels(conn, check)
    usable_sources = [s for s in sources if rec_perm is None or s.label_id in rec_perm]
    primary_ids = {
        i
        for s in usable_sources
        if is_primary(s)
        for i in (s.object_ref, s.artifact_id, s.doc.split(":", 1)[-1])
        if i
    }
    claims = split_claims(
        text,
        primary_ids,
        include_fenced=_include_fenced(check),
    )
    if claims and _is_trivial_confirmation(conn, check, text, claims):
        claims = []
    for name in attached:
        claims.append(Claim(len(claims) + 1, len(text), len(text), f"Attached file: {name}", "file"))
    check, found = _check_claims_by_rule(conn, check, rec_perm, usable_sources, claims)
    left = [c for c in claims if c.n not in found]
    for c in left[MAX_FOR_AGENT:]:
        found[c.n] = Finding("unchecked", "rule", note="Too many statements to check in one go.")
    left = left[:MAX_FOR_AGENT]
    blocked, person = _agent_allowed(conn, check) if left else (None, None)
    if left and blocked:
        found.update({c.n: Finding("unchecked", "rule", note=blocked) for c in left})
        left = []
    wide = [_utf16(text, c.start) for c in claims], [_utf16(text, c.end) for c in claims]
    for i, c in enumerate(claims):
        f = found.get(c.n) or Finding("unchecked")
        conn.execute(
            """insert into content_claim (check_id, n, start_at, end_at, kind, text, context, verdict, method, evidence,
                                          calculations, note)
               values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
            (
                check["check_id"],
                c.n,
                wide[0][i],
                wide[1][i],
                c.kind,
                _clean(c.text),
                _clean(c.context),
                *_columns(f),
            ),
        )
    if not left:
        _finish(conn, check["check_id"])
        return
    batches = [left[i : i + AGENT_BATCH_SIZE] for i in range(0, len(left), AGENT_BATCH_SIZE)]
    total_batches = len(batches)
    for batch in batches:
        enqueue_run(
            conn,
            space_id=check["space_id"],
            requested_by=person,
            role="checker",
            prompt=_prompt(batch, usable_sources),
            purpose=PURPOSE,
            purpose_ref=check["check_id"],
            result_schema=RESULT_SCHEMA,
            group_key=f"verify:{check['space_id']}",
            group_limit=4,
            thinking_level="low",
            budget_ms=AGENT_BATCH_BUDGET_MS,
            extra_spec={"claim_ns": [c.n for c in batch], "batch_count": total_batches},
        )
    conn.execute("update content_check set status = 'checking' where check_id = %s", (check["check_id"],))
