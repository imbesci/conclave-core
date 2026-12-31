from __future__ import annotations

import json

from session_svc.monitors.checks.alerts import _limit_kinds, save_reading, suspicious
from session_svc.monitors.checks.mentions import mentions, quote_naming
from session_svc.monitors.readings.subjects import Found, names_subject
from session_svc.monitors.readings.table_rows import column_unit
from session_svc.monitors.rules import evaluating, units, values
from session_svc.monitors.store import applies, first_values, last_values, reading_floor
from session_svc.spaces.epochs import epoch_info
from session_svc.tasks.launches.outcomes import Outcome


def _correct_fractions(conn, m: dict, subject_id: str, figure_id: str, found: Found) -> bool:
    """Earlier readings kept 0.95 from a fraction as "0.95%". Store them as 95%, but only where that is certain.

    That is a share or a % change, or a ratio that its own run and the monitor's limit both call a percentage. A
    reading kept as money, a multiple or in any other unit is never touched. Returns whether any changed.
    """
    how, changed = found.how, False
    percent_limit = "percent" in _limit_kinds(m, (subject_id, figure_id))
    for r in conn.execute(
        """select r.*, (select l.evidence from read_log l
                        where l.root_task_id = r.evidence->>'task_id' and l.server = 'store1'
                          and l.object_ref = r.evidence->>'object_ref' and l.evidence <> '{}'::jsonb
                        order by l.id limit 1) as source
           from monitor_reading r
           where r.monitor_id = %s and r.subject_id = %s and r.figure_id = %s and r.status = 'value'
             and r.value is not null and r.kind in ('percent', 'number') and r.how->>'server' = 'store1' and r.how ? 'field'
             and not coalesce((r.how->>'fraction')::boolean, false)""",
        (m["monitor_id"], subject_id, figure_id),
    ).fetchall():
        field, unit = r["how"]["field"], r["how"].get("unit") or ""
        column = column_unit(r["source"] or {}, field)
        same = (
            how["unit"] == "%"
            and field == how.get("field")
            and r["evidence"]["object_ref"] == found.evidence["object_ref"]
        )
        by_both = units.is_percent(unit) and percent_limit and (column == "ratio" or (same and not column))
        if not by_both and not (column == "fraction" and (not unit or units.is_percent(unit))):
            continue
        value = evaluating.to_row(values.parse_fraction(format(r["value"], "f")))
        conn.execute(
            """update monitor_reading set kind = %s, value = %s, step = %s, currency = %s, shown = %s,
                      how = how || %s::jsonb where reading_id = %s""",
            (
                value["kind"],
                value["value"],
                value["step"],
                value["currency"],
                value["shown"],
                json.dumps({"unit": how["unit"], "fraction": True}),
                r["reading_id"],
            ),
        )
        changed = True
    return changed


def _state_after_correction(m: dict, tripped: dict, key: tuple[str, str], last: dict | None) -> None:
    """Forget what limits remembered from misread values, so one that is really passed is told."""
    value = evaluating.from_row(last) if last else None
    for c in m["conditions"]:
        if not applies(c, *key) or c["type"] == "change":
            continue
        name = f"{key[0]}|{key[1]}|{c['id']}"
        tripped.pop(name, None)
        if c["type"] == "crosses" and value:
            try:
                tripped[name] = {**evaluating.evaluate(c, value).state, "labels": list(last["label_ids"])}
            except units.ValueProblem:
                pass


def _load_earlier_readings(conn, m: dict, found: dict[tuple[str, str], Found], epoch: int):
    space = conn.execute("select * from space where space_id = %s", (m["space_id"],)).fetchone()
    permitted = epoch_info(conn, m["space_id"], epoch)["permitted_label_ids"]
    floor = reading_floor(conn, m, space["kind"])
    corrected = [
        k
        for k, f in found.items()
        if f.status == "value" and f.how.get("fraction") and _correct_fractions(conn, m, *k, f)
    ]
    last = last_values(conn, m["monitor_id"], floor, permitted)
    starts = first_values(conn, m, floor, permitted)
    return corrected, last, starts


def _reference_reading(before, start, c, prev_state, state_labels):
    if c["type"] == "change":
        ref = start if c.get("since") == "baseline" else before
        dep_labels = set(ref["label_ids"]) if ref is not None else set()
        if c.get("since") == "baseline":
            dep_labels |= state_labels
    elif c["type"] == "any_change":
        ref = before
        dep_labels = set(before["label_ids"]) if before is not None else set()
    elif c["type"] == "crosses":
        ref = before
        dep_labels = (set(before["label_ids"]) if before is not None else set()) | state_labels
    else:
        ref = before
        dep_labels = set(state_labels) if prev_state.get("on") else set()
    return ref, dep_labels


def _choose_alert_wording(m: dict, base_labels, reading_labels, c, ref, dep_labels, verdict):
    can_name_prior = ref is not None and set(ref["label_ids"]) <= base_labels
    told = verdict if can_name_prior else evaluating.Verdict(True, verdict.holds, {}, None, verdict.limit)
    alert_labels = sorted(reading_labels | set(m["label_ids"]) | dep_labels)
    used_ref = ref is not None and (
        c["type"] in ("change", "any_change", "crosses") or told.before is not None
    )
    return told, alert_labels, used_ref


def _build_alert(
    check_id: str,
    names: dict[str, str],
    subject_and_figure: tuple[str, str],
    condition: dict,
    found: Found,
    told,
    label_ids: list[int],
    epoch: int,
) -> dict:
    sid, fid = subject_and_figure
    return {
        "check_id": check_id,
        "subject": sid,
        "figure": fid,
        "condition": condition["id"],
        "label_ids": label_ids,
        "epoch": epoch,
        "summary": f"{names[sid]}: {evaluating.headline(names[fid], condition, found.typed, told)}",
        "before": told.before.shown if told.before else "",
        "after": found.typed.shown,
        "evidence": found.evidence,
        "key": f"{check_id}:{sid}|{fid}|{condition['id']}",
    }


def _alert_sources(found: dict[tuple[str, str], Found]):
    sources = [
        {k: v for k, v in s.items() if v}
        for s in (
            {
                "server": f.how.get("server"),
                "ref": (f.evidence or {}).get("object_ref"),
                "document": f.how.get("document"),
                "artifact_id": f.how.get("artifact_id"),
            }
            for f in found.values()
            if f.status == "value"
        )
    ]
    return sources


def take_readings(
    conn,
    m: dict,
    found: dict[tuple[str, str], Found],
    *,
    check_id: str,
    epoch: int,
    labels: list[int],
    quiet: bool = False,
    prior_labels: dict[tuple[str, str], list[int]] | None = None,
) -> tuple[list[dict], list[str]]:
    """Store readings and compare them. Returns the alerts to raise and what went wrong, in words.

    ``quiet`` is for the values a monitor starts from: what already holds is remembered, not reported as news.
    Anything computed from an earlier reading (unit, sanity check, comparison, problem text or alert) carries that
    earlier reading's labels.
    """
    corrected, last, starts = _load_earlier_readings(conn, m, found, epoch)
    names = {x["id"]: x["name"] for x in (*m["subjects"], *m["figures"])}
    tripped = dict(m["tripped"])
    for k in corrected:
        _state_after_correction(m, tripped, k, last.get(k))
    alerts: list[dict] = []
    problems: list[str] = []
    base_labels = set(labels)
    check_labels = set(base_labels)
    for (sid, fid), f in found.items():
        before = last.get((sid, fid))
        used_prior = bool((prior_labels or {}).get((sid, fid)))
        reading_labels = set(base_labels) | set((prior_labels or {}).get((sid, fid), ()))
        reading_epoch = min(epoch, before["epoch"]) if used_prior and before is not None else epoch
        check_labels |= reading_labels
        can_name_before = before is not None and set(before["label_ids"]) <= base_labels
        if f.status == "value" and (doubt := suspicious(f, before, show_prior=can_name_before)):
            f = Found("unverified", evidence=f.evidence, how=f.how, problem=doubt)
            if before is not None:
                reading_labels |= set(before["label_ids"])
                reading_epoch = min(reading_epoch, before["epoch"])
                check_labels |= set(before["label_ids"])
        save_reading(conn, m, check_id, reading_epoch, sorted(reading_labels), sid, fid, f)
        what = f"{names[sid]}: {names[fid]}"
        if f.status != "value" or f.typed is None:
            problems.append(f"{what}. {f.problem}")
            continue
        start = starts.get((sid, fid))
        for c in m["conditions"]:
            if not applies(c, sid, fid):
                continue
            key = f"{sid}|{fid}|{c['id']}"
            prev_state = tripped.get(key) or {}
            state_labels = set(prev_state.get("labels") or ())
            ref, dep_labels = _reference_reading(before, start, c, prev_state, state_labels)
            try:
                verdict = evaluating.evaluate(
                    c,
                    f.typed,
                    last=evaluating.from_row(before) if before else None,
                    baseline=evaluating.from_row(start) if start else None,
                    state=prev_state,
                )
            except units.ValueProblem as exc:
                if c["type"] in ("change", "any_change") and ref is not None:
                    check_labels |= set(ref["label_ids"])
                    if not (set(ref["label_ids"]) <= base_labels):
                        problems.append(f"{what}. It couldn't be compared with the earlier figure.")
                        continue
                problems.append(f"{what}. It couldn't be compared: {exc}.")
                continue
            next_state = dict(verdict.state)
            carried = sorted(reading_labels | dep_labels)
            if carried and (next_state.get("on") or next_state.get("side")):
                next_state["labels"] = carried
            tripped[key] = next_state
            if quiet or not verdict.fire:
                continue
            told, alert_labels, used_ref = _choose_alert_wording(
                m, base_labels, reading_labels, c, ref, dep_labels, verdict
            )
            alert_epoch = min(reading_epoch, ref["epoch"]) if used_ref else reading_epoch
            alerts.append(_build_alert(check_id, names, (sid, fid), c, f, told, alert_labels, alert_epoch))
    if check_labels - base_labels:
        conn.execute(
            """update monitor_check
               set label_ids = (select coalesce(array_agg(distinct l order by l), '{}')
                                from unnest(label_ids || %s::int[]) l)
               where check_id = %s""",
            (sorted(check_labels), check_id),
        )
    sources = _alert_sources(found)
    conn.execute(
        "update monitor set tripped = %s, sources = case when %s then %s::jsonb else sources end where monitor_id = %s",
        (json.dumps(tripped), bool(sources), json.dumps(sources), m["monitor_id"]),
    )
    return alerts, problems


def _document_alerts(
    conn, m: dict, check: dict, o: Outcome, labels: list[int]
) -> tuple[list[dict], list[dict]]:
    """Which new library documents name a subject, judged from the text the run read. Also returns documents it skipped."""
    alerts, missed = [], []
    quotes = {
        (d.get("source_id"), d.get("subject")): d.get("quote", "") for d in o.result.get("documents") or []
    }
    for d in check["documents"]:
        rows = conn.execute(
            """select distinct on (object_ref) object_ref, evidence from read_log
               where root_task_id = %s and server = 'docs' and evidence <> '{}'::jsonb
                 and (object_ref = %s or evidence->>'doc_id' = %s) order by object_ref, id limit 60""",
            (o.task_id, d["doc_id"], d["doc_id"]),
        ).fetchall()
        if not rows:
            missed.append(d)
            continue
        for s in m["subjects"]:
            hits = [
                r
                for r in rows
                if names_subject(s["name"], f"{r['evidence'].get('title')}\n{r['evidence'].get('text')}")
            ]
            if not hits:
                continue
            alerts += mentions(
                m,
                s,
                key=d["doc_id"],
                title=str(hits[0]["evidence"].get("title") or "Untitled"),
                labels=labels,
                check_id=check["check_id"],
                changed=d.get("changed", False),
                evidence={
                    "server": "docs",
                    "object_ref": hits[0]["object_ref"],
                    "task_id": o.task_id,
                    "quote": quote_naming(
                        quotes.get((d["doc_id"], s["id"])),
                        str(hits[0]["evidence"].get("text") or ""),
                        s["name"],
                    ),
                },
            )
    return alerts, missed
