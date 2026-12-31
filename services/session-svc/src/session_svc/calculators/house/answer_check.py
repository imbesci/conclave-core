from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from itertools import islice
from typing import Any

from conclave_labels import label_set_readable

from session_svc.calculators.house.figures import MAX_CITED_RUNS, MAX_SHOWN_RUNS, key
from session_svc.calculators.house.numbers import Number, _fits, _kinds, _near, agrees, numbers
from session_svc.calculators.house.patterns import _figure_re, _plain
from session_svc.calculators.house.stated import stated


@dataclass
class Checked:
    runs: list[dict[str, Any]] = field(default_factory=list)
    more_runs: int = 0
    missing: list[dict[str, Any]] = field(default_factory=list)

    def note(self) -> str:
        """The same in words, for where an answer is only text."""
        return "\n".join(LABELS[m["status"]].format(figure=m["figure"]) for m in self.missing)


LABELS = {
    "not_run": "{figure}: not worked out with the house calculator.",
    "example": "{figure}: worked out with the house calculator's example values.",
    "mismatch": "{figure}: doesn't match the house calculator's result.",
}


def _backs(name: str, run: dict[str, Any]) -> list[dict[str, Any]]:
    """The results of a run that are this figure: the one of that name, or any when none is called that."""
    results = run["results"]
    same = [r for r in results if key(name) in (key(r["label"]), key(r["name"]))]
    return same or results


def _quoted(conn, root_task_id: str, name: str, found: list[Number]) -> set[int]:
    """Which of these numbers the person's prompt or a source that was read gives for the same figure."""
    pattern = _figure_re(name)
    texts = [
        r["t"] or ""
        for r in conn.execute(
            """
            (select left(body->>'prompt', 20000) as t from message where task_id = %s and kind = 'task' order by created_at limit 1)
            union all
            (select left(evidence::text, 8000) from read_log
             where root_task_id = %s and server not in ('scenarios', 'sandbox', 'memory', 'history', 'skills', 'artifacts', 'prompt')
               and evidence <> '{}'::jsonb and evidence::text ilike %s order by id limit 300)
            """,
            (root_task_id, root_task_id, f"%{max(re.findall(r'[^\W_]+', key(name)), key=len)}%"),
        ).fetchall()
    ]
    out: set[int] = set()
    for text in texts:
        for m in islice(pattern.finditer(text), 20):
            near = list(numbers(text[max(0, m.start() - 60) : m.end() + 140]))
            for i, n in enumerate(found):
                for q in near:
                    same = _near(n.value, q.value, max(n.step, q.step) if n.rough else n.step, n.rough) and (
                        n.unit == q.unit or "" in (n.unit, q.unit)
                    )
                    if same or (
                        n.unit == "pct" and not q.unit and _near(n.value, q.value * 100, n.step, n.rough)
                    ):
                        out.add(i)
    return out


def _given(run: dict[str, Any]) -> bool:
    """Whether anybody gave it a value. A run on nothing but its examples says nothing about this deal."""
    return not run["inputs"] or any(not i.get("example") for i in run["inputs"])


def check_answer(
    conn,
    task: dict,
    space: dict,
    text: str,
    rules: list[tuple[str, dict[str, Any]]],
    *,
    min_ep: int,
    permitted: set[int],
) -> Checked:
    """What an answer's figures rest on: the calculations to show, and the required figures no house calculator backs."""
    out = Checked()
    if not text.strip():
        return out
    root = task["root_task_id"]
    names = [name for name, _ in rules]
    kinds: dict[str, set[str]] = {}
    for name, calc in rules:
        doc = calc["document"] if isinstance(calc["document"], dict) else json.loads(calc["document"])
        kinds[name] = _kinds(
            [o for o in doc["outputs"] if key(name) in (key(o["label"]), key(o["name"]))] or doc["outputs"]
        )
    found = stated(text, names, lambda name, n, table: _fits(n, kinds[name], table=table)) if names else {}
    named = re.findall(r"\bcalc_[0-9a-f]{20}\b", text)[:MAX_CITED_RUNS]
    mine = conn.execute(
        """select * from calculation_run where root_task_id = %s
           order by (run_id = any(%s)) desc, created_at desc, run_id limit 3000""",
        (root, named),
    ).fetchall()
    needed: set[str] = set()
    for name, calc in rules:
        given = [n for n, _table in found.get(name, [])]
        if not given:
            continue
        runs = [r for r in mine if r["calc_id"] == calc["calc_id"] or r["sha256"] == calc["document_sha256"]]
        real = [r for r in runs if _given(r)]
        backing = [r for r in real if any(agrees(n, res) for res in _backs(name, r) for n in given)]
        needed |= {r["run_id"] for r in backing or real[:1]}
        if backing:
            continue
        earlier = [
            r
            for r in conn.execute(
                """select inputs, results, label_ids from calculation_run
                   where space_id = %s and calc_id = %s and version = %s and epoch between %s and %s and root_task_id <> %s
                   order by created_at desc limit 200""",
                (space["space_id"], calc["calc_id"], calc["active_version"], min_ep, task["epoch"], root),
            ).fetchall()
            if label_set_readable(r["label_ids"], permitted) and _given(r)
        ]
        rest = [n for n in given if not any(agrees(n, res) for r in earlier for res in _backs(name, r))]
        if rest:
            quoted = _quoted(conn, root, name, rest)
            rest = [n for i, n in enumerate(rest) if i not in quoted]
        if rest:
            out.missing.append(
                {
                    "figure": name,
                    "status": "mismatch" if real else "example" if runs else "not_run",
                    "stated": rest[0].text,
                    "title": calc["title"],
                    "slug": calc["slug"],
                    "calc_id": calc["calc_id"],
                }
            )
    said = [n for n in islice(numbers(_plain(text)), 400) if len(re.sub(r"\D", "", n.text).strip("0")) >= 3]
    shown = [
        r
        for r in mine[:500]
        if r["run_id"] in needed
        or r["run_id"] in named
        or any(agrees(n, res) for res in r["results"] for n in said)
    ]
    shown.sort(key=lambda r: (r["run_id"] not in named, r["run_id"] not in needed))
    most = max(MAX_SHOWN_RUNS, sum(r["run_id"] in named for r in shown))
    out.runs = [_shown(r) for r in shown[:most]]
    out.more_runs = max(0, len(shown) - most)
    return out


def _shown(r: dict[str, Any]) -> dict[str, Any]:
    return {
        "run_id": r["run_id"],
        "source": r["source"],
        "title": r["title"],
        "version": r["version"],
        **({"calc_id": r["calc_id"], "slug": r["slug"]} if r["calc_id"] else {"scenario_id": r["ref_id"]}),
        **({"case": r["case_label"]} if r["case_label"] else {}),
        "inputs": r["inputs"][:60],
        "results": [{"name": x["name"], "label": x["label"], "text": x["text"]} for x in r["results"][:40]],
        **({"warnings": r["warnings"]} if r["warnings"] else {}),
    }
