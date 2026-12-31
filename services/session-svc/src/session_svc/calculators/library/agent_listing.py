from __future__ import annotations

import re
from typing import Any

from conclave_labels import label_set_readable

from session_svc.calculators.model import values
from session_svc.calculators.scenarios.storage import SCENARIO_KIND


def _visible_room_scenarios_for_task(
    conn,
    task: dict[str, Any],
    space: dict[str, Any],
    min_ep: int,
    permitted: set[int],
) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        select artifact_id, series_id, version, title, epoch, label_ids, inline_content, meta, created_at
        from artifact
        where space_id = %s and kind = %s and epoch >= %s and epoch <= %s and deleted_at is null
        order by series_id, version desc, created_at desc
        """,
        (space["space_id"], SCENARIO_KIND, min_ep, int(task["epoch"])),
    ).fetchall()
    latest: dict[str, dict[str, Any]] = {}
    for r in rows:
        if not label_set_readable(r["label_ids"], permitted):
            continue
        if r["series_id"] not in latest:
            latest[r["series_id"]] = dict(r)
    return sorted(latest.values(), key=lambda x: x["created_at"], reverse=True)


MAX_LISTED = 50


CITE_RUN = "Put the run_id in backticks beside each figure you take from this run, so that people can see how it was worked out."


_SEARCH_NOISE = frozenset(
    [
        "a",
        "an",
        "and",
        "any",
        "are",
        "as",
        "at",
        "by",
        "calc",
        "calculate",
        "calculation",
        "calculator",
        "calculators",
        "compute",
        "do",
        "find",
        "for",
        "from",
        "get",
        "how",
        "i",
        "in",
        "is",
        "it",
        "model",
        "of",
        "on",
        "or",
        "our",
        "the",
        "this",
        "to",
        "use",
        "we",
        "what",
        "which",
        "with",
        "work",
        "out",
    ]
)


def _query_words(query: str) -> list[str]:
    said = [w for w in re.findall(r"[^\W_]+", query.casefold())]
    return [w for w in dict.fromkeys(said) if w not in _SEARCH_NOISE] or list(dict.fromkeys(said))


def _field_words(doc: dict[str, Any]) -> list[str]:
    return [f"{x['name']} {x['label']}" for part in ("outputs", "inputs") for x in doc.get(part) or []]


def _fit(wanted: list[str], names: list[str], rest: list[str]) -> float | None:
    """How well a calculator fits the words searched for, or None when it has fewer than half of them."""
    if not wanted:
        return 0.0

    def has(word: str, among: list[str]) -> bool:
        return any(w.startswith(word) or (len(w) >= 3 and word.startswith(w)) for w in among)

    in_names = re.findall(r"[^\W_]+", " ".join(names).casefold())
    in_rest = re.findall(r"[^\W_]+", " ".join(str(r or "") for r in rest).casefold())
    points = [2.0 if has(w, in_names) else 1.0 if has(w, in_rest) else 0.0 for w in wanted]
    return sum(points) if sum(p > 0 for p in points) * 2 >= len(wanted) else None


def _compact_input_schema(doc: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for i in doc.get("inputs") or []:
        entry: dict[str, Any] = {
            "name": i["name"],
            "label": i["label"],
            "type": i["type"],
            "default": i["default"],
        }
        if i.get("unit"):
            entry["unit"] = i["unit"]
        if i.get("per_period"):
            entry["per_period"] = True
        if i.get("options"):
            entry["options"] = i["options"]
        suggested = values.suggested_ends(i)
        if i.get("min") is not None and "min" not in suggested:
            entry["min"] = i["min"]
        if i.get("max") is not None and "max" not in suggested:
            entry["max"] = i["max"]
        if i.get("note"):
            entry["note"] = i["note"]
        out.append(entry)
    return out


def _compact_output_schema(doc: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        {
            "name": o["name"],
            "label": o["label"],
            "format": o["format"],
            **({"unit": o["unit"]} if o.get("unit") else {}),
            **({"note": o["note"]} if o.get("note") else {}),
        }
        for o in doc.get("outputs") or []
    ]
