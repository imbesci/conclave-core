"""Turning what a watcher run reported into readings: found in what it really read, about the right name, or not at all.

The run says where a figure is. For warehouse records and totals the value is then taken from the record itself; for text
the quote must be in the source and the figure in the quote. Anything else is kept as "couldn't be confirmed" and is
never compared or alerted on.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from datetime import date, timedelta
from decimal import Decimal
from typing import Any, Literal

from conclave_contracts import EvidenceRef

from .evidence import Figure, _flatten, figure_supported, match_quote, normalize
from .monitor_rules import Typed, ValueProblem, parse_date, parse_value, show

READABLE = ("store1", "docs", "room_files", "crm")

_GENERIC_WORDS = frozenset({
    "the", "and", "of", "for", "inc", "incorporated", "llc", "llp", "ltd", "limited", "plc", "corp", "corporation",
    "company", "co", "group", "holding", "holdings", "partners", "capital", "international", "global", "national",
    "american", "united", "first", "general", "industries", "enterprises", "services", "solutions", "systems",
    "technologies", "financial", "finance", "bank", "energy", "logistics", "utilities", "foods", "pharma", "new",
    "north", "south", "east", "west", "sa", "ag", "nv", "gmbh", "se",
})  # fmt: skip

READING_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "subject": {"type": "string", "maxLength": 120, "description": "The subject's id, as given"},
        "figure": {"type": "string", "maxLength": 120, "description": "The figure's id, as given"},
        "status": {"type": "string", "enum": ["found", "not_available"]},
        "value": {"type": "string", "maxLength": 200, "description": "Exactly as the source writes it"},
        "unit": {"type": "string", "maxLength": 20, "description": "%, bps, x, USD, $M ... when the value leaves it out"},
        "as_of": {"type": "string", "maxLength": 60, "description": "The date it applies to, as the source writes it"},
        "server": {"type": "string", "enum": list(READABLE)},
        "source_id": {"type": "string", "maxLength": 300, "description": "The id of the record, passage or file read; leave out for a total"},
        "field": {"type": "string", "maxLength": 80, "description": "Warehouse only: the field holding the value"},
        "group": {"type": "string", "maxLength": 120, "description": "Warehouse totals only: the group's name"},
        "quote": {"type": "string", "maxLength": 600, "description": "The words around the value, copied exactly"},
        "query": {"type": "string", "maxLength": 200, "description": "The search that found it, to repeat next time"},
        "why": {"type": "string", "maxLength": 300, "description": "When not available: what was looked at"},
    },
    "required": ["subject", "figure", "status"],
}


@dataclass
class Found:
    """One checked reading. ``typed`` is set only when ``status`` is ``value``."""

    status: Literal["value", "unavailable", "unverified"]
    typed: Typed | None = None
    evidence: dict[str, Any] | None = None
    how: dict[str, Any] = field(default_factory=dict)
    as_of: date | None = None
    as_of_text: str = ""
    problem: str = ""


def distinctive_words(subject: str) -> list[str]:
    return [w for w in re.findall(r"[^\W_]+", normalize(subject)) if len(w) >= 3 and w not in _GENERIC_WORDS]


def names_subject(subject: str, text: str) -> bool:
    """Whether the text is about this name: all of it, or its distinctive part ("Northwind" for "Northwind Logistics")."""
    hay, name = normalize(text), normalize(subject)
    if not hay or not name:
        return False
    if re.search(rf"(?<!\w){re.escape(name)}(?!\w)", hay):
        return True
    words = distinctive_words(subject)
    if not words:
        return False
    present = [bool(re.search(rf"(?<!\w){re.escape(w)}(?!\w)", hay)) for w in words]
    return present[0] and sum(present) * 2 >= len(present)


def _in_quote(value: Typed, quote: str) -> bool:
    if value.kind in ("percent", "multiple", "amount", "number") and value.value is not None:
        unit = value.kind in ("percent", "multiple") or value.step >= 1000
        kind = "amount" if value.kind == "number" else value.kind
        claim = Figure(
            value.value, value.step, kind, unit, bool(value.currency), value.text, currency=value.currency or ""
        )  # type: ignore[arg-type]
        return figure_supported(claim, re.sub(r"(\d)\s*(?:bp|basis point)\b", r"\1 bps", quote, flags=re.IGNORECASE))
    # Ratings keep their case, so "A" isn't found in "a review"; "BB" isn't found in "BB-".
    text, hay = value.text, unicodedata.normalize("NFKC", quote).replace("−", "-")
    if value.kind != "rating":
        text, hay = normalize(text), normalize(hay)
    return bool(re.search(rf"(?<![\w+-]){re.escape(text)}(?![\w+]|-(?!\w))", hay))


def _rows(conn, root_task_id: str, server: str, ref: str) -> list[dict]:
    """What the run read under this id, whether it gave a passage, a document, a file or a record."""
    return conn.execute(
        """select distinct on (object_ref) object_ref, evidence from read_log
           where root_task_id = %s and server = %s and evidence <> '{}'::jsonb
             and (object_ref = %s or evidence->>'doc_id' = %s or evidence->>'artifact_id' = %s
                  or evidence->>'record_id' = %s)
           order by object_ref, id limit 200""",
        (root_task_id, server, ref, ref, ref, ref),
    ).fetchall()


def _totals(conn, root_task_id: str, entry: dict[str, Any]) -> list[dict]:
    """The one total this run asked for that has the named group. The warehouse gives totals no id the run can see."""
    name, group = str(entry.get("field") or ""), normalize(str(entry["group"]))
    rows = conn.execute(
        """select distinct on (object_ref) object_ref, evidence from read_log
           where root_task_id = %s and server = 'store1' and evidence->>'kind' = 'sql_aggregate'
           order by object_ref, id desc limit 50""",
        (root_task_id,),
    ).fetchall()
    fits = [
        r
        for r in rows
        if any(normalize(str(g.get("group"))) == group for g in r["evidence"].get("rows") or [] if isinstance(g, dict))
        and (name in ("", "total", "count") or f":{name}:" in r["object_ref"])
    ]
    return fits if len(fits) == 1 else []


def _unconfirmed(problem: str) -> Found:
    return Found("unverified", problem=problem)


def _as_of(raw: str, source: str) -> tuple[date | None, str]:
    """Only a date the source itself states; a guessed one would put readings in the wrong order."""
    d = parse_date(raw)
    if not d or d > date.today() + timedelta(days=1) or normalize(raw) not in normalize(source):
        return None, ""
    return d, raw.strip()


def confirm(conn, root_task_id: str, subject: str, entry: dict[str, Any]) -> Found:
    """Check one reported figure against the run's own reads."""
    if entry.get("status") != "found":
        why = re.sub(r"\s+", " ", str(entry.get("why") or "")).strip()[:240]
        return Found("unavailable", problem="Not found in the sources this space can read." + (f" {why}" if why else ""))
    server, ref = str(entry.get("server") or ""), str(entry.get("source_id") or "").strip()
    totals = _totals(conn, root_task_id, entry) if server == "store1" and entry.get("group") else []
    if server not in READABLE or not (ref or totals):
        return _unconfirmed("The check didn't say where it found this.")
    rows = (_rows(conn, root_task_id, server, ref) if ref else []) or totals
    if not rows:
        return _unconfirmed("The check named a source it hadn't opened.")
    how = {"server": server, "source_id": ref, "query": str(entry.get("query") or "")[:200]}
    unit = str(entry.get("unit") or "")
    try:
        structured = _from_record(rows, subject, entry, unit)
        if structured is not None:
            row, value, label, extra = structured
            if isinstance(value, Found):
                return value
            source = _flatten(row["evidence"])
            as_of, as_of_text = _as_of(str(entry.get("as_of") or ""), source)
            how.update(extra, source_id=row["object_ref"], title=str(row["evidence"].get("title") or "")[:200])
            ref_out = EvidenceRef(server=server, object_ref=row["object_ref"], task_id=root_task_id, quote=label[:1000])
            return Found("value", value, ref_out.model_dump(exclude_none=True), how, as_of, as_of_text)

        quote = str(entry.get("quote") or "").strip()
        if not quote:
            return _unconfirmed("The check gave no quote for this.")
        hit = next(((r, t) for r in rows if match_quote(quote, t := _flatten(r["evidence"])) in ("exact", "close")), None)
        if not hit:
            return _unconfirmed("The quote isn't in the source.")
        row, text = hit
        ev = row["evidence"]
        about = "\n".join([text, str(ev.get("title") or ""), row["object_ref"]])
        if not names_subject(subject, about):
            return _unconfirmed(f"The source doesn't mention {subject}.")
        value = parse_value(entry.get("value"), unit)
        if not _in_quote(value, quote):
            return _unconfirmed(f"The quote doesn't contain {show(value)}.")
    except ValueProblem as exc:
        return _unconfirmed(f"The value couldn't be read: {exc}.")
    as_of, as_of_text = _as_of(str(entry.get("as_of") or ""), about)
    how["title"] = str(ev.get("title") or "")[:200]
    if server == "docs" and ev.get("doc_id"):
        how["document"] = str(ev["doc_id"])
    if server == "room_files" and ev.get("artifact_id"):
        how["artifact_id"] = str(ev["artifact_id"])
    page = ev.get("page")
    ref_out = EvidenceRef(
        server=server, object_ref=row["object_ref"][:300], task_id=root_task_id,
        artifact_id=ev.get("artifact_id") if server == "room_files" else None,
        page=int(page) if isinstance(page, int) and page >= 1 else None, quote=quote[:1000],
    )  # fmt: skip
    return Found("value", value, ref_out.model_dump(exclude_none=True), how, as_of, as_of_text)


def _from_record(
    rows: list[dict], subject: str, entry: dict[str, Any], unit: str
) -> tuple[dict, Typed | Found, str, dict[str, Any]] | None:
    """A warehouse value straight from the record or total, or ``None`` when the figure is only in its text."""
    name = str(entry.get("field") or "").strip()
    for r in rows:
        ev = r["evidence"]
        if ev.get("kind") == "sql_row" and isinstance(ev.get("fields"), dict) and name in ev["fields"]:
            raw = ev["fields"][name]
            if isinstance(raw, (dict, list, bool)) or raw is None or (isinstance(raw, str) and len(raw) > 120):
                continue  # a paragraph such as "summary" is text, to be quoted from
            if not names_subject(subject, _flatten(ev) + "\n" + r["object_ref"]):
                return r, _unconfirmed(f"The record doesn't mention {subject}."), "", {}
            return r, parse_value(_plain(raw), unit), f"{name}: {raw}", {"field": name, "unit": unit}
        if ev.get("kind") == "sql_aggregate" and isinstance(ev.get("rows"), list):
            wanted = normalize(str(entry.get("group") or subject))
            groups = [g for g in ev["rows"] if isinstance(g, dict)]
            row = next((g for g in groups if normalize(str(g.get("group"))) == wanted), None)
            if row is None:
                return r, _unconfirmed("The total for this name isn't in the result."), "", {}
            if len(groups) > 1 and not names_subject(subject, str(row.get("group"))):
                return r, _unconfirmed(f"The total isn't for {subject}."), "", {}
            key = "count" if name == "count" else "total"
            if row.get(key) is None:
                return r, _unconfirmed("The total is empty."), "", {}
            label = f"{row.get('group')}: {_plain(row[key])}"
            return r, parse_value(_plain(row[key]), unit), label, {"field": name or key, "group": row.get("group"), "unit": unit}
    return None


def _plain(raw: Any) -> str:
    """182000000.0 and 1.82e8 as 182000000."""
    if isinstance(raw, float):
        d = Decimal(repr(raw))
        return format(d.quantize(Decimal(1)) if d == d.to_integral_value() else d, "f")
    return str(raw)
