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

from session_svc.claims.claims import snippet
from session_svc.claims.evidence import (
    Figure,
    HeaderContext,
    TableRowContext,
    _flatten,
    figure_supported,
    match_quote,
    normalize,
    source_words,
    table_context_for,
)
from session_svc.claims.subjects import names_in
from session_svc.monitors.rules import (
    Typed,
    ValueProblem,
    is_fraction,
    is_multiple,
    is_percent,
    parse_date,
    parse_fraction,
    parse_value,
    show,
)

Earlier = Literal["", "keep", "ask"]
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
        "unit": {
            "type": "string",
            "maxLength": 20,
            "description": "%, bps, x, USD, $M ... when the value leaves it out; fraction when the source writes 0.18 for 18%",
        },
        "as_of": {
            "type": "string",
            "maxLength": 60,
            "description": "The date it applies to, as the source writes it",
        },
        "server": {"type": "string", "enum": list(READABLE)},
        "source_id": {
            "type": "string",
            "maxLength": 300,
            "description": "The id of the record, passage or file read; leave out for a total",
        },
        "field": {
            "type": "string",
            "maxLength": 80,
            "description": "Warehouse only: the field holding the value",
        },
        "group": {
            "type": "string",
            "maxLength": 120,
            "description": "Warehouse totals only: the group's name",
        },
        "quote": {
            "type": "string",
            "maxLength": 600,
            "description": "The words around the value, copied exactly",
        },
        "query": {
            "type": "string",
            "maxLength": 200,
            "description": "The search that found it, to repeat next time",
        },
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


def _in_quote(value: Typed, quote: str, *, context: HeaderContext | None = None) -> bool:
    if value.kind in ("percent", "multiple", "amount", "number") and value.value is not None:
        unit = value.kind in ("percent", "multiple") or value.step >= 1000
        kind = "amount" if value.kind == "number" else value.kind
        claim = Figure(
            value.value,
            value.step,
            kind,
            unit,
            bool(value.currency),
            value.text,
            currency=value.currency or "",
        )
        return figure_supported(
            claim,
            re.sub(r"(\d)\s*(?:bp|basis point)\b", r"\1 bps", quote, flags=re.IGNORECASE),
            context=context,
        )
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


_LEGAL_SUFFIX = re.compile(
    r"(?:,?\s+(?:inc|incorporated|llc|llp|ltd|limited|plc|corp|corporation|co|sa|ag|nv|gmbh|se))+\.?$",
    re.IGNORECASE,
)


def _same_entity(a: str, b: str) -> bool:
    """Exact normalized name match for group totals, allowing only trailing corporate-form suffixes."""
    na, nb = normalize(a), normalize(b)
    if not na or not nb:
        return False
    if na == nb:
        return True
    sa = _LEGAL_SUFFIX.sub("", na).strip(" ,.")
    sb = _LEGAL_SUFFIX.sub("", nb).strip(" ,.")
    return bool(sa) and sa == sb


def _match_aggregate(r: dict, wanted: str, field: str) -> tuple[str, Any, str] | str:
    """Resolve ``(group_value, raw_value, resolved_field)`` from one ``sql_aggregate`` row, or an error string."""
    ev = r["evidence"]
    groups = [g for g in (ev.get("rows") or []) if isinstance(g, dict)]
    if not groups:
        return "The total for this name isn't in the result."
    legacy = not ev.get("columns") and all("group" in g and ("total" in g or "count" in g) for g in groups)
    if legacy:
        matches = [
            (g, str(g.get("group") or "")) for g in groups if _same_entity(str(g.get("group") or ""), wanted)
        ]
        if not matches:
            return "The total for this name isn't in the result."
        if len(matches) > 1:
            return "More than one total matches this name."
        row, group_val = matches[0]
        if field and field not in ("total", "count") and f":{field}:" not in r["object_ref"]:
            return "That field isn't in the total."
        key = "count" if field == "count" else "total"
        val = row.get(key)
        if val is None:
            return "The total is empty."
        return group_val, val, field or key

    matches: list[tuple[dict, str]] = []
    for g in groups:
        hits = [v for v in g.values() if isinstance(v, str) and _same_entity(v, wanted)]
        if hits:
            matches.append((g, hits[0]))
    if not matches:
        return "The total for this name isn't in the result."
    if len(matches) > 1:
        return "More than one total matches this name."
    row, group_val = matches[0]
    cols = ev.get("columns") if isinstance(ev.get("columns"), list) else []
    if field:
        if field in row:
            key = field
        else:
            nf = normalize(field)
            cand = [
                c["key"]
                for c in cols
                if isinstance(c, dict)
                and isinstance(c.get("key"), str)
                and c["key"] in row
                and (normalize(c["key"]) == nf or normalize(str(c.get("label") or "")) == nf)
            ]
            if not cand:
                return "That field isn't in the total."
            if len(cand) > 1:
                return "More than one field matches that name."
            key = cand[0]
    else:
        measures = [
            k
            for k, v in row.items()
            if k != "row_count" and isinstance(v, (int, float)) and not isinstance(v, bool)
        ]
        if not measures:
            return "The total is empty."
        if len(measures) > 1:
            return "The result has more than one figure; name the field."
        key = measures[0]
    val = row.get(key)
    if val is None or isinstance(val, (dict, list, bool)) or (isinstance(val, str) and len(val) > 120):
        return "The total is empty."
    return group_val, val, key


def column_unit(ev: dict[str, Any], key: str) -> str:
    """What the warehouse says a total's column is, or "" when it doesn't say.

    "fraction" is a share or a % change: 0.95 is 95%. "ratio" is one total over another, which may be a share, a price,
    a multiple or a number of years. "percent" is a ratio times 100. store1 marks its columns; results it gave before
    it did are told by the SQL they came with.
    """
    col = next((c for c in ev.get("columns") or [] if isinstance(c, dict) and c.get("key") == key), {})
    if col.get("unit"):
        return str(col["unit"])
    if str(col.get("label") or "").endswith(" % change"):
        return "fraction"
    sql, name = str(ev.get("sql") or ""), re.escape(key)
    if re.search(rf' over \([^()]*\), 0\)\) as "{name}"', sql):
        return "fraction"
    ratio = r'\("\w+"::numeric / nullif\("\w+"::numeric, 0\)\) as "{}"'
    base = re.sub(r"_(?:prior|change)$", "", key)
    earlier = base != key and f'p."{base}"' in sql and re.search(ratio.format(re.escape(base)), sql)
    return "ratio" if earlier or re.search(ratio.format(name), sql) else ""


def _totals(conn, root_task_id: str, entry: dict[str, Any]) -> list[dict]:
    """The one total this run asked for that has the named group. The warehouse gives totals no id the run can see."""
    name, group = str(entry.get("field") or "").strip(), str(entry["group"])
    rows = conn.execute(
        """select distinct on (object_ref) object_ref, evidence from read_log
           where root_task_id = %s and server = 'store1' and evidence->>'kind' = 'sql_aggregate'
           order by object_ref, id desc limit 50""",
        (root_task_id,),
    ).fetchall()
    fits = [r for r in rows if not isinstance(_match_aggregate(r, group, name), str)]
    return fits if len(fits) == 1 else []


def _unconfirmed(problem: str) -> Found:
    return Found("unverified", problem=problem)


def _as_of(raw: str, source: str) -> tuple[date | None, str]:
    """Only a date the source itself states; a guessed one would put readings in the wrong order."""
    d = parse_date(raw)
    if not d or d > date.today() + timedelta(days=1) or normalize(raw) not in normalize(source):
        return None, ""
    return d, raw.strip()


_CLAUSE_RE = re.compile(
    r"(?<!\bCorp\.)(?<!\bInc\.)(?<!\bLtd\.)(?<!\bCo\.)(?<!\bNo\.)(?<!\bSec\.)(?<!\bArt\.)"
    r"(?<!\bSt\.)(?<!\bDr\.)(?<!\bMr\.)(?<!\bMs\.)(?<!\bMrs\.)(?<!\b[A-Za-z]\.)(?<=[.!?])\s+"
    r"|[,;|](?!\d)"
    r"|\b(?:and|but|while|whereas|versus|vs\.?|against|compared (?:to|with)|than)\b",
    re.IGNORECASE,
)


def _about_another(subject: str, value: Typed, quote: str, text: str, row: TableRowContext) -> bool:
    """A peer comparison gives the same figure for every name, so the words around it must not name another one."""
    own = set(re.findall(r"[^\W_]+", normalize(subject)))

    def verdict(words: str) -> bool | None:
        if names_subject(subject, words):
            return False
        return True if names_in(words) - own else None

    if row.row_label:
        columns = [
            c
            for i, c in enumerate(row.columns)
            if i < len(row.cells) and _in_quote(value, row.cells[i], context=row.cell_header(i))
        ]
        here = [verdict(f"{row.row_label} | {c}") for c in columns] or [verdict(row.row_label)]
        if any(v is False for v in here):
            return False
        if any(here):
            return True
    else:
        parts = [p for p in _CLAUSE_RE.split(quote) if _in_quote(value, p, context=row.header or None)] or [
            quote
        ]
        here = [v for v in map(verdict, parts) if v is not None]
        if here:
            return all(here)
        said = source_words(quote, text)
        at = text.find(said)
        if at >= 0:
            near = snippet(text, at, at + len(said))
            near_parts = [
                p for p in _CLAUSE_RE.split(near) if _in_quote(value, p, context=row.header or None)
            ] or [near]
            got = [v for v in map(verdict, near_parts) if v is not None]
            if got:
                return all(got)
    return False


def confirm(
    conn,
    root_task_id: str,
    subject: str,
    entry: dict[str, Any],
    *,
    said_unit: str = "",
    earlier: Earlier = "",
) -> Found:
    """Check one reported figure against the run's own reads.

    ``said_unit`` is the run's own word when the entry carries the unit of an earlier check instead. ``earlier``
    is what an earlier reading of the same field, kept before fractions were known, asks for: "keep" to go on reading it
    that way, "ask" when only a person can say what it is.
    """
    if entry.get("status") != "found":
        why = re.sub(r"\s+", " ", str(entry.get("why") or "")).strip()[:240]
        return Found(
            "unavailable",
            problem="Not found in the sources this space can read." + (f" {why}" if why else ""),
        )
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
        structured = _from_record(rows, subject, entry, unit, said_unit, earlier)
        if structured is not None:
            row, value, label, extra = structured
            if isinstance(value, Found):
                return value
            source = _flatten(row["evidence"])
            as_of, as_of_text = _as_of(str(entry.get("as_of") or ""), source)
            how.update(
                extra, source_id=row["object_ref"], title=str(row["evidence"].get("title") or "")[:200]
            )
            ref_out = EvidenceRef(
                server=server, object_ref=row["object_ref"], task_id=root_task_id, quote=label[:1000]
            )
            return Found("value", value, ref_out.model_dump(exclude_none=True), how, as_of, as_of_text)

        quote = str(entry.get("quote") or "").strip()
        if not quote:
            return _unconfirmed("The check gave no quote for this.")
        hit = next(
            ((r, t) for r in rows if match_quote(quote, t := _flatten(r["evidence"])) in ("exact", "close")),
            None,
        )
        if not hit:
            return _unconfirmed("The quote isn't in the source.")
        row, text = hit
        ev = row["evidence"]
        extra_header = ""
        if server == "room_files" and isinstance(ev.get("artifact_id"), str):
            heading = str(ev.get("heading") or "")
            if not heading:
                hrow = conn.execute(
                    "select heading from space_file_chunk where chunk_id = %s", (row["object_ref"],)
                ).fetchone()
                heading = str(hrow["heading"] or "") if hrow else ""
            sm = re.match(r"^Sheet:\s*(?P<sheet>.+?)(?:\s*(?:·|\()\s*rows\s+\d+(?:[-–—]\d+)?\)?)?$", heading)
            if sm:
                top = conn.execute(
                    """select text from space_file_chunk
                       where artifact_id = %s and starts_with(heading, 'Sheet: ' || %s)
                       order by ord asc limit 1""",
                    (ev["artifact_id"], sm["sheet"]),
                ).fetchone()
                if top and top["text"] and top["text"] != text:
                    extra_header = top["text"]
        row_ctx = table_context_for(text, quote, extra_header=extra_header)
        about = "\n".join([text, extra_header, str(ev.get("title") or ""), row["object_ref"]])
        if not names_subject(subject, about):
            return _unconfirmed(f"The source doesn't mention {subject}.")
        value = parse_value(entry.get("value"), unit)
        if _about_another(subject, value, quote, text, row_ctx):
            return _unconfirmed(f"The quoted words are about another name, not {subject}.")
        in_cell = any(
            c and c in quote and _in_quote(value, c, context=row_ctx.cell_header(i))
            for i, c in enumerate(row_ctx.cells)
        )
        if not (in_cell or _in_quote(value, quote, context=row_ctx.header or None)):
            return _unconfirmed(f"The quote doesn't contain {show(value)}.")
    except ValueProblem as exc:
        return _unconfirmed(f"The value couldn't be read: {exc}.")
    as_of, as_of_text = _as_of(str(entry.get("as_of") or ""), about)
    how["title"] = str(ev.get("title") or "")[:200]
    if value.fraction:
        how["fraction"] = True
    if server == "docs" and ev.get("doc_id"):
        how["document"] = str(ev["doc_id"])
    if server == "room_files" and ev.get("artifact_id"):
        how["artifact_id"] = str(ev["artifact_id"])
    page = ev.get("page")
    ref_out = EvidenceRef(
        server=server,
        object_ref=row["object_ref"][:300],
        task_id=root_task_id,
        artifact_id=ev.get("artifact_id") if server == "room_files" else None,
        page=int(page) if isinstance(page, int) and page >= 1 else None,
        quote=source_words(quote, text)[:1000],
    )
    return Found("value", value, ref_out.model_dump(exclude_none=True), how, as_of, as_of_text)


def _from_record(
    rows: list[dict],
    subject: str,
    entry: dict[str, Any],
    unit: str,
    said_unit: str = "",
    earlier: Earlier = "",
) -> tuple[dict, Typed | Found, str, dict[str, Any]] | None:
    """A warehouse value straight from the record or total, or ``None`` when the figure is only in its text."""
    name = str(entry.get("field") or "").strip()
    for r in rows:
        ev = r["evidence"]
        if ev.get("kind") == "sql_row" and isinstance(ev.get("fields"), dict) and name in ev["fields"]:
            raw = ev["fields"][name]
            if (
                isinstance(raw, (dict, list, bool))
                or raw is None
                or (isinstance(raw, str) and len(raw) > 120)
            ):
                continue
            if not names_subject(subject, _flatten(ev) + "\n" + r["object_ref"]):
                return r, _unconfirmed(f"The record doesn't mention {subject}."), "", {}
            value, read_as = _number(raw, unit, "", said_unit, earlier)
            return r, value, f"{name}: {raw}", {"field": name, **read_as}
        if ev.get("kind") == "sql_aggregate" and isinstance(ev.get("rows"), list):
            wanted = str(entry.get("group") or subject)
            matched = _match_aggregate(r, wanted, name)
            if isinstance(matched, str):
                return r, _unconfirmed(matched), "", {}
            group_val, val, resolved = matched
            if not _same_entity(subject, group_val):
                return r, _unconfirmed(f"The total isn't for {subject}."), "", {}
            label = f"{group_val}: {_plain(val)}"
            value, read_as = _number(val, unit, column_unit(ev, resolved), said_unit, earlier)
            return r, value, label, {"field": resolved, "group": group_val, **read_as}
    return None


def _number(
    raw: Any, unit: str, column: str, said_unit: str, earlier: Earlier
) -> tuple[Typed | Found, dict[str, Any]]:
    """A warehouse value and how it was read.

    A share or a % change is a fraction whatever the run calls it. Another ratio is one only when the run says percent.
    """
    said = unit or said_unit
    if column == "fraction" and earlier == "keep" and not unit:
        return parse_value(_plain(raw)), {"unit": unit, "fraction": False}
    if column == "ratio" and (is_percent(said) or is_fraction(said)):
        if earlier == "keep":
            return parse_value(_plain(raw), unit), {"unit": unit, "fraction": False}
        if earlier == "ask":
            return _unconfirmed(
                f"Earlier checks read a ratio such as {_plain(raw)} as {_plain(raw)}%, and it may be a fraction of 1. "
                "Write the limit with its unit, such as 90%."
            ), {}
        return parse_fraction(_plain(raw)), {"unit": "%", "fraction": True}
    if column == "fraction" and not is_multiple(unit):
        return parse_fraction(_plain(raw)), {"unit": "%", "fraction": True}
    if column == "percent" and is_fraction(unit):
        unit = "%"
    elif column != "percent" and is_fraction(said_unit) and is_percent(unit):
        return _unconfirmed(
            "Earlier checks read this field as a percentage and this one says it is a fraction (0.95 for 95%). "
            "If it is a fraction, set up a new monitor for it."
        ), {}
    if is_fraction(unit):
        value = parse_fraction(_plain(raw))
        return value, {"unit": unit, **({"fraction": True} if value.fraction else {})}
    return parse_value(_plain(raw), unit), {"unit": unit}


def _plain(raw: Any) -> str:
    """182000000.0 and 1.82e8 as 182000000."""
    if isinstance(raw, float):
        d = Decimal(repr(raw))
        return format(d.quantize(Decimal(1)) if d == d.to_integral_value() else d, "f")
    return str(raw)
