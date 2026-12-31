from __future__ import annotations

import re
from datetime import date, timedelta
from decimal import Decimal
from typing import Any

from conclave_contracts import EvidenceRef

from session_svc.claims.evidence.headers import TableRowContext
from session_svc.claims.evidence.quotes import match_quote, source_words
from session_svc.claims.evidence.sources import _flatten
from session_svc.claims.evidence.tables import normalize, table_context_for
from session_svc.claims.excerpts import snippet
from session_svc.claims.subjects.names import names_in
from session_svc.monitors.readings.subjects import READABLE, Earlier, Found, _in_quote, names_subject
from session_svc.monitors.readings.table_rows import (
    _match_aggregate,
    _rows,
    _same_entity,
    _totals,
    column_unit,
)
from session_svc.monitors.rules.units import ValueProblem, is_fraction, is_multiple, is_percent, parse_date
from session_svc.monitors.rules.values import Typed, parse_fraction, parse_value, show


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


def _sheet_header_of(conn, row, text, ev, extra_header):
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
    return extra_header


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
            extra_header = _sheet_header_of(conn, row, text, ev, extra_header)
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
