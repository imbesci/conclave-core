"""Checking an agent's answer against the file itself, and saying in plain words how far to trust it.

The agent proposes an answer with a quote and a page. Nothing here asks a model anything: the quote is looked for in the
file's own text (on the page given, then everywhere), a wrong page number is put right, and a number or date must
appear in the quoted words. What the agent says about its own certainty can only lower the result.
"""

from __future__ import annotations

import itertools
import re
from dataclasses import dataclass, field, replace
from typing import Any

from session_svc.claims.evidence.figures import figure_supported, figures_in, matching_figures
from session_svc.claims.evidence.headers import HeaderContext, TableRowContext
from session_svc.claims.evidence.quotes import match_quote
from session_svc.claims.evidence.table_cells import split_table_cells
from session_svc.claims.evidence.tables import normalize, table_context_for
from session_svc.grids.questions.currencies import unit_currency
from session_svc.grids.questions.dates import dates_in, display_value, parse_answer
from session_svc.grids.questions.number_words import number_claims, spell_out

NOT_FOUND = "Couldn't find this in the document"
CELL_SEPARATOR = " | "
_SHEET = re.compile(r"^Sheet:\s*(?P<sheet>.+?)(?:\s*(?:·|\()\s*rows\s+(?P<first>\d+)(?:[-–—]\d+)?\)?)?$")
_ROWS = re.compile(r"\brows\s+(?P<first>\d+)\b")
_LEVELS = ["low", "medium", "high"]


@dataclass
class Place:
    """Where a quote was found, with the table scale, currency and column header travelling with it."""

    chunk: dict
    match: str
    source: str
    table: TableRowContext = field(default_factory=TableRowContext)


@dataclass
class Checked:
    stated: bool
    value: Any = None
    display: str = ""
    confidence: str = "low"
    reasons: list[str] = field(default_factory=list)
    agent_flag: str = ""
    check_flag: str = ""
    evidence: list[dict[str, Any]] = field(default_factory=list)


class FileText:
    """One file's sections, fetched as they are needed and kept for the other answers of the same run."""

    def __init__(self, conn, artifact_id: str) -> None:
        self.conn, self.artifact_id = conn, artifact_id
        self._pages: dict[Any, list[dict]] = {}

    def _fetch(self, where: str, args: tuple, order: str = "ord", limit: int = 120) -> list[dict]:
        return self.conn.execute(
            f"""select chunk_id, page, ord, heading, text from space_file_chunk
                where artifact_id = %s and {where} order by {order} limit {limit}""",
            (self.artifact_id, *args),
        ).fetchall()

    def page(self, page: int) -> list[dict]:
        if page not in self._pages:
            self._pages[page] = self._fetch("page = %s", (page,))
        return self._pages[page]

    def around(self, ords: list[int]) -> list[dict]:
        wanted = sorted({o + d for o in ords for d in (-1, 0, 1)})
        return self._fetch("ord = any(%s)", (wanted,))

    def sheet_header(self, sheet: str) -> str:
        """The first chunk of ``sheet`` (row 1 banner and column headers), so large sheets keep their scale header."""
        if self.conn is None:
            hits = [c for c in self.candidates("", sheet) if _sheet_name(c) == sheet]
            return min(hits, key=lambda c: c.get("ord", 0))["text"] if hits else ""
        rows = self._fetch("starts_with(heading, 'Sheet: ' || %s)", (sheet,), order="ord asc", limit=1)
        return rows[0]["text"] if rows else ""

    def candidates(self, quote: str, sheet: str | None) -> list[dict]:
        """The sections most likely to hold ``quote``, with their neighbours, since a quote can run over a break."""
        terms = list(dict.fromkeys(re.findall(r"[A-Za-z0-9]{2,}", quote)))
        terms = sorted(terms, key=lambda t: (not any(c.isdigit() for c in t), -len(t)))[:12]
        if not terms:
            return []
        query = " | ".join(terms)
        hits = self._fetch(
            "tsv @@ to_tsquery('english', %s) and (%s::text is null or starts_with(heading, 'Sheet: ' || %s))",
            (query, sheet, sheet, query),
            order="ts_rank_cd(tsv, to_tsquery('english', %s)) desc, ord",
            limit=8,
        )
        return self.around([h["ord"] for h in hits]) if hits else []


def _search(chunks: list[dict], quote: str) -> Place | None:
    close: Place | None = None
    for c in chunks:
        m = match_quote(quote, c["text"])
        if m == "exact":
            return Place(c, m, c["text"])
        if m == "close" and close is None:
            close = Place(c, m, c["text"])
    for a, b in itertools.pairwise(chunks):
        if b["ord"] == a["ord"] + 1:
            joined = f"{a['text']}\n{b['text']}"
            if match_quote(quote, joined) == "exact":
                return Place(a, "exact", joined)
    return close


def _sheet_name(chunk: dict) -> str | None:
    m = _SHEET.match(chunk.get("heading") or "")
    return m["sheet"] if m else None


def _sheet_top_text(text: Any, place: Place) -> str:
    """Row-1 banner and column headers of ``place``'s sheet when the quote sits in a later chunk."""
    sname = _sheet_name(place.chunk)
    if not sname:
        return ""
    if hasattr(text, "sheet_header"):
        top = text.sheet_header(sname)
        return top if top and top != place.chunk["text"] else ""
    first_chunks: list[dict] = []
    if hasattr(text, "around"):
        first_chunks.extend(text.around([0]))
    if hasattr(text, "candidates"):
        first_chunks.extend(text.candidates("millions thousands 000s", sname))
    matching = [c for c in first_chunks if _sheet_name(c) == sname]
    if not matching:
        return ""
    earliest = min(matching, key=lambda c: c.get("ord", 0))
    return earliest["text"] if earliest["text"] != place.chunk["text"] else ""


def find_quote(text: FileText, quote: str, page: int | None = None, sheet: str | None = None) -> Place | None:
    """Look on the page the agent gave, then through the whole file."""
    if len(normalize(quote)) < 2:
        return None
    place: Place | None = None
    if page is not None:
        found = _search(text.page(page), quote)
        if found and found.match == "exact":
            place = found
        else:
            nearby = _search(text.page(page - 1) + text.page(page) + text.page(page + 1), quote)
            if nearby and nearby.match == "exact":
                place = nearby
            else:
                elsewhere = _search(text.candidates(quote, None), quote)
                place = (
                    elsewhere if elsewhere and elsewhere.match == "exact" else found or nearby or elsewhere
                )
    else:
        place = (sheet and _search(text.candidates(quote, sheet), quote)) or _search(
            text.candidates(quote, None), quote
        )
    if place is not None:
        extra = _sheet_top_text(text, place)
        place.table = table_context_for(place.source, quote, extra_header=extra)
    return place


def _letter(index: int) -> str:
    out = ""
    index += 1
    while index:
        index, r = divmod(index - 1, 26)
        out = chr(65 + r) + out
    return out


def cell_of(place: Place, quote: str, claims: list | None = None) -> tuple[str | None, str | None]:
    """``(sheet, cell)`` for a quote from a spreadsheet, worked out from its line and position, not from the agent."""
    heading = place.chunk.get("heading") or ""
    sheet = _SHEET.match(heading)
    rows = _ROWS.search(heading)
    if not rows:
        return (sheet["sheet"] if sheet else None), None
    first, name = int(rows["first"]), sheet["sheet"] if sheet else None
    lines = place.chunk["text"].split("\n")
    wanted = [normalize(q) for q in quote.split("\n") if q.strip()]
    for i, line in enumerate(lines):
        if not wanted or wanted[0] not in normalize(line):
            continue
        cells = split_table_cells(line) or [line]
        if len(wanted) > 1:
            return name, f"A{first + i}:{_letter(len(cells) - 1)}{first + i + len(wanted) - 1}"
        inside = [j for j, c in enumerate(cells) if c.strip() and normalize(c) in wanted[0]]
        if claims:
            exact = [
                j
                for j in inside or range(len(cells))
                if any(figure_supported(f, cells[j], context=place.table.cell_header(j)) for f in claims)
            ]
            if exact:
                return name, f"{_letter(exact[0])}{first + i}"
        if inside:
            a, b = f"{_letter(inside[0])}{first + i}", f"{_letter(inside[-1])}{first + i}"
            return name, a if a == b else f"{a}:{b}"
        j = next((j for j, c in enumerate(cells) if wanted[0] in normalize(c)), 0)
        return name, f"{_letter(j)}{first + i}"
    return name, None


def wrong_currency(
    value: Any, column: dict, source: str, *, context: HeaderContext | None = None
) -> str | None:
    """If ``source`` holds ``value`` in a currency other than the column's unit currency, return that currency code."""
    if column["answer_type"] != "number":
        return None
    unit = column.get("unit") or ""
    ours_cur = unit_currency(unit)
    if not ours_cur:
        return None
    text = spell_out(source)
    source_figs = figures_in(text, context=context)
    for claim in number_claims(value, unit, text):
        bare = replace(claim, currency="", has_currency=False)
        for matched in matching_figures(bare, source_figs):
            if matched.currency and matched.currency != ours_cur:
                return matched.currency
            if (
                not matched.currency
                and matched.header_currencies
                and ours_cur not in matched.header_currencies
            ):
                return min(matched.header_currencies)
    return None


def value_in(value: Any, column: dict, source: str, *, context: HeaderContext | None = None) -> bool | None:
    """Whether the typed value is written in ``source``. ``None`` when that can't be decided by rule."""
    kind = column["answer_type"]
    if kind == "number":
        text = spell_out(source)
        return any(
            figure_supported(f, text, context=context)
            for f in number_claims(value, column.get("unit") or "", text)
        )
    if kind == "date":
        written = dates_in(source)
        if str(value) in written or any(d.startswith(f"{value}-") for d in written):
            return True
        return len(str(value)) == 4 and re.search(rf"\b{value}\b", source) is not None
    if kind == "text":
        figures = [f for f in figures_in(str(value)) if f.has_unit or f.has_currency or abs(f.value) >= 100]
        if figures and not all(figure_supported(f, spell_out(source), context=context) for f in figures):
            return False
    return None


def _flag_missing_quotes(text: FileText, task_id: str | None, out, missing: list[str]) -> Checked:
    out.check_flag = NOT_FOUND if missing else "No supporting quote was given"
    out.confidence = "low"
    out.reasons.append(
        "The words the agent quoted aren't in the file."
        if missing
        else "The agent gave no words from the file to back this up."
    )
    out.evidence = [
        {
            "server": "room_files",
            "object_ref": text.artifact_id,
            "task_id": task_id,
            "artifact_id": text.artifact_id,
            "page": None,
            "sheet": None,
            "cell": None,
            "quote": q,
            "missing": True,
        }
        for q in missing[:1]
    ]
    return out


def _judge_match(out: Checked, level: int, places: list[Place], missing: list[str], moved: bool) -> int:
    if all(p.match == "exact" for p in places):
        out.reasons.append("The quoted words are in the file.")
    else:
        level = min(level, 1)
        out.reasons.append("The quoted words are in the file with small differences.")
    if moved:
        out.reasons.append("The agent gave the wrong page, so the page number was corrected.")
    if missing:
        level = min(level, 1)
        out.reasons.append("One of the quotes couldn't be found and was left out.")
    return level


def _judge_value(out: Checked, level: int, column: dict, value: Any, places: list[Place]) -> int:
    kind, unit = column["answer_type"], column.get("unit") or ""
    quoted = "\n".join(e["quote"] for e in out.evidence)
    noun = {"number": "number", "date": "date"}.get(kind, "figure")
    table_hdr = HeaderContext()
    for p in places:
        table_hdr = table_hdr.merge(p.table.header)
    supported = value_in(value, column, quoted, context=table_hdr or None)
    if supported:
        out.reasons.append(f"The {noun} is in the quoted words.")
    elif supported is False:
        other_cur = wrong_currency(value, column, quoted, context=table_hdr or None)
        if other_cur:
            level = 0
            ours_cur = unit_currency(unit)
            out.check_flag = "The number is in another currency"
            out.reasons.append(f"The quoted words give this number in {other_cur}, not {ours_cur}.")
        elif value_in(value, column, "\n".join(p.source for p in places), context=table_hdr or None):
            level = min(level, 1)
            out.reasons.append(f"The {noun} is next to the quoted words, not in them.")
        else:
            level = 0
            out.check_flag = f"The {noun} isn't in the quoted words"
            out.reasons.append(
                f"The {noun} isn't in the quoted words, so it may have been worked out or misread."
            )
    return level


def check_answer(
    text: FileText, column: dict, answer: dict[str, Any], *, task_id: str | None, notice: str = ""
) -> Checked:
    """Turn one raw answer into a typed, checked one. Raises ``ValueError`` if it isn't the kind of answer asked for."""
    said = answer.get("confidence") if answer.get("confidence") in _LEVELS else "medium"
    flag = str(answer.get("flag") or "").replace("\x00", "").strip()[:300]
    if flag.casefold().rstrip(".") in ("none", "no", "n/a", "no flag", "not applicable"):
        flag = ""
    if not answer.get("stated"):
        out = Checked(False, None, "Not stated", "medium" if said != "low" else "low", [], flag)
        out.reasons.append("The agent looked and didn't find this in the file.")
        if notice:
            out.confidence = "low"
            out.reasons.append(f"Part of the file wasn't read, so it could be there. {notice}")
        return out

    kind, unit = column["answer_type"], column.get("unit") or ""
    value = parse_answer(answer.get("value"), kind, unit, column.get("options") or [], lenient=True)
    out = Checked(True, value, display_value(value, kind, unit), said, [], flag)
    level = _LEVELS.index(said)
    claims = number_claims(value, unit) if kind == "number" else None
    places: list[Place] = []
    missing: list[str] = []
    moved = False
    for s in (answer.get("sources") or [])[:3]:
        quote = str(s.get("quote") or "").replace("\x00", "").strip()[:1000]
        page = s.get("page") if isinstance(s.get("page"), int) and s["page"] > 0 else None
        place = (
            find_quote(text, quote, page, str(s.get("sheet") or "").strip()[:200] or None) if quote else None
        )
        if not place:
            if quote:
                missing.append(quote)
            continue
        places.append(place)
        found_page = place.chunk["page"]
        moved = moved or bool(page and found_page and page != found_page)
        sheet, cell = cell_of(place, quote, claims)
        out.evidence.append(
            {
                "server": "room_files",
                "object_ref": place.chunk["chunk_id"],
                "task_id": task_id,
                "artifact_id": text.artifact_id,
                "page": found_page,
                "sheet": sheet,
                "cell": cell,
                "quote": quote,
            }
        )

    if not places:
        return _flag_missing_quotes(text, task_id, out, missing)

    level = _judge_match(out, level, places, missing, moved)
    level = _judge_value(out, level, column, value, places)
    out.reasons.append(
        {
            "high": "The agent was sure of this answer.",
            "medium": "The agent was fairly sure of this answer.",
            "low": "The agent was unsure of this answer.",
        }[said]
    )
    out.confidence = _LEVELS[level]
    return out
