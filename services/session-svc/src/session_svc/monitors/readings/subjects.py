"""Turning what a watcher run reported into readings: found in what it really read, about the right name, or not at all.

The run says where a figure is. For warehouse records and totals the value is then taken from the record itself; for text
the quote must be in the source and the figure in the quote. Anything else is kept as "couldn't be confirmed" and is
never compared or alerted on.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from datetime import date
from typing import Any, Literal

from session_svc.claims.evidence.figures import Figure, figure_supported
from session_svc.claims.evidence.headers import HeaderContext
from session_svc.claims.evidence.tables import normalize
from session_svc.monitors.rules.values import Typed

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
