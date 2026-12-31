from __future__ import annotations

from typing import Any

from conclave_contracts import EvidenceRef

from session_svc.claims.excerpts import dedupe
from session_svc.claims.rechecking.calculations import WorkedCalculations, work_out
from session_svc.claims.rechecking.coverage import missing_parts
from session_svc.claims.rechecking.quotes import Quote, QuoteFinder
from session_svc.claims.vocabulary import Claim, Finding

_NOT_FOUND = "No passage behind this was found in the sources."


def recheck(claim: Claim, proposed: dict[str, Any], locate) -> Finding:
    """Turn an agent's answer about one claim into a verdict, trusting only what can be confirmed.

    ``locate(server, object_ref, page, quote)`` returns an ``EvidenceRef`` if a source that was really read contains
    the quote, else ``None``.
    """
    said = proposed.get("verdict")
    reason = " ".join(str(proposed.get("reason") or "").split())[:300]
    finder = QuoteFinder(locate)
    quotes = [quote for source in (proposed.get("sources") or [])[:8] if (quote := finder.find(source))]
    if said == "not_supported":
        return Finding("unsupported", "agent", _refs(quotes), note=reason or "The sources don't say this.")
    if said not in ("supported", "calculated", "partly_supported"):
        return Finding("unchecked", "agent", _refs(quotes), note=reason or "The checker couldn't tell.")

    missing, others = missing_parts(claim, quotes)
    worked = work_out((proposed.get("calculations") or [])[:12], missing, finder)
    quotes += worked.quotes
    if worked.calculations and others:
        _, others = missing_parts(claim, quotes, worked.column_dates)
    in_part = said == "partly_supported"
    if claim.kind == "statement" and not claim.parts:
        return _statement_verdict(quotes, in_part, reason)
    return _figures_verdict(claim, quotes, worked, others, in_part, reason)


def _refs(quotes: list[Quote]) -> list[EvidenceRef]:
    return dedupe([quote.ref for quote in quotes])


def _statement_verdict(quotes: list[Quote], in_part: bool, reason: str) -> Finding:
    if not quotes:
        return Finding("unsupported", "agent", note=_NOT_FOUND)
    return Finding("partial" if in_part else "supported", "agent", _refs(quotes), note=reason)


def _figures_verdict(
    claim: Claim, quotes: list[Quote], worked: WorkedCalculations, others: int, in_part: bool, reason: str
) -> Finding:
    refs, calculations = _refs(quotes), worked.calculations
    absent = len(worked.missing) + others
    if not absent and not in_part:
        return Finding("calculated" if calculations else "supported", "agent", refs, calculations, reason)
    if refs and (absent < claim.parts or in_part):
        lacking = ", ".join(figure.raw for figure in worked.missing[:3])
        note = worked.problem or (f"Not found in a source: {lacking}." if lacking else reason)
        return Finding("partial", "agent", refs, calculations, note or "Only part of this was found.")
    return Finding("unsupported", "agent", refs, note=worked.problem or _NOT_FOUND)
