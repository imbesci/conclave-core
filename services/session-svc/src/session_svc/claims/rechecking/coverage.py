from __future__ import annotations

from collections.abc import Iterable, Sequence

from session_svc.claims.claim_subject import _locate_claim_parts
from session_svc.claims.clauses import _clause
from session_svc.claims.evidence.dates import DateMention, dates_in, matching_dates
from session_svc.claims.evidence.figures import Figure, matching_figures
from session_svc.claims.evidence.quotes import match_quote
from session_svc.claims.rechecking.quotes import Quote
from session_svc.claims.vocabulary import Claim


def missing_parts(
    claim: Claim, quotes: Sequence[Quote], column_dates: Sequence[DateMention] = ()
) -> tuple[list[Figure], int]:
    """Which figures of the claim no quote has, and how many of its dates and quoted words are missing.

    Table scale, currency and column headers travel with quoted table rows so re-checking a checker's row quote
    doesn't overrule a correct answer due to a lost table banner or column header.
    """
    missing: list[Figure] = []
    known_dates = list(column_dates)
    for figure, dates in _figures_with_dates(claim):
        found = _dates_of_column_with(figure, dates, quotes)
        if found is None:
            missing.append(figure)
        else:
            known_dates.extend(found)
    if not claim.figures:
        known_dates.extend(_all_column_dates(quotes))
    known_dates = [date for quote in quotes for date in dates_in(quote.text)] + known_dates
    missing_dates = sum(not matching_dates(date, known_dates) for date in claim.dates)
    return missing, missing_dates + _missing_words(claim, quotes)


def _figures_with_dates(claim: Claim) -> Iterable[tuple[Figure, Sequence[DateMention]]]:
    """Each figure of the claim with the dates of the clause it stands in."""
    spans = _locate_claim_parts(claim.text, claim.figures)
    placed = [span for span in spans if span[0] >= 0]
    for figure, (start, end) in zip(claim.figures, spans, strict=True):
        if start < 0:
            yield figure, claim.dates
        else:
            clause, _, _ = _clause(claim.text, start, end, placed)
            yield figure, dates_in(clause)


def _dates_of_column_with(
    figure: Figure, dates: Sequence[DateMention], quotes: Sequence[Quote]
) -> list[DateMention] | None:
    """The dates heading the first quoted column that has this figure for these dates, or None if none has."""
    for quote in quotes:
        for candidate, column in quote.figures:
            if not matching_figures(figure, [candidate]):
                continue
            headed = dates_in(column) if column else []
            if not (dates and headed) or any(matching_dates(date, headed) for date in dates):
                return headed
    return None


def _all_column_dates(quotes: Sequence[Quote]) -> list[DateMention]:
    return [
        date
        for quote in quotes
        if quote.row
        for column in quote.row.columns or ()
        for date in dates_in(column)
    ]


def _missing_words(claim: Claim, quotes: Sequence[Quote]) -> int:
    return sum(
        not any(match_quote(words, quote.text) in ("exact", "close") for quote in quotes)
        for words in claim.quotes
    )
