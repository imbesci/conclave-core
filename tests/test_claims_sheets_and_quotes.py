"""A workbook sheet's name counts like a column header, and a quotation has to be the source's own words. Each case the
rules once confirmed wrongly comes with correct look-alikes that must still be confirmed."""

from __future__ import annotations

import time

import pytest
from session_svc.claims.evidence.quotes import match_quote
from session_svc.claims.evidence.sources import Source
from session_svc.claims.ready_source.preparing import ready
from session_svc.claims.rule_check import check_by_rule
from session_svc.claims.splitting import split_claims

REVENUE = "Northwind's revenue was $250M in FY2024."


def sheet(
    name: str,
    fy23: str = "$1250M",
    fy24: str = "$250M",
    *,
    title: str = "Northwind Logistics model.xlsx",
    text: str = "",
) -> Source:
    text = text or f"| Metric | FY2023 | FY2024 |\n| --- | --- | --- |\n| Revenue | {fy23} | {fy24} |"
    return Source(
        server="store1",
        object_ref=f"wb-1#sheet={name}",
        task_id="t_1",
        title=title,
        text=text,
        label_id=1,
        doc="store1:wb-1",
        sheet=name,
    )


def found(answer: str, *sources: Source) -> str | None:
    """The verdict by rule on the first claim of ``answer``; None leaves it to the checker."""
    finding = check_by_rule(split_claims(answer)[0], ready(sources))
    return finding.verdict if finding else None


@pytest.mark.parametrize(
    "name",
    [
        "Budget",
        "Budget · rows 1-3",
        "FY24_Budget",
        "Plan",
        "Downside case",
        "Base case",
        "Lender case",
        "Pro forma",
        "ProForma",
        "Forecast",
        "Guidance",
        "Consensus",
        "Peers",
        "Q4",
        "Dec-24",
        "LTM",
        "Contoso",
        "US",
    ],
)
def test_a_sheet_of_other_figures_does_not_confirm_the_reported_one(name):
    assert found(REVENUE, sheet(name)) is None
    assert found("Revenue was $250M in FY2024.", sheet(name, title="Model.xlsx")) is None
    assert found(REVENUE, sheet(name), sheet("Actuals", "$1100M", "$390M")) is None


@pytest.mark.parametrize(
    "name",
    [
        "Sheet1",
        "Summary",
        "P&L",
        "P&L · rows 1-3",
        "FY2024",
        "Data",
        "Actuals",
        "Reported",
        "Income Statement",
        "KPIs",
        "",
    ],
)
def test_a_sheet_with_a_neutral_name_still_confirms(name):
    assert found(REVENUE, sheet(name)) == "supported"
    assert found("Revenue was $250M in FY2024.", sheet(name, title="Model.xlsx")) == "supported"
    assert found(REVENUE, sheet(name), sheet("Budget", "$1100M", "$240M")) == "supported"


@pytest.mark.parametrize(
    ("answer", "name"),
    [
        ("Northwind's budgeted revenue was $250M in FY2024.", "Budget"),
        ("Under the budget, Northwind's revenue was $250M in FY2024.", "Budget"),
        ("Northwind's pro forma revenue was $250M in FY2024.", "Pro forma"),
        ("Northwind's pro-forma revenue was $250M in FY2024.", "PF"),
        ("Northwind's revenue is forecast at $250M in FY2024.", "Forecast"),
        ("In the downside case, Northwind's revenue was $250M in FY2024.", "Downside case"),
        ("Northwind's lender case revenue was $250M in FY2024.", "Lender case"),
        ("Northwind's US revenue was $250M in FY2024.", "US"),
    ],
)
def test_a_claim_that_says_what_the_sheet_says_is_confirmed(answer, name):
    assert found(answer, sheet(name)) == "supported"
    assert found(answer, sheet(name), sheet("Actuals", "$1100M", "$390M")) == "supported"


@pytest.mark.parametrize(
    "answer",
    [
        "Northwind's revenue was $250M in FY2024, above budget.",
        "Northwind's revenue was $250M in FY2024 above budget.",
        "Northwind's revenue beat the budget at $250M in FY2024.",
        "Compared with budget, Northwind's revenue was $250M in FY2024.",
        "Northwind's actual revenue was $250M in FY2024.",
    ],
)
def test_comparing_with_the_budget_does_not_make_a_figure_the_budgets(answer):
    assert found(answer, sheet("Budget")) is None


def test_an_actual_column_and_a_named_peer_are_confirmed_on_their_sheets():
    mixed = sheet(
        "Forecast", text="| Metric | FY2024 Actual | FY2025 |\n|---|---|---|\n| Revenue | $250M | $300M |"
    )
    assert found(REVENUE, mixed) == "supported"
    assert found("Northwind's revenue was $300M in FY2025.", mixed) is None
    peers = sheet(
        "Peers",
        title="Model",
        text="| Company | Revenue FY2024 |\n|---|---|\n| Contoso | $250M |\n| Harbor | $90M |",
    )
    assert found("Contoso's revenue was $250M in FY2024.", peers) == "supported"


@pytest.mark.parametrize(
    ("one", "other"), [("US", "EU"), ("USD", "EUR"), ("Reported", "Pro forma"), ("FY", "Q4")]
)
def test_a_claim_naming_a_sheet_needs_its_figure_from_that_sheet(one, other):
    book = [sheet(one, title="Model.xlsx"), sheet(other, "$1100M", "$150M", title="Model.xlsx")]
    for sources in (book, book[::-1]):
        assert found(f"{one} revenue was $250M in FY2024.", *sources) == "supported"
        assert found(f"{one} revenue was $150M in FY2024.", *sources) is None
        assert found(f"{other} revenue was $250M in FY2024.", *sources) is None


def test_figures_of_one_claim_do_not_come_from_two_scopes():
    us, eu = sheet("US", "$200M", title="Model.xlsx"), sheet("EU", "$180M", "$150M", title="Model.xlsx")
    assert found("Revenue was $200M in FY2023 and $150M in FY2024.", us, eu) is None
    assert found("US and EU revenue was $150M in FY2024.", us, eu) is None
    assert found("US revenue was $250M and EU revenue was $150M in FY2024.", us, eu) == "supported"
    assert found("U.S. revenue was $250M in FY2024.", us, eu) == "supported"
    debt = sheet(
        "Balance Sheet", text="| Metric | FY2023 | FY2024 |\n|---|---|---|\n| Net debt | $700M | $600M |"
    )
    both = "Northwind's revenue was $250M and net debt was $600M in FY2024."
    assert found(both, sheet("P&L"), debt) == "supported"
    assert found(both, sheet("Summary"), sheet("P&L"), debt) == "supported"


def test_two_sheets_that_disagree_leave_an_unnamed_claim_open():
    assert found(REVENUE, sheet("Sheet1"), sheet("Sheet2", "$1100M", "$390M")) is None
    assert found(REVENUE, sheet("Summary", "$1.25bn", "$0.25bn"), sheet("P&L")) == "supported"


def test_large_workbooks_are_compared_quickly():
    rows = "\n".join(f"| Row {k} | ${100 + k % 50}M | ${150 + k % 50}M |" for k in range(5000))
    text = f"| Metric | FY2023 | FY2024 |\n|---|---|---|\n{rows}\n| Revenue | $1M | $250M |"
    known = ready([sheet(f"Sheet{n}", text=text) for n in range(4)])
    start = time.monotonic()
    assert check_by_rule(split_claims(REVENUE)[0], known).verdict == "supported"
    assert time.monotonic() - start < 3


CLAUSE = (
    "The Borrower is entitled to terminate the facility upon a change of control of the group in each case as determined in "
    "accordance with the terms of the senior facilities agreement dated as of the closing date among the parties"
)
RESULTS = (
    "Management confirmed that revenue increased during the year and margins improved across the group because pricing rose in "
    "every region while the board approved the dividend and the lenders waived the leverage test for the period then ended"
)


@pytest.mark.parametrize(
    ("text", "word", "swapped"),
    [
        (CLAUSE, "Borrower", "Lender"),
        (CLAUSE, "terminate", "extend"),
        (CLAUSE, "senior", "junior"),
        (CLAUSE, "parties", "lenders"),
        (RESULTS, "increased", "decreased"),
        (RESULTS, "improved", "worsened"),
        (RESULTS, "rose", "fell"),
        (RESULTS, "approved", "rejected"),
        (RESULTS, "confirmed", "denied"),
        (RESULTS, "waived", "refused"),
        (RESULTS, "Management", "Nobody"),
    ],
)
def test_a_long_quote_with_one_word_swapped_is_not_in_the_source(text, word, swapped):
    assert word in text
    wrong = text.replace(word, swapped, 1)
    assert match_quote(wrong, f"Terms. {text}. Other terms follow.") == "missing"
    source = sheet("", text=f"Terms. {text}. Other terms follow.")
    assert found(f'The agreement states that "{wrong}".', source) is None
    assert found(f'The agreement states that "{text}".', source) == "supported"


def test_a_long_quote_with_the_parties_swapped_is_not_in_the_source():
    text = CLAUSE.replace("the facility", "the facility of the Lender")
    swapped = text.replace("Borrower", "X").replace("Lender", "Borrower").replace("X", "Lender")
    assert match_quote(swapped, text) == "missing"
    assert match_quote(text, text) == "exact"


@pytest.mark.parametrize(
    ("quote", "source"),
    [
        (CLAUSE, CLAUSE.replace(" ", "\n ")),
        (CLAUSE, CLAUSE.replace("facilities", "facil-\nities")),
        (CLAUSE, CLAUSE.replace("facilities", "facil- ities")),
        (
            CLAUSE.replace("each case", "each non-cash case"),
            CLAUSE.replace("each case", "each non-\ncash case"),
        ),
        (CLAUSE, CLAUSE.replace("facility", "facility²")),
        (CLAUSE, CLAUSE.replace("facility", "facility (2)")),
        (CLAUSE, CLAUSE.replace("agreement", "“agreement”")),
        (CLAUSE.replace("group in", "group — in"), CLAUSE.replace("group in", "group - in")),
        (CLAUSE.replace("The B", "the B"), CLAUSE),
        (CLAUSE.replace("The B", "[t]he B"), CLAUSE),
        (CLAUSE + "...", CLAUSE + " hereto"),
        ("…" + CLAUSE, "Accordingly, " + CLAUSE),
        (CLAUSE.replace("in each case ", "… "), CLAUSE),
        (CLAUSE.replace("in each case ", "[...] "), CLAUSE),
        (CLAUSE.replace("of the closing", "of closing"), CLAUSE),
        ("The Borrower is entitled ...", CLAUSE),
    ],
)
def test_a_quote_that_differs_only_in_typography_is_still_found(quote, source):
    assert match_quote(quote, source) in ("exact", "close")


def test_an_ellipsis_does_not_hide_a_not():
    assert (
        match_quote(
            "The Borrower shall … permit Liquidity to fall", "The Borrower shall not permit Liquidity to fall"
        )
        == "missing"
    )


def test_another_tranche_is_another_word():
    a = CLAUSE.replace("the facility", "the Term Loan A facility")
    b = CLAUSE.replace("the facility", "the Term Loan B facility")
    assert match_quote(a, b) == match_quote(b, a) == "missing"
