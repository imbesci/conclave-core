"""Wrong figures the rules once confirmed. Each comes with correct look-alikes that must still be confirmed."""

from __future__ import annotations

import pytest
from session_svc.claims import check_by_rule, ready, split_claims
from session_svc.evidence import Source


def found(answer: str, text: str) -> str | None:
    """The verdict by rule on the first claim of ``answer``; None leaves it to the checker."""
    known = ready([Source(server="docs", object_ref="d#0", task_id="t_1", title="Northwind Logistics", text=text, label_id=1, doc="docs:d")])
    finding = check_by_rule(split_claims(answer)[0], known)
    return finding.verdict if finding else None


def table(title: str, *rows: str, head: str = "| Metric | FY2023 | FY2024 |") -> str:
    return "\n".join([f"Northwind Logistics results {title}".strip(), "", head, "|---|---|---|", *rows])


REVENUE = "Northwind's revenue was $344.2M in FY2024."
REVENUE_ROW = "| Revenue | 310.0 | 344.2 |"


# ---------------------------------------------------------------- the currency


@pytest.mark.parametrize(
    "amount",
    ["R$344.2M", "R$ 344.2M", "MX$344.2M", "NT$344.2M", "Mex$344.2M", "₹344.2M", "₩344.2M", "₺344.2M", "₦344.2M", "kr 344.2M", "zł 344.2M",
     "Rs. 344.2M", "INR 344.2M", "344.2M BRL", "344.2M €", "344.2 M€", "344.2M kr", "€344.2M", "C$344.2M", "344.2 million euros"],
)  # fmt: skip
def test_another_currency_does_not_confirm_dollars(amount):
    source = f"Northwind's revenue was {amount} in FY2024."
    assert found(REVENUE, source) is None


@pytest.mark.parametrize(
    "title",
    ["(in millions of euros)", "(in millions of yen)", "(in millions of Canadian dollars)", "(INR in millions)", "(₹ in millions)",
     "(₩ in millions)", "(R$ in millions)", "(kr in millions)", "(in millions, EUR)", "(euros in millions)", "in millions of rupees",
     "(€ in millions)", "(in EUR millions)"],
)  # fmt: skip
def test_a_table_in_another_currency_does_not_confirm_dollars(title):
    assert found(REVENUE, table(title, REVENUE_ROW)) is None


def test_a_row_in_another_currency_does_not_confirm_dollars():
    for label in ("Revenue (€)", "Revenue (EUR)", "Revenue, EUR", "Revenue (in euros)"):
        assert found(REVENUE, table("($ in millions)", f"| {label} | 310.0 | 344.2 |")) is None
    head = "| Metric | FY2023 | FY2024 ($M) |"
    assert found(REVENUE, table("", "| Revenue (€) | 310.0 | 344.2 |", head=head)) is None
    whole = "Northwind's revenue was $344,200,000 in FY2024."
    assert found(whole, table("(in euros)", "| Revenue | 310,000,000 | 344,200,000 |")) is None
    assert found(whole, table("(in US dollars)", "| Revenue | 310,000,000 | 344,200,000 |")) == "supported"


@pytest.mark.parametrize(
    ("answer", "source"),
    [
        (REVENUE, "Northwind's revenue was $344.2M in FY2024."),
        (REVENUE, "Northwind's revenue was US$344.2M in FY2024."),
        (REVENUE, "Northwind's revenue was 344.2M USD in FY2024."),
        (REVENUE, "Northwind's revenue was 344.2M in FY2024."),
        (REVENUE, table("($ in millions)", REVENUE_ROW)),
        (REVENUE, table("(in millions)", REVENUE_ROW)),
        (REVENUE, table("(in millions of U.S. dollars)", REVENUE_ROW)),
        (REVENUE, table("(in millions of dollars)", REVENUE_ROW)),
        (REVENUE, table("(USD in millions)", "| Revenue (US$) | 310.0 | 344.2 |")),
        ("Northwind's revenue was R$344.2M in FY2024.", "Northwind's revenue was R$344.2M in FY2024."),
        ("Northwind's revenue was R$344.2M in FY2024.", table("(R$ in millions)", REVENUE_ROW)),
        ("Northwind's revenue was ₹344.2M in FY2024.", "Northwind's revenue was INR 344.2M in FY2024."),
        ("Northwind's revenue was €344.2M in FY2024.", table("(in millions of euros)", REVENUE_ROW)),
        ("Northwind's revenue was €344.2M in FY2024.", "Northwind's revenue was 344.2M € in FY2024."),
        ("Northwind's revenue was 344.2M in FY2024.", "Northwind's revenue was €344.2M in FY2024."),
    ],
)
def test_the_same_currency_is_still_confirmed(answer, source):
    assert found(answer, source) == "supported"


def test_an_answers_own_table_keeps_its_currency_and_scale():
    dollars, whole = table("($ in millions)", REVENUE_ROW), table("(in US dollars)", "| Revenue | 310,000,000 | 344,200,000 |")
    euros = "| Item | FY2024 (€) |\n|---|---|\n| Northwind revenue | 344,200,000 |"
    assert found(euros, whole) is None
    assert found(euros.replace("€", "$"), whole) == "supported"
    scaled = "Results ($ in millions)\n\n| Item | FY2024 |\n|---|---|\n| Northwind revenue (USD) | 344.2 |"
    assert split_claims(scaled)[-1].figures[0].value == 344_200_000
    assert found(scaled.split("\n\n")[1].replace("FY2024", "FY2024 ($M)"), dollars) == "supported"


# ---------------------------------------------------------------- pence and cents


def eps(amount: str) -> str:
    return f"Northwind's EPS was {amount} in FY2024."


def eps_row(label: str, title: str = "") -> str:
    return table(title, f"| {label} | 38.0 | 42.0 |")


@pytest.mark.parametrize(
    ("answer", "source"),
    [
        (eps("$42"), eps("42¢")),
        (eps("$42"), eps("42p")),
        (eps("$42"), eps("42c")),
        (eps("$42"), eps("42 cents")),
        (eps("£42"), eps("42p")),
        (eps("£42"), eps("42 pence")),
        (eps("£42"), eps("GBp 42")),
        (eps("42p"), eps("£42")),
        (eps("4.20p"), eps("£4.20")),
        (eps("$0.42"), eps("42p")),
        (eps("£0.42"), eps("42¢")),
        (eps("£42.0"), eps_row("EPS (pence)")),
        (eps("£42.0"), eps_row("EPS (p)")),
        (eps("£42.0"), eps_row("EPS", "(in pence)")),
        (eps("$42.0"), eps_row("EPS (cents)")),
    ],
)
def test_pence_and_cents_are_not_pounds_and_dollars(answer, source):
    assert found(answer, source) is None


@pytest.mark.parametrize(
    ("answer", "source"),
    [
        (eps("42p"), eps("42p")),
        (eps("42p"), eps("42 pence")),
        (eps("£0.42"), eps("42p")),
        (eps("42p"), eps("£0.42")),
        (eps("$0.42"), eps("42¢")),
        (eps("£4.20"), eps("£4.20")),
        (eps("42.0p"), eps_row("EPS (pence)")),
        (eps("£0.42"), eps_row("EPS (p)")),
    ],
)
def test_pence_and_cents_are_still_confirmed(answer, source):
    assert found(answer, source) == "supported"


def test_a_tranche_letter_is_not_a_number_of_cents():
    assert [f.raw for f in split_claims("Northwind's Tranche 2c carries a spread of 250 bps.")[0].figures] == ["250 bps"]
