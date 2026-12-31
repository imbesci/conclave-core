"""Wrong figures the rules once confirmed. Each comes with correct look-alikes that must still be confirmed."""

from __future__ import annotations

import pytest
from session_svc.claims.evidence.number_patterns import is_unscaled
from session_svc.claims.evidence.sources import Source
from session_svc.claims.ready_source.preparing import ready
from session_svc.claims.rule_check import check_by_rule
from session_svc.claims.splitting import split_claims


def found(answer: str, text: str) -> str | None:
    """The verdict by rule on the first claim of ``answer``; None leaves it to the checker."""
    known = ready(
        [
            Source(
                server="docs",
                object_ref="d#0",
                task_id="t_1",
                title="Northwind Logistics",
                text=text,
                label_id=1,
                doc="docs:d",
            )
        ]
    )
    finding = check_by_rule(split_claims(answer)[0], known)
    return finding.verdict if finding else None


def table(title: str, *rows: str, head: str = "| Metric | FY2023 | FY2024 |") -> str:
    return "\n".join([f"Northwind Logistics results {title}".strip(), "", head, "|---|---|---|", *rows])


REVENUE = "Northwind's revenue was $344.2M in FY2024."
REVENUE_ROW = "| Revenue | 310.0 | 344.2 |"


@pytest.mark.parametrize(
    "amount",
    [
        "R$344.2M",
        "R$ 344.2M",
        "MX$344.2M",
        "NT$344.2M",
        "Mex$344.2M",
        "₹344.2M",
        "₩344.2M",
        "₺344.2M",
        "₦344.2M",
        "kr 344.2M",
        "zł 344.2M",
        "Rs. 344.2M",
        "INR 344.2M",
        "344.2M BRL",
        "344.2M €",
        "344.2 M€",
        "344.2M kr",
        "€344.2M",
        "C$344.2M",
        "344.2 million euros",
    ],
)
def test_another_currency_does_not_confirm_dollars(amount):
    source = f"Northwind's revenue was {amount} in FY2024."
    assert found(REVENUE, source) is None


@pytest.mark.parametrize(
    "title",
    [
        "(in millions of euros)",
        "(in millions of yen)",
        "(in millions of Canadian dollars)",
        "(INR in millions)",
        "(₹ in millions)",
        "(₩ in millions)",
        "(R$ in millions)",
        "(kr in millions)",
        "(in millions, EUR)",
        "(euros in millions)",
        "in millions of rupees",
        "(€ in millions)",
        "(in EUR millions)",
    ],
)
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
    dollars, whole = (
        table("($ in millions)", REVENUE_ROW),
        table("(in US dollars)", "| Revenue | 310,000,000 | 344,200,000 |"),
    )
    euros = "| Item | FY2024 (€) |\n|---|---|\n| Northwind revenue | 344,200,000 |"
    assert found(euros, whole) is None
    assert found(euros.replace("€", "$"), whole) == "supported"
    scaled = "Results ($ in millions)\n\n| Item | FY2024 |\n|---|---|\n| Northwind revenue (USD) | 344.2 |"
    assert split_claims(scaled)[-1].figures[0].value == 344_200_000
    assert found(scaled.split("\n\n")[1].replace("FY2024", "FY2024 ($M)"), dollars) == "supported"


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
    assert [
        f.raw for f in split_claims("Northwind's Tranche 2c carries a spread of 250 bps.")[0].figures
    ] == ["250 bps"]


BY_YEAR = table("($ in millions)", REVENUE_ROW, "| EBITDA | 50.0 | 61.0 |")
BY_YEAR_PROSE = "Northwind's revenue was $310.0M in FY2023 and $344.2M in FY2024."


@pytest.mark.parametrize(
    ("answer", "source"),
    [
        ("Northwind's revenue rose to $344.2M in FY2023 from $310.0M in FY2024.", BY_YEAR_PROSE),
        ("Northwind's revenue rose to $344.2M in FY2023 from $310.0M in FY2024.", BY_YEAR),
        ("Northwind's revenue fell from $344.2M in FY2023 to $310.0M in FY2024.", BY_YEAR),
        ("Northwind's revenue was $344.2M in FY2023 and $310.0M in FY2024.", BY_YEAR),
        ("In FY2023 Northwind's revenue was $344.2M and in FY2024 it was $310.0M.", BY_YEAR),
        ("Northwind's revenue was $344.2M and $310.0M in FY2023 and FY2024, respectively.", BY_YEAR),
        ("Northwind's FY2024 revenue was $344.2M and EBITDA was $50.0M.", BY_YEAR),
        ("Northwind's FY2024 revenue was $344.2M with EBITDA of $50.0M.", BY_YEAR),
        ("Northwind's EBITDA was $50.0M and revenue was $344.2M in FY2024.", BY_YEAR),
        ("Northwind's FY2024 revenue was $310.0M, up from FY2023 revenue of $344.2M.", BY_YEAR),
        ("| Metric | FY2023 |\n|---|---|\n| Northwind revenue | $344.2M |", BY_YEAR),
    ],
)
def test_a_figure_for_another_year_is_not_confirmed(answer, source):
    assert found(answer, source) is None


@pytest.mark.parametrize(
    "answer",
    [
        "Northwind's revenue was $310.0M in FY2023 and $344.2M in FY2024.",
        "Northwind's revenue rose to $344.2M in FY2024 from $310.0M in FY2023.",
        "Northwind's revenue rose from $310.0M in FY2023 to $344.2M in FY2024.",
        "Northwind's FY2024 revenue was $344.2M, up from $310.0M in FY2023.",
        "Northwind's FY2024 revenue was $344.2M versus FY2023 revenue of $310.0M.",
        "Northwind's revenue was $344.2M in FY2024, compared with $310.0M in FY2023.",
        "In FY2024, Northwind's revenue was $344.2M and EBITDA was $61.0M.",
        "Northwind's FY2024 revenue was $344.2M and EBITDA was $61.0M.",
        "Northwind's revenue was $344.2M and EBITDA was $61.0M in FY2024.",
        "Northwind's revenue was $310.0M and $344.2M in FY2023 and FY2024.",
        "Northwind's revenue was $344.2M in 2024.",
        "| Metric | FY2024 |\n|---|---|\n| Northwind revenue | $344.2M |",
    ],
)
def test_figures_for_their_own_years_are_still_confirmed(answer):
    assert found(answer, BY_YEAR) == "supported"


@pytest.mark.parametrize(
    ("answer", "source"),
    [
        ("Northwind's revenue was $344.2M in FY2024 and $310.0M in FY2023.", BY_YEAR_PROSE),
        (
            "Northwind's FY2024 revenue was $344.2M and EBITDA was $61.0M.",
            "Northwind's revenue was $344.2M in FY2024. Northwind's EBITDA was $61.0M.",
        ),
        (
            "Northwind's FY2024 revenue was $344.2M and its notes of $50.0M mature in 2027.",
            "Northwind's FY2024 revenue was $344.2M. Northwind's notes of $50.0M mature in 2027.",
        ),
        (
            "Northwind's leverage was 4.1x at December 31, 2024.",
            "At December 31, 2024, Northwind's leverage was 4.1x.",
        ),
    ],
)
def test_figures_and_dates_in_prose_are_still_confirmed(answer, source):
    assert found(answer, source) == "supported"


@pytest.mark.parametrize(
    "when",
    [
        "in H1 FY2024",
        "in FY2024 YTD",
        "in 2Q24",
        "in 1H24",
        "in the fourth quarter of fiscal 2024",
        "in the week ended June 30, 2024",
        "in FY2024 Q2",
        "in 2024 Q2",
        "in Q2 2024",
        "in June 2024",
        "for the month ended June 30, 2024",
        "for the quarter ended June 30, 2024",
        "in the six months ended June 30, 2024",
        "in the first half of 2024",
    ],
)
def test_a_part_of_the_year_does_not_confirm_the_year(when):
    source = f"Northwind's revenue was $344.2M {when}."
    for year in ("FY2024", "2024"):
        assert found(f"Northwind's revenue was $344.2M in {year}.", source) is None
    opening = f"{when[0].upper()}{when[1:]}, Northwind's revenue was $344.2M."
    assert found("Northwind's revenue was $344.2M in 2024.", opening) is None


def test_a_quarterly_figure_does_not_confirm_the_year():
    assert found(REVENUE, "Northwind's revenue per quarter was $344.2M in FY2024.") is None
    in_2024 = "Northwind's revenue was $344.2M in 2024."
    for head in ("| Metric | Q4 2023 | Q4 2024 |", "| Metric | 2023 YTD | 2024 YTD |"):
        assert found(in_2024, table("($ in millions)", REVENUE_ROW, head=head)) is None
    assert (
        found(
            in_2024,
            table(
                "($ in millions)\nThree months ended June 30", REVENUE_ROW, head="| Metric | 2023 | 2024 |"
            ),
        )
        is None
    )


@pytest.mark.parametrize(
    ("answer", "source"),
    [
        (REVENUE, "On March 3, 2025, Northwind reported FY2024 revenue of $344.2M."),
        (REVENUE, "Northwind's revenue was $344.2M for the fiscal year ended December 31, 2024."),
        ("Northwind's revenue was $344.2M in 2024.", "Northwind's revenue was $344.2M in FY2024."),
        (
            "Northwind's revenue was $344.2M in 2024.",
            table("($ in millions)", REVENUE_ROW, head="| Metric | 2023 | 2024 |"),
        ),
        ("Northwind's cash was $50.0M in 2024.", "At December 31, 2024, Northwind's cash was $50.0M."),
        ("Northwind's notes mature in 2026.", "Northwind's notes mature on April 3, 2026."),
        (
            "Northwind's notes of $50.0M mature in 2026.",
            "Northwind's notes of $50.0M mature on April 3, 2026.",
        ),
        ("Northwind's Q2 2024 revenue was $344.2M.", "Northwind's revenue was $344.2M in Q2 2024."),
        (
            "Northwind's revenue was $344.2M in the second quarter of 2024.",
            "Northwind's revenue was $344.2M in the second quarter of 2024.",
        ),
    ],
)
def test_the_whole_year_is_still_confirmed(answer, source):
    assert found(answer, source) == "supported"


MILLIONS = "($ in millions)"


@pytest.mark.parametrize(
    ("answer", "source"),
    [
        (
            "Northwind's EPS was $344.2M in FY2024.",
            table("(in millions, except per share amounts)", "| EPS | 310.0 | 344.2 |"),
        ),
        ("Northwind's EPS was $344.2M in FY2024.", table("(in millions)", "| EPS | 310.0 | 344.2 |")),
        (
            "Northwind's earnings per share were $344.2M in FY2024.",
            table(MILLIONS, "| Earnings per share | 310.0 | 344.2 |"),
        ),
        (REVENUE, table(MILLIONS, "| Revenue ($000) | 310.0 | 344.2 |")),
        (REVENUE, table(MILLIONS, "| Revenue (in thousands) | 310.0 | 344.2 |")),
        (
            REVENUE,
            table("", "| Revenue ($000) | 310.0 | 344.2 |", head="| Metric | FY2023 ($M) | FY2024 ($M) |"),
        ),
        ("Northwind's headcount was 344.2M in FY2024.", table(MILLIONS, "| Headcount | 310.0 | 344.2 |")),
        ("Northwind's margin was 344.2M in FY2024.", table(MILLIONS, "| Margin | 310.0 | 344.2 |")),
        ("Northwind's margin was $34.2M in FY2024.", table(MILLIONS, "| Margin (%) | 31.0 | 34.2 |")),
        (
            "Northwind's headcount was 344.2M.",
            table(MILLIONS, "| Northwind | 310.0 | 344.2 |", head="| Company | Revenue | Headcount |"),
        ),
    ],
)
def test_a_tables_scale_does_not_apply_to_every_row(answer, source):
    assert found(answer, source) is None


@pytest.mark.parametrize(
    ("answer", "source"),
    [
        (
            "Northwind's EPS was $4.20 in FY2024.",
            table("($ in millions, except per share amounts)", "| EPS | 3.80 | 4.20 |"),
        ),
        (REVENUE, table("($ in millions, except per share amounts)", REVENUE_ROW, "| EPS | 3.80 | 4.20 |")),
        ("Northwind's revenue was $344.2K in FY2024.", table(MILLIONS, "| Revenue ($000) | 310.0 | 344.2 |")),
        ("Northwind's headcount was 1,204 in FY2024.", table(MILLIONS, "| Headcount | 1,100 | 1,204 |")),
        ("Northwind's margin was 34.2% in FY2024.", table(MILLIONS, "| Margin (%) | 31.0 | 34.2 |")),
        ("Northwind's gross margin was $34.2M in FY2024.", table(MILLIONS, "| Gross margin | 31.0 | 34.2 |")),
        (
            "Northwind's revenue was $344.2M.",
            table(MILLIONS, "| Northwind | 344.2 | 1,204 |", head="| Company | Revenue | Headcount |"),
        ),
        (
            "| Item | FY2024 ($M) |\n|---|---|\n| Northwind EPS | 4.20 |",
            table(MILLIONS, "| EPS | 3.80 | 4.20 |"),
        ),
    ],
)
def test_a_tables_scale_still_applies_to_its_amounts(answer, source):
    assert found(answer, source) == "supported"


def test_which_rows_take_no_scale():
    for label in (
        "EPS",
        "Diluted EPS (GAAP)",
        "Dividends per share",
        "Headcount",
        "EBITDA margin",
        "Net leverage ratio",
        "Number of stores",
        "ROE",
    ):
        assert is_unscaled(label), label
    for label in (
        "Revenue",
        "Gross margin",
        "Employee costs",
        "Interest rate swaps",
        "Loans to employees",
        "Past due 30 days",
        "Shares outstanding",
    ):
        assert not is_unscaled(label), label


def test_earnings_in_pence_beside_amounts_in_millions():
    source = table("(£ in millions, except EPS in pence)", REVENUE_ROW, "| EPS | 38.0 | 42.0 |")
    assert found("Northwind's EPS was 42.0p in FY2024.", source) == "supported"
    assert found("Northwind's revenue was £344.2M in FY2024.", source) == "supported"
    assert found("Northwind's EPS was £42.0 in FY2024.", source) is None
    assert found("Northwind's EPS was £42.0M in FY2024.", source) is None


@pytest.mark.parametrize(
    ("answer", "source"),
    [
        ("leverage was 4.5x", "leverage was 3.5-4.5x"),
        ("leverage was 3.5x", "leverage was 3.5-4.5x"),
        ("leverage was 3.5x", "leverage was 3.5x to 4.5x"),
        ("margin was 12%", "margin was 10-12%"),
        ("margin was 10%", "margin was 10-12%"),
        ("margin was 10%", "margin ranged from 10% to 12%"),
        ("margin was 10% to 12%", "margin was 12% to 10%"),
        ("revenue was $340M", "revenue was $340-350M"),
        ("revenue was $340M", "revenue was $340M–$350M"),
        ("leverage was 4.5x", "leverage was >4.5x"),
        ("leverage was 4.5x", "leverage was ≥ 4.5x"),
        ("leverage was 4.5x", "leverage was <4.5x"),
        ("leverage was 4.5x", "leverage was ~4.5x"),
        ("leverage was 4.5x", "leverage was 4.5x+"),
        ("revenue was $344M", "revenue was up to $344M"),
        ("revenue was $344M", "revenue was as much as $344M"),
        ("leverage was >4.5x", "leverage was <4.5x"),
    ],
)
def test_a_range_or_a_limit_does_not_confirm_a_plain_figure(answer, source):
    assert found(f"Northwind's {answer}.", f"Northwind's {source}.") is None


@pytest.mark.parametrize(
    ("answer", "source"),
    [
        ("leverage was 3.5-4.5x", "leverage was 3.5-4.5x"),
        ("leverage was 3.5x to 4.5x", "leverage was 3.5-4.5x"),
        ("guidance is $340-350M", "guidance is $340-350M"),
        ("guidance is $340M to $350M", "guidance is $340–350M"),
        ("leverage was >4.5x", "leverage was >4.5x"),
        ("leverage was ~4.5x", "leverage was ~4.5x"),
        ("leverage was 4.5x+", "leverage was 4.5x+"),
        ("revenue was up to $344M", "revenue was up to $344M"),
        ("margin was 10%", "margin fell from 12% to 10%"),
        ("margin was 12%", "margin improved 200 bps to 12%"),
        ("margin was 12%", "margin rose 2% to 12%"),
        ("leverage was 4.5x", "leverage was 4.5x"),
        ("margin was 12%", "margin was 12% - the best in five years"),
    ],
)
def test_the_same_range_limit_or_level_is_still_confirmed(answer, source):
    assert found(f"Northwind's {answer}.", f"Northwind's {source}.") == "supported"


def test_a_quoted_line_is_not_a_limit():
    assert found("Northwind's cash was $50.0M.", "Northwind's cash:\n> $50.0M") == found(
        "Northwind's cash was $50.0M.", "Northwind's cash:\n$50.0M"
    )


@pytest.mark.parametrize(
    ("answer", "source"),
    [
        ("Northwind's revenue was $310M.", "Northwind's revenue was $344.2M versus $310M."),
        ("Northwind's revenue was $310M.", "Northwind's revenue was $344.2M vs. $310M."),
        ("Northwind's revenue was $310M.", "Northwind's revenue was $344.2M (vs $310M)."),
        (
            "Northwind's revenue was $310M in FY2024.",
            "Northwind's revenue was $344.2M in FY2024 versus $310M.",
        ),
        ("Northwind's revenue was $344.2M.", "Northwind's run-rate revenue was $344.2M."),
        ("Northwind's revenue was $344.2M.", "Northwind's revenue run-rate was $344.2M."),
        ("Northwind's revenue was $344.2M.", table(MILLIONS, "| Revenue run-rate | 310.0 | 344.2 |")),
        (REVENUE, "Northwind's run-rate revenue was $344.2M in FY2024."),
        (REVENUE, "Northwind's run rate revenue was $344.2M in FY2024."),
        (REVENUE, "Northwind's revenue run-rate was $344.2M in FY2024."),
        (REVENUE, table(MILLIONS, "| Revenue run-rate | 310.0 | 344.2 |")),
        (REVENUE, table(MILLIONS, REVENUE_ROW, head="| Metric | FY2023 run-rate | FY2024 run-rate |")),
        (REVENUE, "Northwind's revenue was $344.2M in FY2024 before restatement."),
        (REVENUE, "Northwind's revenue was $344.2M in FY2024 prior to the restatement."),
        (
            REVENUE,
            "Northwind's revenue was $344.2M in FY2024, the rumor went, but the actual figure was $290M.",
        ),
        (REVENUE, "Northwind's revenue was $344.2M in FY2024, later restated to $290M."),
        (REVENUE, "Northwind's revenue was $344.2M in FY2024 on a pro forma basis."),
        (REVENUE, "Northwind's revenue was $344.2M in FY2024 at constant currency."),
        (REVENUE, "Northwind's revenue was $344.2M in FY2024 on an annualized basis."),
    ],
)
def test_a_compared_or_qualified_figure_does_not_confirm_the_metric(answer, source):
    assert found(answer, source) is None


@pytest.mark.parametrize(
    ("answer", "source"),
    [
        ("Northwind's revenue was $344.2M.", "Northwind's revenue was $344.2M versus $310M."),
        ("Northwind's revenue was $344.2M versus $310M.", "Northwind's revenue was $344.2M versus $310M."),
        (
            "Northwind's revenue was $310M in FY2023.",
            "Northwind's revenue was $344.2M in FY2024 versus $310M in FY2023.",
        ),
        (
            "Northwind's FY2024 revenue was $344.2M versus FY2023 revenue of $310.0M.",
            "Northwind's revenue was $344.2M in FY2024 versus $310.0M in FY2023.",
        ),
        (
            "Northwind's run-rate revenue was $344.2M in FY2024.",
            "Northwind's run-rate revenue was $344.2M in FY2024.",
        ),
        (
            "Northwind's revenue was $344.2M in FY2024 before restatement.",
            "Northwind's revenue was $344.2M in FY2024 before restatement.",
        ),
        (REVENUE, "Northwind's revenue was $344.2M in FY2024, but costs rose."),
    ],
)
def test_the_metric_itself_is_still_confirmed(answer, source):
    assert found(answer, source) == "supported"


@pytest.mark.parametrize(
    ("answer", "source"),
    [
        ("revenue was $1B", "revenue was $1.49B"),
        ("revenue was $1B", "revenue was $0.5B"),
        ("leverage was 4x", "leverage was 3.5x"),
        ("leverage was 4x", "leverage was 4.4x"),
    ],
)
def test_a_coarse_rounding_is_left_to_the_checker(answer, source):
    assert found(f"Northwind's {answer}.", f"Northwind's {source}.") is None


@pytest.mark.parametrize(
    ("answer", "source"),
    [
        ("leverage was 4.1x", "leverage was 4.08x"),
        ("leverage was 4x", "leverage was 4.1x"),
        ("leverage was 4x", "leverage was 4x"),
        ("leverage was about 4x", "leverage was 4.4x"),
        ("revenue was $1.2B", "revenue was $1.249B"),
        ("revenue was $1.0B", "revenue was $951M"),
        ("revenue was $344M", "revenue was $344.2M"),
        ("margin was 20%", "margin was 19.6%"),
        ("margin was 0.5%", "margin was 0.5%"),
        ("margin was 0%", "margin was 0%"),
    ],
)
def test_ordinary_rounding_is_still_confirmed(answer, source):
    assert found(f"Northwind's {answer}.", f"Northwind's {source}.") == "supported"


GROWTH_SOURCE = "Northwind's revenue was $200M in FY2023. Northwind's revenue was $250M in FY2024."
GROWTH = "Northwind's revenue was $200M in FY2023 and $250M in FY2024, up 25%"


@pytest.mark.parametrize(
    "tail",
    [
        " vs. guidance",
        " vs guidance",
        " versus budget",
        " vs. plan",
        " vs. the street",
        " against management's plan",
        " compared with peers",
        " relative to the sector",
        " vs. $200M guidance",
        " vs. the FY2024 budget",
        " in total vs. budget",
        " vs. last year's guidance",
        " vs. comparable companies",
        " vs. comparables",
        " vs. FY2024 plan levels",
    ],
)
def test_growth_over_time_does_not_confirm_a_change_against_something_else(tail):
    assert found(f"{GROWTH}{tail}.", GROWTH_SOURCE) is None


def test_guidance_named_earlier_in_the_sentence_is_still_something_else():
    assert found(f"Guidance was raised as {GROWTH} vs. guidance.", GROWTH_SOURCE) is None


@pytest.mark.parametrize(
    "tail",
    [
        "",
        " vs. FY2023",
        " vs. the same period a year earlier",
        " vs. the prior fiscal year",
        " vs. the prior-year period",
        " vs. the year-ago period",
        " vs. the year-earlier figure",
        " vs. the comparable period",
        " vs. the corresponding period",
        " vs. the preceding year",
        " vs. last fiscal year",
        " vs. this time last year",
        " vs. the twelve months before",
        " vs. FY2023 levels",
        " vs. FY2023 actuals",
        " vs. the prior year's revenue",
        " vs. pcp",
    ],
)
def test_growth_over_time_is_still_worked_out(tail):
    assert found(f"{GROWTH}{tail}.", GROWTH_SOURCE) == "calculated"
