from __future__ import annotations

from session_svc.claims.evidence.sources import Source


def _src(text: str, ref: str = "doc-bench#0") -> Source:
    return Source(
        server="docs",
        object_ref=ref,
        task_id="t_bench",
        title="Benchmark Source",
        text=text,
        label_id=1,
        doc=f"docs:{ref.split('#')[0]}",
    )


_CREDIT_MEMO = (
    "The borrower maintains a Revolving Credit Facility ($150M) with a commitment fee (50 bps) "
    "and available liquidity ($85M), providing covenant headroom (12.4%). "
    "Northwind Logistics completed the Q3 acquisition, taking net leverage to 4.1x. "
    "Management targets 3.5x by the end of 2027. "
    "Capital expenditures totaled $42.5M in FY2025, down from $48.0M in FY2024. "
    "Cash on hand was $35M and undrawn revolver availability was $50M."
)


_TERM_SHEET = (
    "Term Loan B ($500M) matures on June 30, 2029 and bears interest at SOFR + 375 bps with a 0.75% SOFR floor. "
    "Original issue discount is 1.5% (98.5% issue price). "
    "The Senior Secured Notes ($300 million) carry a 6.50% fixed coupon and a 2-year no-call period. "
    "Scheduled amortization is 1.0% per annum payable quarterly. "
    "A springing first-lien net leverage covenant of 5.25x applies when revolver utilization exceeds 35%."
)


_COVENANT_CERT = (
    "Compliance Certificate for the fiscal quarter ended December 31, 2025. "
    "Consolidated net leverage ratio stood at 4.10x against the maximum permitted leverage covenant of 4.50x. "
    "Interest coverage ratio was 3.40x against the minimum requirement of 2.50x. "
    "Minimum liquidity was $62.0M versus the $25.0M floor. "
    "An Event of Default occurs if consolidated net leverage exceeds 5.0x. "
    "The default interest rate is 2.0% above the applicable margin. "
    "The Borrower shall not permit the Leverage Ratio to exceed 4.50x on any test date."
)


_TABLE_10K_M = (
    "Consolidated Financial Summary ($ in millions)\n"
    "| Metric | FY2023 | FY2024 | FY2025 | YoY Change |\n"
    "| --- | --- | --- | --- | --- |\n"
    "| Revenue | 285.0 | 310.0 | 344.0 | +11.0% |\n"
    "| Gross Profit | 148.2 | 162.8 | 182.3 | +12.0% |\n"
    "| Adjusted EBITDA | 66.0 | 74.5 | 84.0 | +12.8% |\n"
    "| Net Income | 18.4 | 21.2 | (12.5) | -159.0% |\n"
    "| Total Debt | 390.0 | 372.0 | 344.4 | -7.4% |\n"
    "| Cash and Equivalents | 41.0 | 46.5 | 52.0 | +11.8% |\n"
    "| Net Leverage | 4.60x | 4.30x | 4.10x | -0.20x |"
)


_TABLE_10K_K = (
    "Condensed Operating Statement ($ in '000s)\n"
    "| Line Item | Q3 2025 | Q4 2025 |\n"
    "| --- | --- | --- |\n"
    "| Net Sales | 82,400 | 88,600 |\n"
    "| Operating Income | 14,200 | 16,500 |\n"
    "| Interest Expense | 5,100 | 4,900 |"
)


_TABLE_10K_000S = (
    "Amounts in $000s\n"
    "| Category | FY2024 | FY2025 |\n"
    "| --- | --- | --- |\n"
    "| Revenue | 310,000 | 344,000 |\n"
    "| EBITDA | 74,500 | 84,000 |"
)


_TABLE_MIXED_UNITS = (
    "Credit Metrics Summary ($ in millions)\n"
    "| Borrower | Debt | Margin (%) | Spread (bps) | Leverage (x) |\n"
    "| --- | --- | --- | --- | --- |\n"
    "| Northwind | 344.0 | 24.4 | 350 | 4.1 |\n"
    "| Harbor | 215.0 | 18.2 | 275 | 3.2 |"
)


_TABLE_EUR = (
    "European Holdings Group (€ in millions)\n"
    "| Metric | FY2024 | FY2025 |\n"
    "| --- | --- | --- |\n"
    "| Revenue | 420.0 | 465.0 |\n"
    "| EBITDA | 92.0 | 104.5 |"
)


_BANK_DECK = (
    "Q4 2025 Investor Update:\n"
    "- Full-year revenue reached $1.18 billion, up 9.4% YoY.\n"
    "- Net leverage ended the quarter at 4.08x, improving from 4.45x a year ago.\n"
    "- Cold-chain EBITDA margin expanded to 18.2 percent.\n"
    "- Management identified $25M of annual run-rate cost synergies by 2027.\n"
    "- Revenue¹ was $344¹ million in Q4 2025; headcount stood at 1,204."
)


_CREDIT_TERMS_SRC = (
    "An Event of Default occurs if consolidated net leverage exceeds 5.0x. "
    "The default interest rate is 2.0% above the applicable margin. "
    "Historical default rate is 0.5%. "
    "Non-GAAP Adjusted EBITDA was $84M in FY2025. "
    "Non-current debt totaled $344M at year-end. "
    "Non-cash stock-based compensation was $11.5M. "
    "Non-performing loans totaled $45M. "
    "The notes carry a 2-year no-call period. "
    "Excluding one-time charges, Adjusted EBITDA was $84M."
)
