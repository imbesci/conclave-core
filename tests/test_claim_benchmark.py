"""Hand-marked benchmark of realistic financial claim/source pairs across credit memos, term sheets, covenant
certificates, 10-K tables, multi-year tables, bank decks, emails, brackets, currencies, ranges, bps, ratios,
dates, negations, and credit terms (including every example from the review findings).

Ground-truth marks ("supported", "wrong", "checker") are assigned strictly by what a careful analyst would judge,
before evaluating the rules. Two hard limits hold:
  1. Zero "wrong" claims may pass by rule.
  2. At least 90% of plainly "supported" claims must pass by rule.
Uncertain ("checker") claims are expected to defer to the checker agent (never auto-pass wrong facts), and
recheck() after the checker must not overrule correct answers due to lost table headers or parenthetical prose.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Literal

from session_svc.claims.evidence.sources import Source
from session_svc.claims.ready_source.preparing import ready
from session_svc.claims.rechecking import recheck
from session_svc.claims.rule_check import check_by_rule
from session_svc.claims.splitting import split_claims

Mark = Literal["supported", "wrong", "checker"]


@dataclass(frozen=True)
class Case:
    id: str
    category: str
    mark: Mark
    claim: str
    source: str
    include_fenced: bool = False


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

BENCHMARK_CASES: tuple[Case, ...] = (
    Case("cm_01", "credit_memo", "supported", "The Revolving Credit Facility is $150M.", _CREDIT_MEMO),
    Case("cm_02", "credit_memo", "supported", "The commitment fee is 50 bps.", _CREDIT_MEMO),
    Case("cm_03", "credit_memo", "supported", "Available liquidity is $85M.", _CREDIT_MEMO),
    Case("cm_04", "credit_memo", "supported", "Covenant headroom is 12.4%.", _CREDIT_MEMO),
    Case("cm_05", "credit_memo", "supported", "Net leverage is 4.1x after the Q3 acquisition.", _CREDIT_MEMO),
    Case("cm_06", "credit_memo", "supported", "Management targets 3.5x leverage by 2027.", _CREDIT_MEMO),
    Case("cm_07", "credit_memo", "supported", "Capital expenditures totaled $42.5M in FY2025.", _CREDIT_MEMO),
    Case("cm_08", "credit_memo", "supported", "Cash on hand was $35M.", _CREDIT_MEMO),
    Case("cm_09", "credit_memo", "supported", "Undrawn revolver availability was $50M.", _CREDIT_MEMO),
    Case("cm_10", "credit_memo", "wrong", "The Revolving Credit Facility is $175M.", _CREDIT_MEMO),
    Case("cm_11", "credit_memo", "wrong", "Available liquidity is $150M.", _CREDIT_MEMO),
    Case("cm_12", "credit_memo", "wrong", "Capital expenditures totaled $42.5M in FY2024.", _CREDIT_MEMO),
    Case("cm_13", "credit_memo", "wrong", "Cash on hand was $50M.", _CREDIT_MEMO),
    Case(
        "cm_14",
        "credit_memo",
        "checker",
        "Total liquidity of $85M consists of cash and revolver availability.",
        _CREDIT_MEMO,
    ),
    Case("ts_01", "term_sheet", "supported", "Term Loan B is $500M.", _TERM_SHEET),
    Case("ts_02", "term_sheet", "supported", "Term Loan B matures on June 30, 2029.", _TERM_SHEET),
    Case("ts_03", "term_sheet", "supported", "Term Loan B carries a 0.75% SOFR floor.", _TERM_SHEET),
    Case("ts_04", "term_sheet", "supported", "Original issue discount is 1.5%.", _TERM_SHEET),
    Case("ts_05", "term_sheet", "supported", "The Senior Secured Notes total $300M.", _TERM_SHEET),
    Case("ts_06", "term_sheet", "supported", "The Senior Secured Notes carry a 6.50% coupon.", _TERM_SHEET),
    Case("ts_07", "term_sheet", "supported", "Scheduled amortization is 1.0% per annum.", _TERM_SHEET),
    Case("ts_08", "term_sheet", "supported", "The springing leverage covenant is 5.25x.", _TERM_SHEET),
    Case("ts_09", "term_sheet", "wrong", "Term Loan B matures in 2028.", _TERM_SHEET),
    Case("ts_10", "term_sheet", "wrong", "The Senior Secured Notes carry a 3.75% coupon.", _TERM_SHEET),
    Case(
        "ts_11",
        "term_sheet",
        "wrong",
        "The springing leverage covenant triggers below 35% utilization.",
        _TERM_SHEET,
    ),
    Case(
        "ts_12",
        "term_sheet",
        "checker",
        "All-in initial coupon exceeds 4.50% given the SOFR floor and 375 bps spread.",
        _TERM_SHEET,
    ),
    Case("cc_01", "covenant_cert", "supported", "Consolidated net leverage ratio was 4.10x.", _COVENANT_CERT),
    Case(
        "cc_02",
        "covenant_cert",
        "supported",
        "The maximum permitted leverage covenant is 4.50x.",
        _COVENANT_CERT,
    ),
    Case("cc_03", "covenant_cert", "supported", "Interest coverage ratio was 3.40x.", _COVENANT_CERT),
    Case(
        "cc_04",
        "covenant_cert",
        "supported",
        "Minimum interest coverage requirement is 2.50x.",
        _COVENANT_CERT,
    ),
    Case("cc_05", "covenant_cert", "supported", "Minimum liquidity was $62.0M.", _COVENANT_CERT),
    Case("cc_06", "covenant_cert", "supported", "The liquidity floor is $25.0M.", _COVENANT_CERT),
    Case(
        "cc_07",
        "covenant_cert",
        "supported",
        "The certificate covers the quarter ended 31 December 2025.",
        _COVENANT_CERT,
    ),
    Case("cc_08", "covenant_cert", "wrong", "Consolidated net leverage ratio was 4.50x.", _COVENANT_CERT),
    Case("cc_09", "covenant_cert", "wrong", "Interest coverage ratio was 2.50x.", _COVENANT_CERT),
    Case(
        "cc_10",
        "covenant_cert",
        "wrong",
        "Northwind is in compliance with its 4.5x leverage covenant.",
        "Northwind is not in compliance with its 4.5x leverage covenant.",
    ),
    Case("cc_11", "covenant_cert", "wrong", "The maximum leverage covenant is above 4.50x.", _COVENANT_CERT),
    Case(
        "cc_12",
        "covenant_cert",
        "checker",
        "The borrower must keep leverage at or below 4.50x.",
        "The Borrower shall not permit the Leverage Ratio to exceed 4.50x on any test date.",
    ),
    Case("t10_01", "10k_tables", "supported", "FY2025 revenue was $344.0M.", _TABLE_10K_M),
    Case("t10_02", "10k_tables", "supported", "FY2025 Adjusted EBITDA was $84.0M.", _TABLE_10K_M),
    Case("t10_03", "10k_tables", "supported", "FY2025 gross profit was $182.3M.", _TABLE_10K_M),
    Case("t10_04", "10k_tables", "supported", "FY2025 total debt was $344.4M.", _TABLE_10K_M),
    Case("t10_05", "10k_tables", "supported", "FY2025 cash and equivalents were $52.0M.", _TABLE_10K_M),
    Case("t10_06", "10k_tables", "supported", "Q4 2025 net sales were $88.6M.", _TABLE_10K_K),
    Case("t10_07", "10k_tables", "supported", "Q4 2025 operating income was $16.5M.", _TABLE_10K_K),
    Case("t10_08", "10k_tables", "supported", "FY2025 revenue was $344M.", _TABLE_10K_000S),
    Case("t10_09", "10k_tables", "supported", "FY2025 EBITDA was $84M.", _TABLE_10K_000S),
    Case("t10_10", "10k_tables", "supported", "Northwind margin was 24.4%.", _TABLE_MIXED_UNITS),
    Case("t10_11", "10k_tables", "supported", "Northwind spread was 350 bps.", _TABLE_MIXED_UNITS),
    Case("t10_12", "10k_tables", "supported", "Northwind leverage was 4.1x.", _TABLE_MIXED_UNITS),
    Case("t10_13", "10k_tables", "wrong", "FY2025 revenue was $344.0B.", _TABLE_10K_M),
    Case("t10_14", "10k_tables", "wrong", "Northwind spread was 350%.", _TABLE_MIXED_UNITS),
    Case(
        "t10_15",
        "10k_tables",
        "wrong",
        "| Metric | Value |\n| --- | --- |\n| Autumn | 50 |",
        "Autumn is 50 million.",
    ),
    Case(
        "t10_16",
        "10k_tables",
        "wrong",
        "| Metric Value | Description |\n| --- | --- |\n| $999M | FY2026 EBITDA |",
        "FY2026 EBITDA was $344M.",
    ),
    Case("my_01", "multi_year_tables", "supported", "FY2023 revenue was $285.0M.", _TABLE_10K_M),
    Case("my_02", "multi_year_tables", "supported", "FY2024 revenue was $310.0M.", _TABLE_10K_M),
    Case("my_03", "multi_year_tables", "supported", "FY2024 Adjusted EBITDA was $74.5M.", _TABLE_10K_M),
    Case("my_04", "multi_year_tables", "supported", "FY2025 net leverage was 4.10x.", _TABLE_10K_M),
    Case("my_05", "multi_year_tables", "supported", "FY2024 net leverage was 4.30x.", _TABLE_10K_M),
    Case("my_06", "multi_year_tables", "supported", "FY2023 net leverage was 4.60x.", _TABLE_10K_M),
    Case("my_07", "multi_year_tables", "supported", "Q3 2025 interest expense was $5.1M.", _TABLE_10K_K),
    Case("my_08", "multi_year_tables", "supported", "FY2024 European revenue was €420.0M.", _TABLE_EUR),
    Case("my_09", "multi_year_tables", "wrong", "FY2024 revenue was $344.0M.", _TABLE_10K_M),
    Case("my_10", "multi_year_tables", "wrong", "FY2025 revenue was $310.0M.", _TABLE_10K_M),
    Case("my_11", "multi_year_tables", "wrong", "FY2023 net leverage was 4.10x.", _TABLE_10K_M),
    Case("my_12", "multi_year_tables", "wrong", "Q3 2025 operating income was $16.5M.", _TABLE_10K_K),
    Case("my_13", "multi_year_tables", "wrong", "FY2025 Adjusted EBITDA was $344.0M.", _TABLE_10K_M),
    Case(
        "my_14",
        "multi_year_tables",
        "checker",
        "Revenue grew consistently every year from $285.0M in FY2023 to $344.0M in FY2025.",
        _TABLE_10K_M,
    ),
    Case("bd_01", "bank_decks", "supported", "Full-year revenue was $1.18 billion.", _BANK_DECK),
    Case("bd_02", "bank_decks", "supported", "Full-year revenue was $1.2B.", _BANK_DECK),
    Case("bd_03", "bank_decks", "supported", "Revenue rose 9.4% YoY.", _BANK_DECK),
    Case("bd_04", "bank_decks", "supported", "Net leverage ended the quarter at 4.1x.", _BANK_DECK),
    Case("bd_05", "bank_decks", "supported", "Cold-chain EBITDA margin was 18.2%.", _BANK_DECK),
    Case("bd_06", "bank_decks", "supported", "Annual cost synergies are $25M by 2027.", _BANK_DECK),
    Case("bd_07", "bank_decks", "supported", "Q4 2025 revenue was $344M.", _BANK_DECK),
    Case("bd_08", "bank_decks", "supported", "Headcount stood at 1,204.", _BANK_DECK),
    Case("bd_09", "bank_decks", "wrong", "Revenue fell 9.4% YoY.", _BANK_DECK),
    Case("bd_10", "bank_decks", "wrong", "Net leverage ended the quarter at 4.12x.", _BANK_DECK),
    Case("bd_11", "bank_decks", "wrong", "Full-year revenue was $1.18M.", _BANK_DECK),
    Case("bd_12", "bank_decks", "checker", "Net leverage declined by 0.37x over the past year.", _BANK_DECK),
    Case(
        "em_01",
        "emails",
        "supported",
        "Available liquidity ($85M) is comfortable.",
        "Available liquidity is $85M.",
    ),
    Case(
        "em_02",
        "emails",
        "supported",
        "FY2025 revenue was $344M.",
        "Revenue was $310M in FY2024 and $344M in FY2025.",
    ),
    Case(
        "em_03",
        "emails",
        "supported",
        "FY2024 revenue was $310M.",
        "Revenue was $310M in FY2024 and $344M in FY2025.",
    ),
    Case(
        "em_04",
        "emails",
        "supported",
        "Northwind debt is $344M.",
        "Northwind debt is $344M and cash is $12M.",
    ),
    Case(
        "em_05", "emails", "supported", "Northwind cash is $12M.", "Northwind debt is $344M and cash is $12M."
    ),
    Case(
        "em_06",
        "emails",
        "wrong",
        "FY2024 revenue was $344M.",
        "Revenue was $310M in FY2024 and $344M in FY2025.",
    ),
    Case(
        "em_07",
        "emails",
        "wrong",
        "Summary:\n```\nNorthwind leverage is 9.9x and EBITDA is $999M.\n```",
        _CREDIT_MEMO,
        include_fenced=True,
    ),
    Case(
        "em_08",
        "emails",
        "wrong",
        "Summary:\n~~~\nNorthwind leverage is 9.9x.",
        _CREDIT_MEMO,
        include_fenced=True,
    ),
    Case(
        "em_09",
        "emails",
        "checker",
        "As discussed on the call, management remains constructive on 2027 deleveraging.",
        _CREDIT_MEMO,
    ),
    Case(
        "em_10",
        "emails",
        "checker",
        "Leverage improved after the acquisition and should keep trending down toward 3.5x.",
        _CREDIT_MEMO,
    ),
    Case(
        "br_01",
        "brackets",
        "supported",
        "Term Loan B is $500M.",
        "Borrower closed a Term Loan B ($500M) due 2029.",
    ),
    Case(
        "br_02",
        "brackets",
        "supported",
        "EBITDA margin is 24.4%.",
        "Borrower reported strong EBITDA margin (24.4%) in Q4.",
    ),
    Case(
        "br_03",
        "brackets",
        "supported",
        "Net leverage is 4.1x.",
        "Consolidated net leverage (4.10x) improved in Q4.",
    ),
    Case("br_04", "brackets", "supported", "Net income was -$50M.", "Net Income: ($50M)."),
    Case("br_05", "brackets", "supported", "FY2025 net income was -$12.5M.", _TABLE_10K_M),
    Case(
        "br_06", "brackets", "supported", "Free cash flow was -$12.5M.", "Free cash flow was ($12.5) million."
    ),
    Case(
        "br_07",
        "brackets",
        "supported",
        "Operating loss was -$18.2M.",
        "Operating loss ($18.2M) widened in Q4.",
    ),
    Case(
        "br_08",
        "brackets",
        "supported",
        "Net cash used in operating activities was -$14.2M.",
        "Net cash used in operating activities ($14.2M).",
    ),
    Case("br_09", "brackets", "wrong", "Net income was $50M.", "Net Income: ($50M)."),
    Case("br_10", "brackets", "wrong", "FY2025 net income was $12.5M.", _TABLE_10K_M),
    Case("br_11", "brackets", "wrong", "Free cash flow was $12.5M.", "Free cash flow was ($12.5) million."),
    Case(
        "br_12", "brackets", "wrong", "Operating loss was $18.2M.", "Operating loss ($18.2M) widened in Q4."
    ),
    Case("br_13", "brackets", "wrong", "The Revolving Credit Facility is -$150M.", _CREDIT_MEMO),
    Case("br_14", "brackets", "checker", "Northwind debt is $344M.", "Northwind debt was $344M ($12M cash)."),
    Case("cu_01", "currencies", "supported", "Debt is $100M.", "Debt is USD 100 million."),
    Case("cu_02", "currencies", "supported", "FY2025 European revenue was €465.0M.", _TABLE_EUR),
    Case("cu_03", "currencies", "supported", "FY2025 European EBITDA was EUR 104.5 million.", _TABLE_EUR),
    Case(
        "cu_04", "currencies", "supported", "UK facility size is £75M.", "UK facility size is GBP 75 million."
    ),
    Case("cu_05", "currencies", "supported", "Japanese debt is ¥100M.", "Japanese debt is JPY 100 million."),
    Case("cu_06", "currencies", "supported", "Swiss tranche is CHF 50M.", "Swiss tranche is CHF 50 million."),
    Case("cu_07", "currencies", "wrong", "Debt is $100M.", "Debt is ¥100M."),
    Case("cu_08", "currencies", "wrong", "Debt is $100M.", "Debt is €100M."),
    Case("cu_09", "currencies", "wrong", "FY2025 revenue was €344.0M.", _TABLE_10K_M),
    Case("cu_10", "currencies", "wrong", "FY2025 European revenue was $465.0M.", _TABLE_EUR),
    Case(
        "cu_11",
        "currencies",
        "wrong",
        "EBITDA guidance upper bound is €350M.",
        "Guidance for FY26 EBITDA is $340–350M.",
    ),
    Case(
        "cu_12", "currencies", "checker", "Revenue was approximately $500M at current FX rates.", _TABLE_EUR
    ),
    Case(
        "rg_01",
        "ranges",
        "supported",
        "FY26 EBITDA guidance is $340M to $350M.",
        "Guidance for FY26 EBITDA is $340–350M.",
    ),
    Case(
        "rg_02",
        "ranges",
        "supported",
        "Lower end of FY26 EBITDA guidance is $340M.",
        "Guidance for FY26 EBITDA is $340–350M.",
    ),
    Case(
        "rg_03",
        "ranges",
        "supported",
        "Upper end of FY26 EBITDA guidance is $350M.",
        "Guidance for FY26 EBITDA is $340–350M.",
    ),
    Case(
        "rg_04", "ranges", "supported", "Target leverage is 3.0x to 3.5x.", "Target leverage is 3.0 to 3.5x."
    ),
    Case(
        "rg_05",
        "ranges",
        "supported",
        "Margin guidance is 14% to 16%.",
        "Margin guidance is 14%–16% for FY26.",
    ),
    Case(
        "rg_06",
        "ranges",
        "supported",
        "Pricing spread is 250 bps to 300 bps.",
        "Pricing spread ranges from 250–300 bps.",
    ),
    Case(
        "rg_07", "ranges", "wrong", "FY26 EBITDA guidance is $345M.", "Guidance for FY26 EBITDA is $340–350M."
    ),
    Case("rg_08", "ranges", "wrong", "Target leverage is 4.0x.", "Target leverage is 3.0 to 3.5x."),
    Case("rg_09", "ranges", "wrong", "Margin guidance is 18%.", "Margin guidance is 14%–16% for FY26."),
    Case(
        "rg_10",
        "ranges",
        "checker",
        "Midpoint of FY26 EBITDA guidance is $345M.",
        "Guidance for FY26 EBITDA is $340–350M.",
    ),
    Case("bp_01", "bps_ratios", "supported", "The spread widened by 0.45%.", "The spread widened 45 bps."),
    Case("bp_02", "bps_ratios", "supported", "Margin widened 1.2pp.", "Margin widened 120 basis points."),
    Case(
        "bp_03",
        "bps_ratios",
        "supported",
        "Interest coverage is 4.1 times.",
        "Interest coverage ratio is 4.1x.",
    ),
    Case("bp_04", "bps_ratios", "supported", "Leverage is 4.1 turns.", "Net leverage is 4.1x."),
    Case("bp_05", "bps_ratios", "supported", "Operating margin is 18.2%.", "operating_margin: 0.182"),
    Case("bp_06", "bps_ratios", "supported", "Harbor spread is 2.75%.", _TABLE_MIXED_UNITS),
    Case("bp_07", "bps_ratios", "wrong", "Default rate is 12%.", "Facility has 12 lenders."),
    Case("bp_08", "bps_ratios", "wrong", "Revenue was $344B.", "Fee was $344."),
    Case("bp_09", "bps_ratios", "wrong", "Revenue was $344M.", "Revenue was 344."),
    Case("bp_10", "bps_ratios", "wrong", "Revenue was 344.", "Revenue was $344M."),
    Case("bp_11", "bps_ratios", "wrong", "Dividend yield is 18.2%.", "Dividend is $0.182 per share."),
    Case(
        "bp_12",
        "bps_ratios",
        "checker",
        "Spread narrowed by 50 bps relative to the prior refinancing.",
        "Spread is 350 bps compared to 400 bps previously.",
    ),
    Case(
        "dt_01",
        "dates",
        "supported",
        "The credit agreement matured on 31 December 2026.",
        "The credit agreement matures as at December 31, 2026.",
    ),
    Case("dt_02", "dates", "supported", "Audit report is dated Dec 2026.", "Audit report date: 2026-12-31."),
    Case(
        "dt_03",
        "dates",
        "supported",
        "Earnings recovery is expected in 2027.",
        "Management expects earnings recovery in Q2 2027.",
    ),
    Case(
        "dt_04",
        "dates",
        "supported",
        "Earnings were reported for Q3 2026.",
        "Earnings results for 3Q26 were released.",
    ),
    Case(
        "dt_05",
        "dates",
        "supported",
        "Revenue guidance applies to FY26.",
        "Revenue guidance applies to fiscal 2026.",
    ),
    Case(
        "dt_06",
        "dates",
        "wrong",
        "Earnings recovery is expected in Q2 2027.",
        "Management expects earnings recovery sometime in 2027.",
    ),
    Case(
        "dt_07",
        "dates",
        "wrong",
        "The senior revolver matures in 2028.",
        "The Los Angeles Olympics take place in 2028.",
    ),
    Case("dt_08", "dates", "wrong", "Bond issuance closed in H1 2026.", "Bond issuance closed in H2 2026."),
    Case("dt_09", "dates", "wrong", "Management targets 3.5x by 2028.", _CREDIT_MEMO),
    Case("dt_10", "dates", "checker", "Closing occurred on 4 March 2026.", "Closing date: 03/04/2026."),
    Case(
        "ng_01",
        "negations_polarity",
        "wrong",
        "Northwind cash is $344M.",
        "Northwind debt is $344M and cash is $12M.",
    ),
    Case("ng_02", "negations_polarity", "wrong", "Net revenue was $344M.", "Net debt was $344M."),
    Case(
        "ng_03", "negations_polarity", "wrong", "Adjusted net income was $84M.", "Adjusted EBITDA was $84M."
    ),
    Case("ng_04", "negations_polarity", "wrong", "Gross leverage is 4.1x.", "Net leverage is 4.1x."),
    Case("ng_05", "negations_polarity", "wrong", "Gross margin was 18%.", "Net margin was 18%."),
    Case(
        "ng_06",
        "negations_polarity",
        "wrong",
        "Leverage must stay above 4.5x.",
        "Leverage must stay below 4.5x.",
    ),
    Case(
        "ng_07",
        "negations_polarity",
        "wrong",
        "The borrower breached its 4.5x leverage covenant.",
        "The borrower did not breach its 4.5x leverage covenant.",
    ),
    Case(
        "ng_08",
        "negations_polarity",
        "wrong",
        "An Event of Default occurred under the 5.0x covenant.",
        "No Event of Default has occurred under the 5.0x covenant.",
    ),
    Case(
        "ng_09",
        "negations_polarity",
        "wrong",
        "Northwind's Term Loan is $150M.",
        "Northwind's Revolving Credit Facility is $150M.",
    ),
    Case(
        "ng_10",
        "negations_polarity",
        "checker",
        "The borrower did not breach its 4.5x leverage covenant.",
        "The borrower did not breach its 4.5x leverage covenant.",
    ),
    Case(
        "ng_11",
        "negations_polarity",
        "checker",
        "The borrower is not in compliance with the 4.5x covenant.",
        "Northwind is not in compliance with its 4.5x leverage covenant.",
    ),
    Case(
        "ng_12",
        "negations_polarity",
        "checker",
        "No debt matures in 2026.",
        "The borrower has no debt maturing in 2026.",
    ),
    Case(
        "ct_01",
        "credit_terms",
        "supported",
        "An Event of Default occurs above 5.0x net leverage.",
        _CREDIT_TERMS_SRC,
    ),
    Case("ct_02", "credit_terms", "supported", "Default interest rate is 2.0%.", _CREDIT_TERMS_SRC),
    Case("ct_03", "credit_terms", "supported", "Historical default rate is 0.5%.", _CREDIT_TERMS_SRC),
    Case("ct_04", "credit_terms", "supported", "Non-GAAP Adjusted EBITDA was $84M.", _CREDIT_TERMS_SRC),
    Case("ct_05", "credit_terms", "supported", "Non-current debt totaled $344M.", _CREDIT_TERMS_SRC),
    Case(
        "ct_06",
        "credit_terms",
        "supported",
        "Non-cash stock-based compensation was $11.5M.",
        _CREDIT_TERMS_SRC,
    ),
    Case("ct_07", "credit_terms", "supported", "Non-performing loans totaled $45M.", _CREDIT_TERMS_SRC),
    Case(
        "ct_08",
        "credit_terms",
        "supported",
        "Excluding one-time charges, Adjusted EBITDA was $84M.",
        _CREDIT_TERMS_SRC,
    ),
    Case(
        "ct_09",
        "credit_terms",
        "wrong",
        "An Event of Default occurs below 5.0x net leverage.",
        _CREDIT_TERMS_SRC,
    ),
    Case(
        "ct_10",
        "credit_terms",
        "checker",
        "Adjusted EBITDA was $84M.",
        "Excluding one-time charges, Adjusted EBITDA was $84M.",
    ),
)


def test_realistic_claim_benchmark_meets_precision_and_recall_limits():
    """Run all 168 hand-marked claim/source pairs, print a breakdown table, and enforce both hard limits."""
    assert len(BENCHMARK_CASES) >= 150, f"expected at least 150 cases, got {len(BENCHMARK_CASES)}"
    assert len({c.id for c in BENCHMARK_CASES}) == len(BENCHMARK_CASES), "duplicate case ids"

    by_cat: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    totals: dict[str, int] = defaultdict(int)
    wrong_passes: list[str] = []
    missed_supported: list[str] = []

    for case in BENCHMARK_CASES:
        claims = split_claims(case.claim, include_fenced=case.include_fenced)
        assert claims, f"{case.id} produced no claims: {case.claim!r}"
        known = ready([_src(case.source)])
        findings = [check_by_rule(c, known) for c in claims]
        passed_by_rule = all(f is not None and f.verdict in ("supported", "calculated") for f in findings)

        cat = by_cat[case.category]
        cat[f"{case.mark}_total"] += 1
        totals[f"{case.mark}_total"] += 1
        if passed_by_rule:
            cat[f"{case.mark}_pass"] += 1
            totals[f"{case.mark}_pass"] += 1
            if case.mark == "wrong":
                wrong_passes.append(f"{case.id} ({case.category}): {case.claim!r}")
        elif case.mark == "supported":
            missed_supported.append(f"{case.id} ({case.category}): {case.claim!r}")

    lines = [
        "",
        f"{'Category':<20} | {'Total':>5} | {'Supp Pass':>11} | {'Wrong Pass':>10} | {'Checker Def':>11}",
        "-" * 70,
    ]
    for cat_name in dict.fromkeys(c.category for c in BENCHMARK_CASES):
        s = by_cat[cat_name]
        st, sp = s["supported_total"], s["supported_pass"]
        wt, wp = s["wrong_total"], s["wrong_pass"]
        ct, cp = s["checker_total"], s["checker_pass"]
        cd = ct - cp
        tot = st + wt + ct
        lines.append(
            f"{cat_name:<20} | {tot:>5} | {sp:>3}/{st:<3} ({(100 * sp / st) if st else 100:>3.0f}%)"
            f" | {wp:>3}/{wt:<6} | {cd:>3}/{ct:<7}"
        )
    st, sp = totals["supported_total"], totals["supported_pass"]
    wt, wp = totals["wrong_total"], totals["wrong_pass"]
    ct, cp = totals["checker_total"], totals["checker_pass"]
    recall = sp / st
    lines.extend(
        [
            "-" * 70,
            (
                f"{'TOTAL':<20} | {len(BENCHMARK_CASES):>5} | {sp:>3}/{st:<3} ({100 * recall:>5.1f}%)"
                f" | {wp:>3}/{wt:<6} | {ct - cp:>3}/{ct:<7}"
            ),
            "",
        ]
    )
    print("\n".join(lines))

    assert not wrong_passes, f"{len(wrong_passes)} wrong claim(s) falsely passed by rule:\n" + "\n".join(
        wrong_passes
    )
    assert recall >= 0.90, (
        f"Supported recall {100 * recall:.1f}% ({sp}/{st}) is below 90%.\nMissed:\n"
        + "\n".join(missed_supported)
    )


def test_recheck_does_not_overrule_correct_checker_answers_on_headers_or_brackets():
    """After a claim goes to the checker, recheck() must never overrule a correct answer due to a lost table
    scale/column header or a positive parenthetical prose figure, and must still reject wrong years/formulas."""
    from session_svc.verification.checks import prompting

    tbl_src = _src(_TABLE_10K_M, ref="10k#0")
    memo_src = _src(_CREDIT_MEMO, ref="memo#0")
    k_src = _src(_TABLE_10K_K, ref="10k-k#0")
    locate = prompting._locator([tbl_src, memo_src, k_src])

    for ans, ref, quote in (
        ("FY2025 revenue was $344.0M.", "10k#0", "| Revenue | 285.0 | 310.0 | 344.0 | +11.0% |"),
        ("FY2025 net income was -$12.5M.", "10k#0", "| Net Income | 18.4 | 21.2 | (12.5) | -159.0% |"),
        ("Q4 2025 net sales were $88.6M.", "10k-k#0", "| Net Sales | 82,400 | 88,600 |"),
        ("The Revolving Credit Facility is $150M.", "memo#0", "Revolving Credit Facility ($150M)"),
        ("Available liquidity ($85M) is comfortable.", "memo#0", "available liquidity ($85M)"),
    ):
        c = split_claims(ans)[0]
        got = recheck(
            c,
            {"verdict": "supported", "sources": [{"server": "docs", "object_ref": ref, "quote": quote}]},
            locate,
        )
        assert got.verdict == "supported", f"recheck overruled {ans!r}: {got.note}"

    c_margin = split_claims("FY2025 EBITDA margin was 24.4%.")[0]
    got_calc = recheck(
        c_margin,
        {
            "verdict": "calculated",
            "calculations": [
                {
                    "expression": "ebitda / revenue * 100",
                    "inputs": [
                        {
                            "name": "ebitda",
                            "value": "$84.0M",
                            "server": "docs",
                            "object_ref": "10k#0",
                            "quote": "| Adjusted EBITDA | 66.0 | 74.5 | 84.0 | +12.8% |",
                        },
                        {
                            "name": "revenue",
                            "value": "$344.0M",
                            "server": "docs",
                            "object_ref": "10k#0",
                            "quote": "| Revenue | 285.0 | 310.0 | 344.0 | +11.0% |",
                        },
                    ],
                }
            ],
        },
        locate,
    )
    assert got_calc.verdict == "calculated", f"recheck overruled calculated table margin: {got_calc.note}"

    c_wrong_yr = split_claims("FY2024 revenue was $344.0M.")[0]
    assert (
        recheck(
            c_wrong_yr,
            {
                "verdict": "supported",
                "sources": [
                    {
                        "server": "docs",
                        "object_ref": "10k#0",
                        "quote": "| Revenue | 285.0 | 310.0 | 344.0 | +11.0% |",
                    }
                ],
            },
            locate,
        ).verdict
        != "supported"
    )
    c_wrong_sign = split_claims("FY2025 net income was $12.5M.")[0]
    assert (
        recheck(
            c_wrong_sign,
            {
                "verdict": "supported",
                "sources": [
                    {
                        "server": "docs",
                        "object_ref": "10k#0",
                        "quote": "| Net Income | 18.4 | 21.2 | (12.5) | -159.0% |",
                    }
                ],
            },
            locate,
        ).verdict
        != "supported"
    )
