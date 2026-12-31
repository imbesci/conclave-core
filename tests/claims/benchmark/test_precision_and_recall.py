from __future__ import annotations

from collections import defaultdict

from session_svc.claims.ready_source.preparing import ready
from session_svc.claims.rechecking.verdict import recheck
from session_svc.claims.rule_check import check_by_rule
from session_svc.claims.splitting import split_claims

from tests.claims.benchmark.cases import BENCHMARK_CASES
from tests.claims.benchmark.sources import _CREDIT_MEMO, _TABLE_10K_K, _TABLE_10K_M, _src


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
