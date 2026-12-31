"""Splitting an answer into claims, checking them by rule, and re-checking what an agent proposes. No database."""

from __future__ import annotations

import time
from decimal import Decimal

import pytest
from conclave_contracts import EvidenceRef
from session_svc.claims.arithmetic import BadFormula, evaluate
from session_svc.claims.calculator_identities import identities_from_calculator
from session_svc.claims.evidence.sources import Source
from session_svc.claims.ready_source.preparing import ready
from session_svc.claims.rechecking import recheck
from session_svc.claims.rule_check import check_by_rule
from session_svc.claims.splitting import split_claims

_CREDIT_CALC = {
    "title": "Credit Ratios",
    "inputs": [
        {"name": "total_debt", "label": "Total debt", "type": "currency"},
        {"name": "cash", "label": "Cash", "type": "currency"},
        {"name": "ebitda", "label": "Annual EBITDA", "type": "currency", "note": "LTM annual EBITDA"},
        {"name": "revenue", "label": "Revenue", "type": "currency"},
        {"name": "interest_expense", "label": "Annual interest expense", "type": "currency"},
    ],
    "formulas": [
        {"name": "net_debt", "label": "Net debt", "formula": "total_debt - cash", "format": "currency"},
        {
            "name": "total_leverage",
            "label": "Total leverage",
            "formula": "total_debt / ebitda",
            "format": "multiple",
        },
        {
            "name": "ebitda_margin",
            "label": "EBITDA margin",
            "formula": "ebitda / revenue",
            "format": "percent",
        },
        {
            "name": "interest_coverage",
            "label": "Interest coverage",
            "formula": "ebitda / interest_expense",
            "format": "multiple",
        },
    ],
}
_CREDIT_IDENTITIES = tuple(identities_from_calculator(_CREDIT_CALC, calc_id="credit-ratios"))

REVIEW = """Northwind Logistics completed the Q3 acquisition, taking net leverage to 4.1x. Management targets 3.5x by the end of 2027.
Covenant headroom is 18% on the senior leverage test. EBITDA was $344 million in Q4 2026, up 9.4%.
The committee approved a 50m revolver increase, subject to leverage staying below 4.5x."""


def src(text=REVIEW, server="docs", ref="doc-review#0", doc=None, title="Review", **kw):
    return Source(
        server=server,
        object_ref=ref,
        task_id="t_1",
        title=title,
        text=text,
        label_id=1,
        doc=doc or f"{server}:{ref.split('#')[0]}",
        **kw,
    )


def verdicts(answer: str, *sources: Source, identities=()):
    known = ready(sources or (src(),))
    ids = {s.source.doc.split(":", 1)[1] for s in known}
    return [(c, check_by_rule(c, known, identities=identities)) for c in split_claims(answer, ids)]


def verdict(answer: str, *sources: Source, idx: int = 0):
    return verdicts(answer, *sources)[idx][1]


def test_an_answer_splits_into_sentences_bullets_and_cells_with_their_places():
    answer = """## Northwind

Leverage rose to **4.1x** vs. 3.9x. It targets 3.5x by 2027, see Section 4.2 and the 10-K.

1. Headroom is 18%.
2. There are 3 risks.

| Item | Q4 2026 ($M) | Margin (%) |
|---|---:|---|
| Revenue | 344 | 16.7 |

```
x = 500
```
Management is confident [doc-review]. 😀 Cash was "well above the level the board asked for".
"""
    claims = split_claims(answer, ["doc-review"])
    assert [(c.kind, answer[c.start : c.end]) for c in claims] == [
        ("sentence", "Leverage rose to **4.1x** vs. 3.9x."),
        ("sentence", "It targets 3.5x by 2027, see Section 4.2 and the 10-K."),
        ("bullet", "Headroom is 18%."),
        ("cell", "344"),
        ("cell", "16.7"),
        ("statement", "Management is confident [doc-review]."),
        ("sentence", '😀 Cash was "well above the level the board asked for".'),
    ]
    assert [f.raw for f in claims[1].figures] == ["3.5x"] and claims[1].dates[0].year == 2027
    assert claims[3].context == "Revenue · Q4 2026 ($M)" and claims[3].figures[0].value == Decimal(
        344_000_000
    )
    assert claims[4].figures[0].kind == "percent"
    assert split_claims("Happy to help. Which company do you mean?") == []


def test_table_first_column_claims_are_not_skipped():
    texts = [
        c.text
        for c in split_claims(
            "| Metric Value | Description |\n|---|---|\n| $999M | FY2026 EBITDA |\n| 2035 | Revolver maturity |\n"
        )
    ]
    assert any("$999M" in t for t in texts) and any("2035" in t for t in texts)


def test_fenced_and_unclosed_blocks_cannot_hide_claims():
    fenced = "Summary table:\n```\nNorthwind leverage is 9.9x and EBITDA is $999M.\n```\n"
    assert len(split_claims(fenced)) == 1 and len(split_claims(fenced, include_fenced=True)) == 1
    assert len(split_claims("Summary:\n~~~\nNorthwind leverage is 9.9x.\nEBITDA is $999M.")) == 2
    plain_code = "```\nx = 500\n```\n"
    assert split_claims(plain_code) == [] and len(split_claims(plain_code, include_fenced=True)) == 1


@pytest.mark.parametrize(
    "answer",
    [
        "Net leverage is 4.1x after the Q3 acquisition.",
        "Management is targeting leverage of 3.5x by 2027 [doc-review].",
        "The revolver increase of $50M was approved.",
        'The approval is "subject to leverage staying below 4.5x".',
        "| Item | Q4 2026 ($M) |\n|---|---|\n| EBITDA | 344 |",
    ],
)
def test_what_the_source_says_is_supported_with_its_words(answer):
    ((_, found),) = verdicts(answer)
    assert found and found.verdict == "supported" and found.method == "rule"
    assert all(e.quote in REVIEW and e.task_id == "t_1" for e in found.evidence)


def test_plain_ranges_and_header_scaled_tables_still_pass_by_rule():
    cases = [
        (
            src("Guidance for FY26 EBITDA is $340–350M, with leverage of 3.0 to 3.5x."),
            ("FY26 EBITDA guidance is $340M to $350M.", "Target leverage is 3.0x."),
        ),
        (
            src("Q4 results ($M) | Revenue | 344 | Adj. EBITDA | 57.4 | Margin (%) | 16.7"),
            ("Revenue was $344M.", "Margin was 16.7%."),
        ),
        (
            src("Northwind debt is $344M and cash is $12M."),
            ("Northwind debt is $344M.", "Northwind cash is $12M."),
        ),
    ]
    for source, answers in cases:
        for ans in answers:
            assert verdict(ans, source).verdict == "supported"


def test_swapped_metrics_negations_and_unrelated_dates_defer_to_checker():
    for ans, text in (
        ("Northwind cash is $344M.", "Northwind debt is $344M and cash is $12M."),
        (
            "Northwind is in compliance with its 4.5x leverage covenant.",
            "Northwind is not in compliance with its 4.5x leverage covenant.",
        ),
        ("The senior revolver matures in 2028.", "The Los Angeles Olympics take place in 2028."),
        ("Northwind debt is $344M.", "Northwind debt was $344M ($12M cash)."),
        ("Revenue was 344.", "Revenue was $344M."),
    ):
        assert verdict(ans, src(text)) is None


@pytest.mark.parametrize(
    "answer",
    [
        "Net leverage is 4.2x.",
        "Revenue was $344M.",
        "EBITDA fell 9.4%.",
        "Leverage must stay above 4.5x.",
        "Management targets 3.5x by 2028.",
        "| Item | Q3 2026 ($M) |\n|---|---|\n| EBITDA | 344 |",
        'The committee said "leverage is of no concern at all".',
        "Management is confident [doc-review].",
    ],
)
def test_anything_less_than_certain_is_left_for_the_agent(answer):
    ((_, found),) = verdicts(answer)
    assert found is None


def test_figures_from_two_documents_are_not_joined_by_rule_and_a_named_source_is_the_one_checked():
    a, b = src("Leverage was 4.1x.", ref="doc-a#0"), src("Headroom was 18%.", ref="doc-b#0")
    ((_, both),) = verdicts("Leverage was 4.1x and headroom was 18%.", a, b)
    assert both is None
    ((_, wrong),) = verdicts("Leverage was 4.1x [doc-b].", a, b)
    assert wrong is None


def test_notes_agent_files_and_typed_in_numbers_prove_nothing():
    said_txt = "Leverage is 4.1x"
    for weak in (
        src(said_txt, server="memory", ref="mem_1"),
        src(said_txt, server="artifacts", ref="art_1", written_by_agent=True),
        src(said_txt, server="sandbox", ref="cell-1", code="print('Leverage is 4.1x')", inputs=["art_2"]),
        src(said_txt, server="sandbox", ref="cell-1", code="print('Leverage is', debt / ebitda)"),
    ):
        assert verdict("Leverage is 4.1x.", weak) is None
    worked = src(
        said_txt, server="sandbox", ref="cell-1", code="print('Leverage is', debt / ebitda)", inputs=["art_2"]
    )
    assert verdict("Leverage is 4.1x.", worked).verdict == "calculated"
    for fake_code in (
        'print(f"Revenue is ${500+499}M")',
        'x = 500\ny = 499\nprint(f"Revenue is ${x + y}M")',
        'print("Revenue is $" + str(int("9" * 3)) + "M")',
    ):
        assert (
            verdict(
                "Revenue is $999M.",
                src("Revenue is $999M", server="sandbox", ref="cell-1", code=fake_code, inputs=["doc-1"]),
            )
            is None
        )
    real = src(
        "Revenue is $999M",
        server="sandbox",
        ref="cell-2",
        code="df = load('doc-1')\nprint(f'Revenue is ${df[\"rev\"].sum():.0f}M')",
        inputs=["doc-1"],
    )
    assert verdict("Revenue is $999M.", real).verdict == "calculated"


def test_a1_check_by_rule_does_not_reparse_tables_per_hit_and_respects_deadline():
    row = "| Segment {r:03d} Revenue | 120.5 | 145.2 | 168.4 | 18.2 | 350 |\n"
    prose = "In FY2025 segment {r:03d} achieved net leverage of 4.10x, EBITDA margin of 24.5%, and revenue of $168.4M across facilities.\n"
    sources = []
    for s in range(60):
        hdr = f"Consolidated Financial Summary Doc {s} ($ in millions)\n| Metric | FY2023 | FY2024 | FY2025 | Margin (%) | Spread (bps) |\n| --- | --- | --- | --- | --- | --- |\n"
        body, r = [], 0
        while len(hdr) + sum(len(x) for x in body) < 14_000:
            body.append((row if s % 2 == 0 else prose).format(r=r))
            r += 1
        sources.append(src(((hdr if s % 2 == 0 else "") + "".join(body))[:14_336], ref=f"doc-{s}#0"))

    templates = (
        "Segment {seg:03d} Revenue in FY2025 was $168.4M.",
        "Segment {seg:03d} achieved net leverage of 4.10x and EBITDA margin of 24.5%.",
        "Other metric {i} was $999.9M with leverage of 7.75x in FY2025.",
    )
    claims = []
    for i in range(300):
        c = split_claims(templates[i % 3].format(seg=i % 50, i=i))[0]
        c.n = i + 1
        claims.append(c)

    t0 = time.perf_counter()
    known = ready(sources)
    results = [check_by_rule(c, known) for c in claims]
    elapsed = time.perf_counter() - t0
    assert elapsed < 10.0, f"rule check too slow: {elapsed:.2f}s"
    assert sum(1 for r in results if r and r.verdict == "supported") == 100
    assert check_by_rule(claims[0], known, deadline=time.monotonic() - 1.0) is None


def test_a2_split_claims_is_linear_on_many_bare_numbers():
    text = "Numbers: " + " ".join(str(10 + (i % 89)) for i in range(25_000)) + "."
    t0 = time.perf_counter()
    cs = split_claims(text)
    elapsed = time.perf_counter() - t0
    assert elapsed < 6.0, f"split_claims quadratic on many numbers: {elapsed:.2f}s"
    assert len(cs) == 1 and len(cs[0].figures) == 25_000
    assert split_claims("See Section 42, Note 15, Page 99, Exhibit 12, 10-K and 5y.") == []


def locate(server, object_ref, page, quote):
    return (
        EvidenceRef(server=server, object_ref=object_ref, task_id="t_2", quote=quote)
        if quote in REVIEW
        else None
    )


def any_loc(server, ref, page, quote):
    return EvidenceRef(server="docs", object_ref="doc-1#0", task_id="t1", quote=quote)


def said(verdict_val, quotes=(), calculations=(), reason="", ref="doc-review"):
    return {
        "n": 1,
        "verdict": verdict_val,
        "reason": reason,
        "calculations": list(calculations),
        "sources": [{"server": "docs", "object_ref": ref, "quote": q} for q in quotes],
    }


def calc(expression, *, ref="doc-review", key="expression", **inputs):
    return {
        key: expression,
        "inputs": [
            {"name": k, "value": v, "server": "docs", "object_ref": ref, "quote": q}
            for k, (v, q) in inputs.items()
        ],
    }


def claim(text):
    return split_claims(text, ["doc-review"])[0]


def test_an_agents_word_is_only_taken_as_far_as_its_quotes_go():
    c = claim("Leverage is 4.1x with headroom of 18%.")
    lev, head = "taking net leverage to 4.1x", "Covenant headroom is 18%"
    assert recheck(c, said("supported", [lev, head]), locate).verdict == "supported"
    partly = recheck(c, said("supported", [lev]), locate)
    assert (partly.verdict, partly.note) == ("partial", "Not found in a source: 18%.")
    assert (
        recheck(c, said("supported", ["leverage is 4.1x and headroom 18%"]), locate).verdict == "unsupported"
    )
    assert recheck(c, said("supported"), locate).verdict == "unsupported"
    wrong = recheck(c, said("not_supported", [lev], reason="The source gives no headroom."), locate)
    assert (wrong.verdict, wrong.note, len(wrong.evidence)) == (
        "unsupported",
        "The source gives no headroom.",
        1,
    )
    assert recheck(c, said("couldnt_check"), locate).verdict == "unchecked"
    words = claim("Management is confident [doc-review].")
    assert recheck(words, said("supported", ["Management targets 3.5x"]), locate).verdict == "supported"
    assert recheck(words, said("supported", ["We are confident"]), locate).verdict == "unsupported"


def test_a_calculated_figure_needs_supported_inputs_and_the_right_result():
    lev, target = ("4.1x", "taking net leverage to 4.1x"), ("3.5x", "Management targets 3.5x")
    c = claim("Leverage has to fall by 14.6%.")
    good = recheck(c, said("calculated", calculations=[calc("(a - b) / a", a=lev, b=target)]), locate)
    assert good.verdict == "calculated" and good.calculations[0]["result"] == "0.1463"
    assert [i["value"] for i in good.calculations[0]["inputs"]] == ["4.1x", "3.5x"]
    off = recheck(
        claim("Leverage has to fall by 20%."),
        said("calculated", calculations=[calc("(a - b) / a", a=lev, b=target)]),
        locate,
    )
    assert off.verdict == "unsupported" and "0.1463" in off.note
    assert (
        recheck(
            c,
            said(
                "calculated", calculations=[calc("(a - b) / a", a=lev, b=("3.0x", "Management targets 3.0x"))]
            ),
            locate,
        ).verdict
        == "unsupported"
    )
    assert (
        recheck(
            c, said("calculated", calculations=[calc("(a - b) / a", a=("4.8x", lev[1]), b=target)]), locate
        ).verdict
        == "unsupported"
    )


def test_arithmetic_recheck_rejects_percent_100x_inflation_and_double_scaling():
    inflated = recheck(
        split_claims("The default rate is 50%.")[0],
        said("calculated", calculations=[calc("a", ref="doc-1#0", a=("0.5%", "Default rate is 0.5%."))]),
        any_loc,
    )
    assert inflated.verdict not in ("supported", "calculated")
    doubled = recheck(
        split_claims("Growth was 750%.")[0],
        said(
            "calculated",
            calculations=[
                calc(
                    "(a - b) / b * 100",
                    ref="doc-1#0",
                    a=("$344M", "Revenue was $344M."),
                    b=("$320M", "Prior was $320M."),
                )
            ],
        ),
        any_loc,
    )
    assert doubled.verdict not in ("supported", "calculated")


def test_the_formula_language_is_small():
    x = {"a": Decimal(344), "b": Decimal(320)}
    assert round(evaluate("(a - b) / b * 100", x), 2) == Decimal("7.50")
    assert evaluate("sum(a, b) / 2", x) == 332
    assert round(evaluate("(a / b) ** (1 / 3) - 1", x), 4) == Decimal("0.0244")
    assert evaluate("a - b", {"a": Decimal(100), "b": Decimal(100)}) == 0
    for bad in (
        "__import__('os').system('true')",
        "a.real",
        "a if b else 1",
        "open('x')",
        "a[0]",
        "lambda: a",
        "1 + 1",
        "a * 0 + 344",
        "a / a * 100",
        "a - a + 100",
        "(a * 100) / a",
        "a - (+a) + 100",
        "(a + 1) - a",
        "a / (a + a)",
        "c + 1",
        "a / (b - b)",
        "a ** 9999",
        "a +",
        "'a' * 3",
        "a" + " + a" * 80,
        "a < b",
        "b * 100 / 100 * 1000 / 1000",
        "sum(*a)",
    ):
        with pytest.raises(BadFormula):
            evaluate(bad, x)


def test_finding_12_and_w8_formulas_close_constant_injection_while_keeping_ordinary_work():
    """Finding 12 + W-8: bare numbers may only scale units, count periods, or be 1 in a growth/compounding rate.
    A floor or cap taken from a source (max(sofr, floor)) works even when binding; a made-up constant doesn't."""
    good_formulas = [
        ("a + b + c", {"a": 120, "b": 80, "c": 45}, None, "245"),
        ("sum(a, b, c)", {"a": 120, "b": 80, "c": 45}, None, "245"),
        ("a - b", {"a": 344, "b": 320}, None, "24"),
        ("a - b", {"a": 100, "b": 100}, None, "0"),
        ("a / b", {"a": 410, "b": 100}, 2, "4.10"),
        ("(a - b) / b", {"a": 344, "b": 320}, 4, "0.0750"),
        ("a / b - 1", {"a": 344, "b": 320}, 4, "0.0750"),
        ("(a / b - 1) * 100", {"a": 344, "b": 320}, 2, "7.50"),
        ("1 - a / b", {"a": "3.5", "b": "4.1"}, 4, "0.1463"),
        ("((a / b) ** (1 / 3) - 1) * 100", {"a": 344, "b": 320}, 2, "2.44"),
        ("avg(a, b, c)", {"a": 10, "b": 20, "c": 30}, None, "20"),
        ("(a + b + c + d) / 4", {"a": 10, "b": 20, "c": 30, "d": 40}, None, "25"),
        ("a * 4", {"a": "25.5"}, None, "102.0"),
        ("a * (12 / 3)", {"a": "25.5"}, None, "102.0"),
        ("a * 365 / 360", {"a": "5.0"}, 4, "5.0694"),
        ("((1 + r / 100) ** 12 - 1) * 100", {"r": "0.5"}, 2, "6.17"),
        ("(1 + r) ** 4 - 1", {"r": "0.02"}, 4, "0.0824"),
        ("(a * w1 + b * w2) / (w1 + w2)", {"a": "4.0", "w1": 60, "b": "5.0", "w2": 40}, 2, "4.40"),
        ("a / (a + b)", {"a": 999, "b": 1}, 3, "0.999"),
        ("a / 1000000", {"a": 344_000_000}, None, "344"),
        ("a * 10000", {"a": "0.0045"}, None, "45"),
        ("rev * (1 + g / 100)", {"rev": 100, "g": 10}, None, "110"),
        ("cf / (1 + r) ** 3", {"cf": 100, "r": "0.05"}, 2, "86.38"),
        ("max(sofr, floor)", {"sofr": "0.5", "floor": "1.0"}, None, "1.0"),
        ("max(sofr, floor) + spread", {"sofr": "0.5", "floor": "1.0", "spread": "3.5"}, None, "4.5"),
        ("min(draw, cap)", {"draw": 180, "cap": 150}, None, "150"),
    ]
    for expr, raw_vars, digits, expected in good_formulas:
        val = evaluate(expr, {k: Decimal(v) for k, v in raw_vars.items()})
        assert (round(val, digits) if digits is not None else val) == Decimal(expected), expr

    vals = {"a": Decimal(50_000_000), "b": Decimal(50), "sofr": Decimal("0.5"), "floor": Decimal("1.0")}
    for bad in (
        "100 * 1000000 + a / 1000000000",
        "(100 + a / 1000000) * 1000000",
        "a / 1000000000 + 1000000",
        "a + 100",
        "100 - a",
        "sum(a, 100)",
        "avg(a, 100)",
        "max(100 * 1000000, a)",
        "max(sofr, 1.0)",
        "min(a, 1)",
        "max((a * 100) / a, floor)",
        "(1 + a / 1000000000) * 1000000",
        "(1 + a / 1000000000) ** 4",
        "100 * (a / (a + b / 1000000))",
        "(a / (a + b / 1000000)) * 1000000",
        "b * (a / a)",
        "a + (b - b)",
        "100 ** (a / a)",
        "(a ** (1 / 365)) * 1000000",
    ):
        with pytest.raises(BadFormula, match=r".+"):
            evaluate(bad, vals)

    spoofed = recheck(
        split_claims("Adjusted revenue was $100M.")[0],
        said(
            "calculated",
            calculations=[
                calc("100 * 1000000 + a / 1000000000", ref="doc-1#0", a=("$50M", "Revolver size is $50M."))
            ],
        ),
        any_loc,
    )
    assert spoofed.verdict not in ("supported", "calculated")


def test_finding_12_sandbox_dataflow_blocks_fabricated_prints_and_keeps_table_scripts():
    """Finding 12: sandbox 'calculated' requires a visible data-flow path from loaded data to every printed figure."""
    claim_rev = out_rev = "Adjusted revenue was $999M."
    pd_load = 'import pandas as pd\ndf = pd.read_csv("real.csv")\n'

    for fake_code in (
        'open("real.csv").read()\nprint(f"Adjusted revenue was ${sum([500, 499])}M.")',
        'import math\ndf = pd.read_csv("real.csv")\nprint(f"Adjusted revenue was ${math.prod([3, 333])}M.")',
        'import json\ndf = pd.read_csv("real.csv")\nprint(f"Adjusted revenue was ${json.loads(\'999\')}M.")',
        'import io, pandas as pd\ndf = pd.read_csv(io.StringIO("rev\\n999\\n"))\nprint(f"Adjusted revenue was ${df[\'rev\'].sum():.0f}M.")',
        'import pandas as pd\ndf = pd.DataFrame({"rev": [500, 499]})\nprint(f"Adjusted revenue was ${df[\'rev\'].sum():.0f}M.")',
        pd_load + 'print("Rows:", len(df), f"Adjusted revenue was ${sum([500, 499])}M.")',
        pd_load + 'print(f"Adjusted revenue was ${999 if len(df) else 0}M.")',
        pd_load + 'print(f"Adjusted revenue was ${[999][len(df) % 1]}M.")',
        pd_load + 'print(f"Adjusted revenue was ${len(df) and 999}M.")',
        pd_load + "print(f\"Adjusted revenue was ${df['rev'].sum() * 0 + 999:.0f}M.\")",
        pd_load + "print(f\"Adjusted revenue was ${(df['rev'].sum() / 1e9 + 1) * 999:.0f}M.\")",
        'import csv\ntotal = 999\nwith open("real.csv") as f:\n    for r in csv.DictReader(f):\n        total += float(r["x"]) * 1e-9\nprint(f"Adjusted revenue was ${total:.0f}M.")',
        pd_load + 'a, b = df["rev"].sum(), 999\nprint(f"Adjusted revenue was ${b:.0f}M.")',
        pd_load + "print(f\"Adjusted revenue was ${df['rev'].fillna(999).sum():.0f}M.\")",
        'open("fake.csv", "w").write("rev\\n999\\n")\ndf = pd.read_csv("fake.csv")\nprint(f"Adjusted revenue was ${df[\'rev\'].sum():.0f}M.")',
    ):
        s = src(out_rev, server="sandbox", ref="cell-bad", code=fake_code, inputs=["real.csv"])
        assert verdict(claim_rev, s) is None, f"fabricated sandbox code passed as calculated: {fake_code!r}"

    for good_claim, good_code in (
        (
            "Total revenue is $344M.",
            'import pandas as pd\ndf = pd.read_csv("financials.csv")\nrev = df["revenue"].sum() / 1e6\nprint(f"Total revenue is ${rev:.0f}M.")',
        ),
        (
            "Total exposure is $182M.",
            'import csv\ntotal = 0\nwith open("deals.csv") as f:\n    for row in csv.DictReader(f):\n        total += float(row["amount"])\nprint(f"Total exposure is ${total:.0f}M.")',
        ),
        (
            "Average EBITDA is $84.0M.",
            'import json\nwith open("metrics.json") as f:\n    data = json.load(f)\nvals = []\nfor r in data["quarters"]:\n    vals.append(float(r["ebitda"]))\nprint(f"Average EBITDA is ${sum(vals) / len(vals):.1f}M.")',
        ),
        (
            "EBITDA margin is 24.4%.",
            'import openpyxl\nwb = openpyxl.load_workbook("model.xlsx", data_only=True)\nws = wb["P&L"]\nmargin = ws["C6"].value / ws["C4"].value * 100\nprint(f"EBITDA margin is {margin:.1f}%.")',
        ),
        (
            "Weighted average rate is 4.40%.",
            'import pandas as pd\ndf = pd.read_csv("portfolio.csv")\nw_avg = (df["rate"] * df["notional"]).sum() / df["notional"].sum()\nprint(f"Weighted average rate is {w_avg:.2f}%.")',
        ),
        (
            "Revenue CAGR is 7.5%.",
            'import pandas as pd\ndef cagr(end, start, years):\n    return ((end / start) ** (1 / years) - 1) * 100\ndf = pd.read_csv("rev.csv")\ng = cagr(df["fy26"].iloc[0], df["fy23"].iloc[0], 3)\nprint(f"Revenue CAGR is {g:.1f}%.")',
        ),
        (
            "Leverage is 4.1x.",
            'from pathlib import Path\nimport json\ndata = json.loads(Path("report.json").read_text())\nprint("Leverage is", f"{data[\'debt\'] / data[\'ebitda\']:.1f}x.")',
        ),
    ):
        s = src(good_claim, server="sandbox", ref="cell-ok", code=good_code, inputs=["doc-1"])
        got = verdict(good_claim, s)
        assert got is not None and got.verdict == "calculated", f"valid sandbox script failed: {good_claim!r}"


def test_w1_w2_w5_w6_parenthetical_prose_tables_headers_and_credit_terms():
    """W-1, W-2, W-5, W-6: positive parenthetical prose, table scale/column propagation in check_by_rule & recheck,
    whole-word header unit rules, multi-column tables, and ordinary credit terms."""
    from session_svc.verification.checks import prompting

    memo = src(
        "The borrower maintains a Revolving Credit Facility ($150M) with a commitment fee (50 bps) "
        "and available liquidity ($85M), providing covenant headroom (12.4%).",
        ref="memo#0",
    )
    loc_memo = prompting._locator([memo])
    for answer, quote in (
        ("The Revolving Credit Facility is $150M.", "Revolving Credit Facility ($150M)"),
        ("The commitment fee is 50 bps.", "commitment fee (50 bps)"),
        ("Available liquidity is $85M.", "available liquidity ($85M)"),
        ("Covenant headroom is 12.4%.", "providing covenant headroom (12.4%)"),
    ):
        assert verdict(answer, memo).verdict == "supported", answer
        f = recheck(split_claims(answer)[0], said("supported", [quote], ref="memo#0"), loc_memo)
        assert f.verdict == "supported", f"{answer!r}: {f.note}"

    plain = src("Available liquidity is $85M.", ref="liq#0")
    c_paren = split_claims("Available liquidity ($85M) exceeds the minimum threshold.")[0]
    assert (
        recheck(c_paren, said("supported", [plain.text], ref="liq#0"), prompting._locator([plain])).verdict
        == "supported"
    )
    assert verdict("Net income was $50M.", src("Net Income: ($50M).", ref="loss#0")) is None

    table_src = src(
        "Consolidated Financial Summary ($ in millions)\n"
        "| Metric | FY2024 | FY2025 | YoY Change |\n| --- | --- | --- | --- |\n"
        "| Revenue | 310.0 | 344.0 | +11.0% |\n| Adjusted EBITDA | 74.5 | 84.0 | +12.8% |\n| Net Leverage | 4.30x | 4.10x | -0.20x |",
        ref="q4#0",
    )
    assert verdict("FY2025 revenue was $344.0M.", table_src).verdict == "supported"
    assert verdict("FY2025 net leverage was 4.10x.", table_src).verdict == "supported"
    assert verdict("FY2024 revenue was $344.0M.", table_src) is None

    loc_tbl = prompting._locator([table_src])
    rev_row, ebitda_row = "| Revenue | 310.0 | 344.0 | +11.0% |", "| Adjusted EBITDA | 74.5 | 84.0 | +12.8% |"
    f_direct = recheck(
        split_claims("FY2025 revenue was $344.0M.")[0], said("supported", [rev_row], ref="q4#0"), loc_tbl
    )
    assert f_direct.verdict == "supported", f_direct.note
    assert (
        recheck(
            split_claims("FY2024 revenue was $344.0M.")[0], said("supported", [rev_row], ref="q4#0"), loc_tbl
        ).verdict
        != "supported"
    )
    f_calc = recheck(
        split_claims("FY2025 EBITDA margin was 24.4%.")[0],
        said(
            "calculated",
            calculations=[
                calc(
                    "ebitda / revenue * 100",
                    ref="q4#0",
                    key="formula",
                    ebitda=("$84.0M", ebitda_row),
                    revenue=("$344.0M", rev_row),
                )
            ],
        ),
        loc_tbl,
    )
    assert f_calc.verdict == "calculated", f_calc.note

    md = "| Metric | Value |\n| --- | --- |\n| Autumn | 50 |\n| Column | 12 |\n| ABN | 3 |\n"
    c_autumn = next(c for c in split_claims(md) if c.text == "50")
    assert c_autumn.figures[0].value == Decimal(50)
    src_true, src_big = src("Autumn is 50 units.", ref="u#0"), src("Autumn is 50 million.", ref="b#0")
    assert (
        recheck(
            c_autumn, said("supported", [src_true.text], ref="u#0"), prompting._locator([src_true])
        ).verdict
        == "supported"
    )
    assert (
        recheck(c_autumn, said("supported", [src_big.text], ref="b#0"), prompting._locator([src_big])).verdict
        == "unsupported"
    )

    credit = src(
        "An Event of Default occurs if consolidated net leverage exceeds 5.0x. "
        "The default interest rate is 2.0% above the applicable margin. "
        "Non-GAAP Adjusted EBITDA was $84M in FY2025. "
        "Non-current debt totaled $344M at year-end. "
        "Excluding one-time charges, Adjusted EBITDA was $84M.",
        ref="ca#0",
    )
    for ok_claim in (
        "Non-GAAP Adjusted EBITDA was $84M.",
        "Non-current debt totaled $344M.",
        "Excluding one-time charges, Adjusted EBITDA was $84M.",
    ):
        got = verdict(ok_claim, credit)
        assert got is not None and got.verdict == "supported", f"missed credit claim: {ok_claim!r}"
    for unsure in (
        "An Event of Default occurs above 5.0x net leverage.",
        "Default interest rate is 2.0%.",
        "An Event of Default occurs below 5.0x net leverage.",
    ):
        assert verdict(unsure, credit) is None
    assert (
        verdict(
            "An Event of Default occurred at 5.0x.",
            src("No Event of Default has occurred under the 5.0x covenant."),
        )
        is None
    )
    assert (
        verdict("Adjusted EBITDA was $84M.", src("Excluding one-time charges, Adjusted EBITDA was $84M."))
        is None
    )


@pytest.mark.parametrize(
    ("answer", "text"),
    [
        (
            "Northwind's revenue was $344M in FY2025.",
            "Harbor Corp revenue was $344M in FY2025. Northwind revenue was $290M in FY2025.",
        ),
        ("Northwind's leverage is 4.5x.", "Zephyr's leverage is 4.5x. Northwind's leverage is 6.1x."),
        ("Northwind's leverage is 4.5x.", "Northwind's leverage is 6.1x. Zephyr's leverage is 4.5x."),
        ("Northwind's leverage is 4.5x.", "Northwind and its peers: leverage at Zephyr is 4.5x."),
        (
            "Northwind had a hard year. Leverage is 4.5x.",
            "Zephyr's leverage is 4.5x. Northwind's leverage is 6.1x.",
        ),
        ("Leverage is 4.5x.", "In Q4 Zephyr's leverage is 4.5x. In Q4 Northwind's leverage is 6.1x."),
        ("Northwind's cash was $50M.", "Cash was $50M, at Harbor; Northwind held $5M."),
        (
            "Northwind's Q3 revenue was $88M.",
            "| Company | Q3 revenue ($M) |\n|---|---|\n| Harbor | 88 |\n| Northwind | 61 |",
        ),
        (
            "Northwind's Q3 revenue was $88M.",
            "Peers ($ in millions)\n| Metric | Harbor | Northwind |\n|---|---|---|\n| Q3 revenue | 88 | 61 |",
        ),
        (
            "Northwind's revenue was $88M.",
            "Harbor results ($ in millions)\n| Metric | FY2025 |\n|---|---|\n| Revenue | 88 |",
        ),
        ("HCX revenue was $88M.", "THQ revenue was $88M. HCX revenue was $61M."),
        (
            "Northwind EBITDA was $80M.",
            "Analysts had forecast Northwind EBITDA of $80M, but the company reported $52M.",
        ),
        ("Revenue grew 12% year over year.", "Revenue is expected to grow 12% year over year next year."),
        ("Default rate was 2.1%.", "Recovery rate was 2.1%; default rate was 4.0%."),
        ("EBITDA margin was 16.7%.", "Gross margin was 16.7%."),
        ("Net debt was $500M.", "Total debt was $500M and net debt was $410M."),
        ("Cash was $50M.", "Cash interest expense was $50M."),
        ("The leverage covenant is 5.0x.", "Leverage covenant was amended from 5.0x to 4.0x."),
        ("Headcount is 1,200.", "Headcount fell by 1,200."),
        ("Revenue was $310M.", "Revenue was previously reported as $310M."),
    ],
)
def test_the_right_number_about_something_else_goes_to_the_checker(answer, text):
    """The figure is in the source, but it is another company's, another metric's, a forecast, or a replaced value."""
    assert verdict(answer, src(text), idx=-1) is None


@pytest.mark.parametrize(
    ("answer", "text"),
    [
        ("Northwind's leverage is 6.1x.", "Zephyr's leverage is 4.5x. Northwind's leverage is 6.1x."),
        (
            "Northwind had a hard year. Leverage is 6.1x.",
            "Zephyr's leverage is 4.5x. Northwind's leverage is 6.1x.",
        ),
        (
            "Northwind's Q3 revenue was $61M.",
            "| Company | Q3 revenue ($M) |\n|---|---|\n| Harbor | 88 |\n| Northwind | 61 |",
        ),
        (
            "Northwind's Q3 revenue was $61M.",
            "Peers ($ in millions)\n| Metric | Harbor | Northwind |\n|---|---|---|\n| Q3 revenue | 88 | 61 |",
        ),
        (
            "Northwind's revenue was $88M.",
            "Northwind Logistics results ($ in millions)\n| Metric | FY2025 |\n|---|---|\n| Revenue | 88 |",
        ),
        ("Northwind's revenue was $344M.", "Northwind had a good year. Revenue was $344M."),
        ("Northwind EBITDA was $52M.", "Northwind EBITDA was $52M."),
        (
            "The leverage covenant was amended from 5.0x to 4.0x.",
            "The leverage covenant was amended from 5.0x to 4.0x.",
        ),
        ("Headcount fell by 1,200.", "Headcount fell by 1,200."),
        ("However, Northwind's leverage is 6.1x.", "Northwind's leverage is 6.1x."),
        ("Performance was strong. Overall, revenue was $344M.", "Revenue was $344M."),
    ],
)
def test_the_right_number_about_the_right_thing_still_passes_by_rule(answer, text):
    found = verdict(answer, src(text), idx=-1)
    assert found is not None and found.verdict == "supported"


def test_a_source_that_names_the_company_only_in_its_title_counts():
    assert (
        verdict(
            "Northwind's revenue was $344M.", src("Revenue was $344M.", title="Northwind_10-K_2025.pdf")
        ).verdict
        == "supported"
    )
    assert (
        verdict("Northwind's revenue was $344M.", src("Revenue was $344M.", title="Harbor_10-K_2025.pdf"))
        is None
    )


@pytest.mark.parametrize(
    ("answer", "text"),
    [
        ("Northwind's revenue was $344M.", "Harbor revenue was $344M."),
        ("Northwind's revenue was $344M.", "Harbor's revenue was $344M."),
        ("Target's revenue was $344M.", "Walmart's revenue was $344M. Target's revenue was $290M."),
        ("Total's revenue was $344M.", "Shell's revenue was $344M. Total's revenue was $290M."),
        ("First Solar's revenue was $344M.", "Sunrun's revenue was $344M. First Solar's revenue was $290M."),
        (
            "Capital One's revenue was $344M.",
            "Discover's revenue was $344M. Capital One's revenue was $290M.",
        ),
        ("US Steel's revenue was $344M.", "Nucor's revenue was $344M. US Steel's revenue was $290M."),
        ("Northwind's leverage is 4.5x.", "Leverage: Zephyr 4.5x, Northwind 6.1x."),
        ("Northwind's leverage is 4.5x.", "Zephyr (4.5x) is less levered than Northwind (6.1x)."),
        ("Northwind's leverage is 4.5x.", "Northwind is more levered than Zephyr, whose leverage is 4.5x."),
        ("Northwind's revenue was $344M.", "Revenue was $344M for Harbor and $290M for Northwind."),
        (
            "Northwind's revenue was $344M.",
            "Revenue of $344M was reported by Harbor, against $290M at Northwind.",
        ),
        ("Northwind's leverage is 4.5x.", "Northwind's peer Zephyr has leverage of 4.5x."),
        ("Northwind's leverage is 4.5x.", "Northwind's parent has leverage of 4.5x."),
        ("Northwind's leverage is 4.5x.", "Northwind's leverage is 6.1x. Its parent's leverage is 4.5x."),
        ("Northwind's leverage is 4.5x.", "Northwind's leverage is 6.1x. The sector's leverage is 4.5x."),
        ("Leverage is 4.5x.", "Sector leverage is 4.5x."),
        ("Leverage is 4.5x.", "Peer leverage is 4.5x."),
        ("Northwind's leverage is 4.5x.", "northwind and zephyr: zephyr leverage is 4.5x."),
        ("Acme's revenue was $344M.", "ACME EUROPE revenue was $344M."),
        ("Northwind's revenue was $344M.", "Northwind Europe's revenue was $344M."),
        (
            "Northwind's revenue was $344M.",
            "| Company | Revenue ($M) |\n|---|---|\n| Northwind Europe | 344 |\n| Northwind | 900 |",
        ),
        ("Revenue was $344M.", "Segment revenue was $344M."),
        ("Revenue was $344M.", "Deferred revenue was $344M."),
        ("Revenue was $344M.", "Cost of revenue was $344M."),
        ("Debt was $500M.", "Debt service was $500M."),
        ("Debt was $500M.", "Debt capacity was $500M."),
        ("Interest was $50M.", "Interest income was $50M."),
        ("The interest rate is 5%.", "The default interest rate is 5%."),
        ("Margin was 16.7%.", "Margin of safety was 16.7%."),
        ("Leverage is 4.5x.", "The leverage covenant is 4.5x."),
        ("Leverage is 4.5x.", "Maximum leverage is 4.5x."),
        ("Liquidity was $50M.", "Minimum liquidity was $50M."),
        ("Revenue grew 12%.", "Revenue per employee grew 12%."),
        ("Revenue was $344M.", "Revenue growth was $344M."),
        ("EBITDA was $80M.", "EBITDA less capex was $80M."),
        ("EBITDA was $80M.", "EBITDAR was $80M."),
        ("Net income was $80M.", "Net interest income was $80M."),
        ("Revenue was $344M.", "Quarterly revenue was $344M."),
        ("Revenue was $344M.", "Revenue will be $344M."),
        ("Revenue was $344M.", "Revenue should reach $344M."),
        ("Revenue was $344M.", "Revenue is likely to be $344M."),
        ("Revenue was $344M.", "Revenue may reach $344M."),
        ("Revenue was $344M.", "We forecast revenue of $344M."),
        ("Revenue was $344M.", "Revenue is seen at $344M."),
        ("Revenue was $344M.", "The budget has revenue at $344M."),
        ("Revenue was $344M.", "Revenue was $344M lower than last year."),
        ("Revenue was $344M.", "Revenue was $344M below plan."),
        ("Revenue was $344M.", "Revenue was up $344M."),
        ("Revenue was $344M.", "Revenue was $344M higher."),
        ("Leverage is 4.5x.", "If EBITDA falls 10%, leverage is 4.5x."),
        ("Leverage is 4.5x.", "In the stress case leverage is 4.5x."),
        ("Leverage is 4.5x.", "Leverage was 4.5x last year; it is now 6.1x."),
        ("Leverage is 4.5x.", "Leverage is no longer 4.5x."),
        ("Leverage is 4.5x.", "Leverage is 4.5x before the acquisition and 6.1x after."),
        ("Revenue was $344M.", "Revenue was restated to $310M from $344M."),
        ("Revenue was $344M.", "Revenue was $344M (prior year)."),
        ("Revenue was $344M.", "Prior-year revenue was $344M."),
        ("Revenue was $344M.", "Revenue was $310M (2024: $344M)."),
        ("Revenue was $344M.", "Revenue, which the company had guided to $344M, was $310M."),
        ("The covenant is 5.0x.", "The covenant steps down from 5.0x to 4.0x."),
        ("Leverage is 4.5x.", "Its parent's revenue was $500M and leverage is 4.5x."),
        ("Leverage is 4.5x.", "The sponsor's revenue was $500M and leverage is 4.5x."),
        ("Leverage is 4.5x.", "For the parent, revenue was $500M and leverage is 4.5x."),
        ("The covenant is 5.0x.", "The covenant was reset to 4.0x (previously 5.0x)."),
    ],
)
def test_a_source_that_says_more_than_the_claim_goes_to_the_checker(answer, text):
    """Everyday wording no list of words covers: the source's figure is qualified and the claim leaves that out."""
    assert verdict(answer, src(text), idx=-1) is None


def test_multi_doc_explicit_citations_pass_stage1_while_uncited_defers():
    """Explicitly citing multiple docs lets Stage-1 settle cross-doc claims deterministically; uncited multi-doc still defers.
    Also proves citation IDs containing quarter/year tokens like `doc-q4#0` do not pollute extracted claim dates."""
    s_rev = src("FY2025 revenue was $344M.", ref="doc-q4#0")
    s_cov = src("Senior covenant leverage limit is 5.0x.", ref="doc-credit#0")

    cited_claim = "FY2025 revenue was $344M (`doc-q4#0`) against a 5.0x senior covenant leverage limit (`doc-credit#0`)."
    got_cited = verdicts(cited_claim, s_rev, s_cov)[0][1]
    assert got_cited is not None and got_cited.verdict == "supported"
    cited_refs = {ev.object_ref for ev in got_cited.evidence}
    assert cited_refs == {"doc-q4#0", "doc-credit#0"}

    uncited_claim = "FY2025 revenue was $344M against a 5.0x senior covenant leverage limit."
    assert verdicts(uncited_claim, s_rev, s_cov)[0][1] is None


def test_inline_arithmetic_proves_derived_figure_in_stage1():
    """Calculator-driven Strategy A identities + domain-agnostic Strategy B deltas settle in Stage-1 without LLM."""
    s_fin = src(
        "Total debt was $500M and cash was $100M. Revenue was $200M in FY2024 and revenue was $250M in FY2025.",
        ref="doc-fin#0",
    )
    c_expr = (
        "Total debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M) (`doc-fin#0`)."
    )
    assert verdicts(c_expr, s_fin)[0][1] is None
    got_expr = verdicts(c_expr, s_fin, identities=_CREDIT_IDENTITIES)[0][1]
    assert got_expr is not None and got_expr.verdict == "calculated"
    assert got_expr.calculations and got_expr.calculations[0].get("calculator") == "credit-ratios"

    c_delta = "FY2024 revenue was $200M and FY2025 revenue was $250M, up 25% (`doc-fin#0`)."
    got_delta = verdicts(c_delta, s_fin)[0][1]
    assert got_delta is not None and got_delta.verdict == "calculated"

    non_fin_calc = {
        "title": "Cross-Domain Metrics",
        "inputs": [
            {
                "name": "net_operating_income",
                "label": "Net operating income",
                "type": "currency",
                "note": "Annual NOI",
            },
            {"name": "property_value", "label": "Property value", "type": "currency"},
            {"name": "defects", "label": "Defects", "type": "number"},
            {"name": "units_produced", "label": "Units produced", "type": "number"},
            {"name": "fixed_cost", "label": "Fixed cost", "type": "currency"},
            {"name": "variable_cost", "label": "Variable cost", "type": "currency"},
        ],
        "formulas": [
            {
                "name": "cap_rate",
                "label": "Cap rate",
                "formula": "if(property_value > 0, net_operating_income / property_value, 0)",
                "format": "percent",
            },
            {
                "name": "defect_rate",
                "label": "Defect rate",
                "formula": "defects / units_produced",
                "format": "percent",
            },
            {
                "name": "total_cost",
                "label": "Total cost",
                "formula": "fixed_cost + variable_cost",
                "format": "currency",
            },
        ],
    }
    nf_ids = tuple(identities_from_calculator(non_fin_calc, calc_id="cross-domain"))
    s_re = src("Net operating income was $12M and property value was $200M.", ref="doc-re#0")
    got_re = verdicts(
        "Net operating income was $12M and property value was $200M, giving cap rate of 6.0% ($12M / $200M).",
        s_re,
        identities=nf_ids,
    )[0][1]
    assert (
        got_re is not None
        and got_re.verdict == "calculated"
        and got_re.calculations[0]["calculator"] == "cross-domain"
    )

    s_ops = src("Defects were 12 and units produced were 200.", ref="doc-ops#0")
    got_ops = verdicts(
        "Defects were 12 and units produced were 200, giving defect rate of 6% (12 / 200).",
        s_ops,
        identities=nf_ids,
    )[0][1]
    assert got_ops is not None and got_ops.verdict == "calculated"

    s_cost = src("Fixed cost was $30M and variable cost was $70M.", ref="doc-cost#0")
    got_cost = verdicts(
        "Fixed cost was $30M and variable cost was $70M, giving total cost of $100M ($70M + $30M).",
        s_cost,
        identities=nf_ids,
    )[0][1]
    assert got_cost is not None and got_cost.verdict == "calculated"

    c_wrong = (
        "Total debt was $500M and cash was $100M, giving net debt of $350M ($500M - $100M) (`doc-fin#0`)."
    )
    assert verdicts(c_wrong, s_fin, identities=_CREDIT_IDENTITIES)[0][1] is None


def test_conclave_helpers_loader_accepted_for_sandbox_provenance():
    """Sandbox cells computed via conclave_helpers.load_table pass deterministic provenance check,
    while 'parse' and shadowed helper functions are rejected (C6)."""
    from session_svc.claims.code_check.provenance import _sandbox_code_provenance_ok

    assert _sandbox_code_provenance_ok(
        "import conclave_helpers as ch\ndf = ch.load_table('sales.csv')\nprint(df.sum())", None
    )
    assert _sandbox_code_provenance_ok(
        "import pandas as pd\nxl = pd.ExcelFile('book.xlsx')\ndf = xl.parse('S')\nprint(df.sum())", None
    )
    assert not _sandbox_code_provenance_ok("rev = 344.0\nprint(rev * 2)", None)
    assert _sandbox_code_provenance_ok(
        "from conclave_helpers import load_table\nprint(load_table('sales.csv').sum())", None
    )
    for good_code in (
        "from conclave_helpers import load_table as lt\nprint(lt('sales.csv').sum())",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\nopen = df['open']\nprint(open.sum())",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\nprint(df['rev'].sum())\ndf.to_csv('out.csv')",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\ntry:\n    val = pd.to_numeric(df['rev']).sum()\nexcept ValueError:\n    val = df['rev'].sum()\nprint(val)",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\ndel df['b']\nprint(df['a'].sum())",
        "from pathlib import Path\nimport json\ndata = json.load(Path('r.json').open())\nprint(data['x'])",
        "import polars as pl\ndf = pl.read_parquet('sales.parquet')\nprint(df['rev'].sum())",
        "import pyarrow.parquet as pq\nt = pq.read_table('sales.parquet')\nprint(t.num_rows)",
        "import pdfplumber\nwith pdfplumber.open('doc.pdf') as pdf:\n    print(len(pdf.pages))",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\ndf.sort_values('a', inplace=True)\ndf.dropna(inplace=True)\ndf.rename(columns={'a': 'b'}, inplace=True)\ndf.reset_index(drop=True, inplace=True)\nprint(df['b'].sum())",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\nprint(df.groupby('s').agg({'a': 'sum'}))",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\ntry:\n    r = df['a'].sum()\nexcept Exception as e:\n    print(e)\nprint(r)",
    ):
        assert _sandbox_code_provenance_ok(good_code, None), f"valid sandbox code rejected: {good_code!r}"

    for bad_code in (
        "import io, pandas as pd\ndf = pd.ExcelFile(io.BytesIO(b'x')).parse('S')\nprint(df)",
        "import io, pandas as pd\ndf = pd.read_csv(filepath_or_buffer=io.StringIO('a\\n344\\n'))\nprint(df.sum())",
        "from io import StringIO as S\nimport pandas as pd\ndf = pd.read_csv(S('a\\n344\\n'))\nprint(df.sum())",
        "import io, pandas as pd\nK = io.StringIO\ndf = pd.read_csv(K('a\\n344\\n'))\nprint(df.sum())",
        "import io, pandas as pd\nif True:\n    b = io.StringIO('a\\n344\\n')\ndf = pd.read_csv(b)\nprint(df.sum())",
        "from conclave_helpers import load_table\nif True:\n    load_table = lambda p: 3442 / 10\nprint(load_table('x'))",
        "from conclave_helpers import load_table\nif True:\n    def load_table(p): return 3442 / 10\nprint(load_table('x'))",
        "from conclave_helpers import load_table\nif True:\n    from evil import f as load_table\nprint(load_table('x'))",
        "from conclave_helpers import load_table\nfrom evil import *\nprint(load_table('x'))",
        "import pandas as pd\ntry:\n    from fakes import thing as pd\nexcept Exception:\n    pass\nprint(pd.read_csv('x'))",
        "import sqlite3\nc = sqlite3.connect(':memory:')\nprint(c.execute('select 344').fetchone())",
        "import sqlite3\np = ':memory:'\nc = sqlite3.connect(p)\nprint(c.execute('select 344').fetchone())",
        "m = 'w'\nopen('s.csv', m).write('344')\nimport pandas as pd\nprint(pd.read_csv('s.csv').sum())",
        "from pathlib import Path\nPath('t.csv').open('w').write('344')\nimport pandas as pd\nprint(pd.read_csv('t.csv').sum())",
        "o = open\no('t.csv', 'w').write('344')\nimport pandas as pd\nprint(pd.read_csv('t.csv').sum())",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\ndf.loc[0, 'a'] = 3442 / 10\nprint(df['a'].sum())",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\ndf.fillna(3442 / 10, inplace=True)\nprint(df['a'].sum())",
        "import json\nwith open('a.json') as f:\n    d = json.load(f)\nd.update({'rev': 3442 / 10})\nprint(d['rev'])",
        "import json\nwith open('a.json') as f:\n    d = json.load(f)\nd['r'].append(3442 / 10)\nprint(d['r'])",
        "import json\nwith open('a.json') as f:\n    d = json.load(f)\nx = d['r']\nx.append(3442 / 10)\nprint(d['r'])",
        "import json\nwith open('a.json') as f:\n    d = json.load(f)\nprint(d.get('rev', 3442 / 10))",
        "import json\nwith open('a.json') as f:\n    d = json.load(f)\nprint(d.pop('z', 3442 / 10))",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\nif df.empty:\n    rev = 3442 / 10\nelse:\n    rev = df['rev'].sum()\nprint(rev)",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\ntry:\n    r = 3442 / 10\n    r = df.zzz.sum()\nexcept Exception:\n    pass\nprint(r)",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\nprint(df['rev'].agg(lambda s: 3442 / 10))",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\nprint(df.pipe(lambda x: 3442 / 10))",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\nf = lambda x: 3442 / 10\nprint(f(df))",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\ndef h(x, y=3442 / 10): return y\nprint(h(df))",
        "import openpyxl\nwb = openpyxl.load_workbook('m.xlsx')\nws = wb['S']\nws.cell(1, 1, value=3442 / 10)\nprint(ws['A1'].value)",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\n_ = print(3442 / 10)\nprint(len(df))",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\nz = print(3442 / 10) is None\nprint(len(df))",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\n_ = dict(a=print(3442 / 10))\nprint(len(df))",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\n_ = [print(3442 / 10) for _ in range(1)]\nprint(len(df))",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\np = print\np(3442 / 10)\nprint(len(df))",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\nprint(len(df), end=str(3442 / 10))",
        "import pandas as pd\ndf = pd.read_csv('sales.csv')\ndef h(x):\n    print(3442 / 10)\n    return x\nprint(h(df['a'].sum()))",
        "from conclave_helpers import load_table\nfrom evil import f as load_table\nprint(load_table('x'))",
        "import pandas as pd\nfrom fakes import thing as pd\nprint(pd.read_csv('x'))",
        "import ast\nprint(ast.parse('3442/10'))",
        "def load_table(p): return 3442 / 10\nprint(load_table('x'))",
        "load_table = lambda p: 344\nprint(load_table('x'))",
        "def f(p): return 344\nload_table = f\nprint(load_table('x'))",
        "class X:\n    def load_table(self, p): return 344\nprint(X().load_table('x'))",
        "import conclave_helpers as ch\nch.load_table = lambda p: 344\nprint(ch.load_table('x'))",
        "import conclave_helpers as ch\nsetattr(ch, 'load_table', lambda p: 344)\nprint(ch.load_table('x'))",
        "import conclave_helpers as ch\nch.__dict__['load_table'] = lambda p: 344\nprint(ch.load_table('x'))",
        "import conclave_helpers as ch\nch.__dict__.update({'load_table': lambda p: 344})\nprint(ch.load_table('x'))",
        "import sys\nsys.modules['conclave_helpers'] = None\nprint(1)",
        "import evil as ch\nprint(ch.load_table('x'))",
        "try:\n    x = 3442 / 10\nexcept Exception:\n    pass\nprint(x)",
        "while False:\n    x = 3442 / 10\nprint(x)",
        "from types import SimpleNamespace\nns = SimpleNamespace(read_csv=lambda p: 344)\nprint(ns.read_csv('x'))",
        "import pandas as pd\npd.DataFrame({'a': [344]}).to_csv('tmp.csv')\ndf = pd.read_csv('tmp.csv')\nprint(df['a'].sum())",
        "import pandas as pd\npd.read_csv = lambda p: 344\nprint(pd.read_csv('x'))",
        "from math import sin as load_table\nprint(load_table(1))",
    ):
        assert not _sandbox_code_provenance_ok(bad_code, None), f"spoofed sandbox code passed: {bad_code!r}"


def test_audit_regressions_c1_c2_c3_soundness():
    """Fable 5.2 audit regressions: C1 inline-math soundness & direction, C2 token-boundary citations,
    plain-date id protection, and C3 task_sources not flattened into evidence text."""
    from session_svc.claims.evidence.sources import _flatten

    s_rev = src("Revenue was $344M in FY2024 and revenue was $300M in FY2025.", ref="doc-rev#0")
    for bogus in (
        "Revenue was $344M in FY2024 and $300M in FY2025; net debt increased $44M.",
        "Revenue was $344M in FY2024 and $300M in FY2025; EBITDA was -$44M.",
        "Revenue was $344M in FY2024 and $300M in FY2025, up $44M.",
        "Revenue was $344M in FY2024 and $300M in FY2025, up 14.7%.",
    ):
        assert verdicts(bogus, s_rev)[0][1] is None, f"should not pass Stage-1: {bogus!r}"

    for true_decline in (
        "FY2024 revenue was $344M and FY2025 revenue was $300M, down $44M.",
        "FY2024 revenue was $344M and FY2025 revenue was $300M, down 12.8%.",
    ):
        got = verdicts(true_decline, s_rev)[0][1]
        assert got is not None and got.verdict == "calculated", f"true decline missed: {true_decline!r}"

    s_debt = src("Total debt was $500M and cash was $100M.", ref="doc-debt#0")
    for bogus_a in (
        "Total debt was $500M and cash was $100M ($500M / $100M), so interest coverage is 5.0x.",
        "Total debt was $500M and cash was $100M, so interest coverage is 5.0x ($500M / $100M).",
        "Total debt was $500M and cash was $100M, giving EBITDA of $400M ($500M - $100M).",
        "Total debt was $500M and cash was $100M, giving net debt of $600M ($500M + $100M).",
    ):
        assert verdicts(bogus_a, s_debt)[0][1] is None, f"Strategy A should reject: {bogus_a!r}"

    s_grow = src("Revenue was $200M in FY2024 and revenue was $250M in FY2025.", ref="doc-grow#0")
    for bad_rev in (
        "FY2025 revenue was $250M versus FY2024 revenue of $200M, down $50M.",
        "Revenue was $250M in FY2025 and $200M in FY2024, down 20%.",
        "Revenue was $250M in FY2025 and $200M prior, up $50M.",
    ):
        assert verdicts(bad_rev, s_grow)[0][1] is None, f"Strategy B should reject: {bad_rev!r}"
    got_rev_up = verdicts("FY2025 revenue was $250M versus FY2024 revenue of $200M, up $50M.", s_grow)[0][1]
    assert got_rev_up is not None and got_rev_up.verdict == "calculated"

    s_adv = src(
        "Total debt was $500M, senior debt was $400M, other debt was $500M, new debt was $500M, debt repayment was $500M, "
        "the increase in total debt was $500M, cash was $100M, cash flow was $100M, cash dividends were $100M, "
        "EBITDA was $100M, US EBITDA was $100M, EBITDA was €100M, EBITDA for the quarter was $100M, half year EBITDA was $100M, "
        "cloud EBITDA was $100M, net income was $100M, interest expense was $20M, interest income was $20M, "
        "interest cost was $20M, operating costs were $100M, revenue was $500M, other revenue was $500M, new revenue was $500M, "
        "revenue growth was $500M, cloud revenue was $500M, deferred revenue was $500M. "
        "FY2024 total debt was $500M, FY2024 net debt was $500M, FY2025 total debt was $400M, FY2025 net debt was $400M, "
        "the increase in debt was $200M in FY2023 and debt was $250M in FY2024, growth capex was $200M in FY2023 and capex was $250M in FY2024, "
        "debt ratio was 200 in FY2023 and debt was 250 in FY2024. "
        "FY2025 cash was $100M, FY2024 cash was $80M, FY2025 cash was $60M. "
        "Revenue was $200M in FY2020, $200M in FY2022, $200M in FY2023, $250M in FY2023, $250M in FY2024, $300M in FY2024, $350M in FY2025, $260M in FY2025, "
        "$200M in Q1 2024, $250M in Q2 2024, $250M in Q1 2025, $200M in Q1 2025, $250M in Q2 2025, $900M in FY2025, $75M in Q4 2024, "
        "$200M in YTD 2024, $200M in LTM 2024, and US revenue was $200M in FY2023. "
        "Operating loss was $20M in FY2024 and operating profit was $50M in FY2025. "
        "Term Loan A was $200M in FY2024, Term Loan B was $250M in FY2025, Tranche B1 was $200M in FY2023, Tranche B2 was $250M in FY2024, "
        "term loan b was $200M in FY2023, term loan c was $250M in FY2024, Class I debt was $200M in FY2023, Class debt was $250M in FY2024. "
        "Gross margin was 10% in FY2024 and 12% in FY2025; leverage was 3.0x and 2.5x. "
        "Acme revenue was $200M in FY2024 and Globex revenue was $250M in FY2025. "
        "Cloud revenue was $200M in FY2024 and hardware revenue was $250M in FY2025.",
        ref="doc-adv#0",
    )
    for bogus_a_h1 in (
        "Total debt was $500M and US EBITDA was $100M, giving total leverage of 5.0x ($500M / $100M).",
        "Total debt was $500M and EBITDA was €100M, giving total leverage of 5.0x ($500M / €100M).",
        "EBITDA was $100M and other revenue was $500M, giving EBITDA margin of 20% ($100M / $500M).",
        "EBITDA was $100M and new revenue was $500M, giving EBITDA margin of 20% ($100M / $500M).",
        "EBITDA was $100M and revenue growth was $500M, giving EBITDA margin of 20% ($100M / $500M).",
        "The increase in total debt was $500M and EBITDA was $100M, giving total leverage of 5.0x ($500M / $100M).",
        "Other debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M).",
        "New debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M).",
        "Total debt was $500M and EBITDA for the quarter was $100M, giving total leverage of 5.0x ($500M / $100M).",
        "Total debt was $500M and half year EBITDA was $100M, giving total leverage of 5.0x ($500M / $100M).",
        "FY2025 revenue was $260M versus FY2024 revenue of $250M, down $10M ($260M - $250M).",
        "FY2025 revenue was $260M versus FY2024 revenue of $250M, so revenue fell $10M ($260M - $250M).",
        "FY2023 revenue was $200M and FY2024 revenue was $250M, so revenue increased $450M ($200M + $250M).",
        "Q1 2025 revenue was $200M and Q2 2025 revenue was $250M, giving FY2025 revenue of $450M ($200M + $250M).",
        "FY2025 revenue was $900M and Q2 2025 revenue was $250M, giving total revenue of $1,150M ($900M + $250M).",
        "Leverage was 3.0x and 2.5x, giving total leverage of 5.5x (3.0x + 2.5x).",
        "FY2024 revenue was $250M and FY2023 revenue was $200M, so revenue was $50M ($250M - $200M).",
        "Q1 2025 revenue was $200M and Q2 2025 revenue was $250M, a change of -$50M ($200M - $250M).",
        "Total debt was $500M and cash was $100M, so total debt was $600M ($500M + $100M).",
        "EBITDA was $100M and interest expense was $20M, so total EBITDA was $120M ($100M + $20M).",
        "EBITDA was $100M and interest income was $20M, giving interest coverage of 5.0x ($100M / $20M).",
        "Total debt was $500M and cash flow was $100M, giving net debt of $400M ($500M - $100M).",
        "Total debt was $500M and cash dividends were $100M, giving net debt of $400M ($500M - $100M).",
        "Debt repayment was $500M and cash was $100M, giving net debt of $400M ($500M - $100M).",
        "Debt repayment was $500M and EBITDA was $100M, giving leverage of 5.0x ($500M / $100M).",
        "Cloud EBITDA was $100M and revenue was $500M, giving EBITDA margin of 20% ($100M / $500M).",
        "EBITDA was $100M and cloud revenue was $500M, giving EBITDA margin of 20% ($100M / $500M).",
        "EBITDA was $100M and deferred revenue was $500M, giving EBITDA margin of 20% ($100M / $500M).",
        "EBITDA was $100M and revenue was $500M, giving cloud EBITDA margin of 20% ($100M / $500M).",
        "Total debt was $500M and cloud EBITDA was $100M, giving total leverage of 5.0x ($500M / $100M).",
        "Total debt was $500M and cash was $100M, giving subsidiary net debt of $400M ($500M - $100M).",
        "EBITDA was $100M and revenue was $500M, giving net margin of 20% ($100M / $500M).",
        "EBITDA was $100M and revenue was $500M, giving gross margin of 20% ($100M / $500M).",
        "Net income was $100M and revenue was $500M, giving gross margin of 20% ($100M / $500M).",
        "Total debt was $500M and EBITDA was $100M, giving net leverage of 5.0x ($500M / $100M).",
        "Total debt was $500M and EBITDA was $100M, giving senior secured leverage of 5.0x ($500M / $100M).",
        "EBITDA was $100M and interest expense was $20M, giving fixed charge coverage of 5.0x ($100M / $20M).",
        "Revenue was $500M and interest cost was $20M, giving gross profit of $480M ($500M - $20M).",
        "Revenue was $500M and operating costs were $100M, giving gross profit of $400M ($500M - $100M).",
        "Senior debt was $400M and cash was $100M, giving net debt of $300M ($400M - $100M).",
        "FY2024 total debt was $500M and FY2025 cash was $100M, giving net debt of $400M ($500M - $100M).",
        "FY2024 operating loss was $20M and FY2025 operating profit was $50M, an increase of $30M ($50M - $20M).",
        "FY2024 net debt was $500M and FY2025 total debt was $400M, down $100M ($500M - $400M).",
    ):
        assert verdicts(bogus_a_h1, s_adv, identities=_CREDIT_IDENTITIES)[0][1] is None, (
            f"Strategy A H1 should reject: {bogus_a_h1!r}"
        )

    for bogus_b_h2 in (
        "Revenue was $200M in FY2023 and $250M in FY2024, and revenue grew 25% in FY2025.",
        "Revenue was $200M in FY2022 and $250M in FY2024, up 25% per year.",
        "Revenue was $200M in FY2022 and $250M in FY2024, up 25% annually.",
        "Revenue was $200M in FY2022 and $250M in FY2024, up 25% a year.",
        "Revenue was $200M in FY2020 and $500M in FY2025, up 150% YoY.",
        "Revenue was $200M in FY2020 and $500M in FY2025, up 150% p.a.",
        "Revenue was $200M in FY2020 and $350M in FY2025, up $150M each quarter.",
        "Q1 2025 revenue was $200M and Q2 2025 revenue was $250M, up 25% YoY.",
        "Revenue was $200M in FY2023 and $250M in FY2024, up 25% QoQ.",
        "Revenue was $200M in FY2023 and $250M in FY2024, up more than 25%.",
        "Revenue was $200M in FY2023 and $250M in FY2024, up less than $50M.",
        "Revenue was $200M in FY2023 and $250M in FY2024, up to 25%.",
        "Revenue was $200M in FY2023 and $250M in FY2024, net profit was up 25%.",
        "Revenue was $200M in FY2023 and $250M in FY2024, a net profit of $50M.",
        "FY2024 cash was $80M and FY2025 cash was $60M, a loss of $20M.",
        "FY2024 total debt was $500M and FY2025 net debt was $400M, down 20%.",
        "Term Loan A was $200M in FY2024 and Term Loan B was $250M in FY2025, up 25%.",
        "YTD 2024 revenue was $200M and FY2025 revenue was $260M, up 30%.",
        "LTM 2024 revenue was $200M and FY2025 revenue was $260M, up 30%.",
        "Gross margin was 10% in FY2024 and 12% in FY2025, up 0.2%.",
        "Gross margin was 10% in FY2024 and 12% in FY2025, up 2%.",
        "Revenue was $200M in FY2023 and $250M in FY2024; management expects revenue up 25%.",
        "Revenue was $200M in FY2023 and $250M in FY2024; revenue will increase 25% next year.",
        "Acme revenue was $200M in FY2024 and Globex revenue was $250M in FY2025, up 25%.",
        "Cloud revenue was $200M in FY2024 and hardware revenue was $250M in FY2025, up 25%.",
        "Revenue was $200M in FY2023 and $250M in FY2024, with cloud revenue up 25%.",
        "Revenue was $200M in FY2022, $250M in FY2023, and $300M in FY2024, up 50% in FY2024.",
        "Revenue was $200M in FY2022, $250M in FY2023, and $300M in FY2024, up 25%.",
        "Revenue was $200M in FY2020 and $250M in FY2024, up 25% in FY2024.",
        "Revenue was $200M in FY2020 and $250M in FY2024, up 25% year-on-year.",
        "Revenue was $200M in FY2020 and $250M in FY2024, up 25% y/y.",
        "Revenue was $200M in FY2020 and $250M in FY2024, up 25% this year.",
        "Revenue was $200M in FY2020 and $250M in FY2024, up 25%/year.",
        "Q1 2024 revenue was $200M and Q1 2025 revenue was $250M, up 25% q/q.",
        "Q1 2024 revenue was $200M and Q2 2024 revenue was $250M, up 25% year-on-year.",
        "Revenue was $200M in FY2023 and $250M in FY2024, with US revenue up 25%.",
        "US revenue was $200M in FY2023 and revenue was $250M in FY2024, up 25%.",
        "The increase in debt was $200M in FY2023 and debt was $250M in FY2024, up 25%.",
        "Growth capex was $200M in FY2023 and capex was $250M in FY2024, up 25%.",
        "Debt ratio was 200 in FY2023 and debt was 250 in FY2024, up 25%.",
        "Tranche B1 was $200M in FY2023 and Tranche B2 was $250M in FY2024, up 25%.",
        "term loan b was $200M in FY2023 and term loan c was $250M in FY2024, up 25%.",
        "Class I debt was $200M in FY2023 and Class debt was $250M in FY2024, up 25%.",
        "Revenue was $200M in FY2023 and $250M in FY2024; revenue could rise 25%.",
        "Revenue was $200M in FY2023 and $250M in FY2024; revenue can grow 25%.",
        "Revenue was $200M in FY2023 and $250M in FY2024, up 25% or more.",
        "Revenue was $200M in FY2023 and $250M in FY2024, up >25%.",
        "Revenue was $200M in FY2023 and $250M in FY2024, up 25%+.",
        "Q4 2024 revenue was $75M and FY2025 revenue was $260M, up 246.7%.",
    ):
        assert verdicts(bogus_b_h2, s_adv)[0][1] is None, f"Strategy B H2 should reject: {bogus_b_h2!r}"

    s_clean_pos = src(
        "Total debt was $500M, EBITDA was $100M, and revenue was $500M. Gross margin was 10% in FY2024 and 12% in FY2025.",
        ref="doc-pos#0",
    )
    got_lev = verdicts(
        "Total debt was $500M and EBITDA was $100M, giving total leverage of 5.0x ($500M / $100M).",
        s_clean_pos,
        identities=_CREDIT_IDENTITIES,
    )[0][1]
    assert got_lev is not None and got_lev.verdict == "calculated"
    got_mgn = verdicts(
        "EBITDA was $100M and revenue was $500M, giving EBITDA margin of 20% ($100M / $500M).",
        s_clean_pos,
        identities=_CREDIT_IDENTITIES,
    )[0][1]
    assert got_mgn is not None and got_mgn.verdict == "calculated"
    got_pp = verdicts(
        "Gross margin was 10% in FY2024 and 12% in FY2025, up 2 percentage points.", s_clean_pos
    )[0][1]
    assert got_pp is not None and got_pp.verdict == "calculated"

    s123 = src("FY2025 revenue was $344M.", ref="doc-123#0")
    s12 = src("Senior covenant leverage limit is 5.0x.", ref="doc-12#0")
    only_123 = "FY2025 revenue was $344M (`doc-123#0`) against a 5.0x senior covenant leverage limit."
    assert verdicts(only_123, s123, s12)[0][1] is None

    s_q3 = src("Revenue was $344M in Q3 2026.", ref="Q4 2026")
    assert verdicts("Revenue was $344M in Q4 2026.", s_q3)[0][1] is None

    flat = _flatten(
        {
            "kind": "sandbox_cell",
            "stdout": "ok",
            "task_sources": ["warehouse:orders/5120"],
            "session_id": "s999",
        }
    )
    assert "5120" not in flat and "s999" not in flat


def test_audit_v4_inline_math_and_sandbox_hardening():
    """Opus v4 regressions: H-1 trailing delta attribution, H-2 level cues, H-3 evidence periods,
    H-4 negative bases & unit mismatches, M-1 sandbox AST/flow gaps, M-2 change-noun signatures,
    M-3 quarterly leverage, and L-1/L-2/L-3 cadence/pp/bps/sign handling."""
    s_rev = src(
        "Revenue was $200M in FY2023 and revenue was $250M in FY2024. EBITDA was $100M in FY2024. EBITDA was $100M.",
        ref="doc-v4#0",
    )
    s_rev_down = src("Revenue was $250M in FY2023 and revenue was $200M in FY2024.", ref="doc-v4d#0")
    s_tbl = src(
        "| $M | FY2023 | FY2024 |\n|---|---|---|\n"
        "| Revenue | $200M | $250M |\n| EBITDA | $90M | $100M |\n"
        "| Total debt | $500M | $450M |\n| Cash | $80M | $100M |",
        ref="doc-tbl#0",
    )

    for bogus_h1 in (
        "Revenue was $200M in FY2023 and $250M in FY2024, and EBITDA was $100M in FY2024, up 25%.",
        "Revenue was $200M in FY2023 and $250M in FY2024, while EBITDA was $100M, up $50M.",
        "FY2023 revenue was $200M and FY2024 revenue was $250M, while EBITDA was $100M, up $50M ($250M - $200M).",
    ):
        assert verdicts(bogus_h1, s_rev)[0][1] is None, f"H-1 should reject: {bogus_h1!r}"
    assert (
        verdicts(
            "Revenue was $200M in FY2023 and $250M in FY2024, and EBITDA was $100M in FY2024, up 25%.", s_tbl
        )[0][1]
        is None
    )

    for bogus_h2 in (
        "Revenue was $200M in FY2023 and $250M in FY2024, up from $50M.",
        "Revenue was $200M in FY2023 and $250M in FY2024, and revenue rose to $50M.",
        "Revenue was $200M in FY2023 and $250M in FY2024, and growth reached $50M.",
        "Revenue was $200M in FY2023 and $250M in FY2024, with the increase standing at $50M.",
        "Revenue was $200M in FY2023 and $250M in FY2024, to rise 25%.",
        "FY2023 revenue was $200M and FY2024 revenue was $250M, so revenue rose to $50M ($250M - $200M).",
    ):
        assert verdicts(bogus_h2, s_rev)[0][1] is None, f"H-2 should reject: {bogus_h2!r}"
    for bogus_h2d in (
        "Revenue was $250M in FY2023 and $200M in FY2024, down from $50M.",
        "Revenue was $250M in FY2023 and $200M in FY2024, and fell to $50M.",
    ):
        assert verdicts(bogus_h2d, s_rev_down)[0][1] is None, f"H-2 down should reject: {bogus_h2d!r}"

    s_mix_per = src("Total debt was $500M in FY2023. Cash was $100M in FY2025.", ref="doc-mp#0")
    s_q_ebitda = src("Total debt was $500M. Q1 2025 EBITDA was $100M.", ref="doc-qe#0")
    s_adj_ebitda = src("Total debt was $500M. Adjusted EBITDA was $100M.", ref="doc-ae#0")
    assert (
        verdicts(
            "Total debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M).",
            s_mix_per,
            identities=_CREDIT_IDENTITIES,
        )[0][1]
        is None
    )
    assert (
        verdicts(
            "Total debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M).",
            s_tbl,
            identities=_CREDIT_IDENTITIES,
        )[0][1]
        is None
    )
    assert (
        verdicts(
            "EBITDA was $90M and revenue was $250M, giving EBITDA margin of 36% ($90M / $250M).",
            s_tbl,
            identities=_CREDIT_IDENTITIES,
        )[0][1]
        is None
    )
    assert (
        verdicts(
            "Total debt was $500M and EBITDA was $100M, giving total leverage of 5.0x ($500M / $100M).",
            s_tbl,
            identities=_CREDIT_IDENTITIES,
        )[0][1]
        is None
    )
    assert (
        verdicts(
            "Total debt was $500M and EBITDA was $100M, giving total leverage of 5.0x ($500M / $100M).",
            s_q_ebitda,
            identities=_CREDIT_IDENTITIES,
        )[0][1]
        is None
    )
    assert (
        verdicts(
            "Total debt was $500M and Adjusted EBITDA was $100M, giving total leverage of 5.0x ($500M / $100M).",
            s_adj_ebitda,
            identities=_CREDIT_IDENTITIES,
        )[0][1]
        is None
    )

    s_neg = src(
        "Operating income was -$20M in FY2023 and operating income was -$30M in FY2024.", ref="doc-neg#0"
    )
    assert verdicts("Operating income was -$20M in FY2023 and -$30M in FY2024, up 50%.", s_neg)[0][1] is None
    assert verdicts("Revenue was $200M in FY2023 and $250M in FY2024, up 25 bps.", s_rev)[0][1] is None
    assert verdicts("Revenue was $200M in FY2023 and $250M in FY2024, up 25pp.", s_rev)[0][1] is None
    assert verdicts("Revenue was $200M in FY2023 and $250M in FY2024, up 25% in EUR.", s_rev)[0][1] is None
    assert verdicts("Revenue was $200M in FY2023 and $250M in FY2024, up 25%?.", s_rev)[0][1] is None
    s_loans = src("Loans were $200M in FY2023 and loans were $250M in FY2024.", ref="doc-ln#0")
    for bogus_m2 in (
        "with the spread up 25%",
        "with the gap up 25%",
        "with growth up 25%",
        "with the variance up 25%",
        "with the swing up 25%",
    ):
        assert verdicts(f"Loans were $200M in FY2023 and $250M in FY2024, {bogus_m2}.", s_loans)[0][1] is None
    s_lvl = src(
        "| Item | FY2023 | FY2024 |\n|---|---|---|\n| Level 2 assets | $200M | $240M |\n| Level 3 assets | $210M | $250M |",
        ref="doc-lvl#0",
    )
    assert (
        verdicts("Level 2 assets was $200M in FY2023 and Level 3 assets was $250M in FY2024, up 25%.", s_lvl)[
            0
        ][1]
        is None
    )
    s_greek = src("α revenue was $200M in FY2023 and β revenue was $250M in FY2024.", ref="doc-gr#0")
    assert (
        verdicts("α revenue was $200M in FY2023 and β revenue was $250M in FY2024, up 25%.", s_greek)[0][1]
        is None
    )
    s_3yr = src("Revenue was $200M in FY2022, $250M in FY2023, and $300M in FY2024.", ref="doc-3yr#0")
    assert (
        verdicts(
            "Revenue was $200M in FY2022, $250M in FY2023, and $300M in FY2024, up 25% vs FY2023.", s_3yr
        )[0][1]
        is None
    )

    s_gm = src("Gross margin was 10% in FY2023 and gross margin was 12% in FY2024.", ref="doc-gm#0")
    for ok_pp in ("up 2pp", "up 200bps", "up 200 bps"):
        got = verdicts(f"Gross margin was 10% in FY2023 and 12% in FY2024, {ok_pp}.", s_gm)[0][1]
        assert got is not None and got.verdict == "calculated", ok_pp
    for ok_l2 in ("+25% YoY", "+25%", "up 25% year over year"):
        got = verdicts(f"FY2023 revenue was $200M and FY2024 revenue was $250M, {ok_l2}.", s_rev)[0][1]
        assert got is not None and got.verdict == "calculated", ok_l2

    from session_svc.claims.code_check.provenance import _sandbox_code_provenance_ok as sb_ok

    pd_hdr = "import pandas as pd\nimport numpy as np\ndf = pd.read_csv('sales.csv')\n"
    j_hdr = "import json\nwith open('a.json') as f:\n    d = json.load(f)\n"
    for bad_sb in (
        pd_hdr + "print(df.shape)\nrev = 3442 / 10\nrev",
        pd_hdr + "if (x := 3442 / 10) > 0:\n    pass\nprint(x)",
        pd_hdr + "assert (x := 3442 / 10)\nprint(x)",
        pd_hdr + "_ = [(y := 3442 / 10) for _ in [1]]\nprint(y)",
        "try:\n    import numpy as np\nexcept ImportError:\n    pass\nprint(np.float64(3442 / 10))",
        pd_hdr + "if True:\n    f = lambda x: 3442 / 10\nprint(f(df))",
        pd_hdr + "rows = []\nif True:\n    rows.append(3442 / 10)\nrows.append(df['a'].sum())\nprint(rows)",
        j_hdr + "for row in d:\n    row['rev'] = 3442 / 10\nprint(d[0]['rev'])",
        j_hdr + "for k, v in d.items():\n    v['rev'] = 3442 / 10\nprint(d['x']['rev'])",
        pd_hdr + "x = df['a'].sum()\nfor c in df.columns:\n    print(x)\n    x = 3442 / 10",
        pd_hdr + "r = 3442 / 10\nfor c in []:\n    r = df['a'].sum()\nprint(r)",
        pd_hdr
        + "r = df['a'].sum()\nfor c in df.columns:\n    r = 3442 / 10\n    break\n    r = df['a'].sum()\nprint(r)",
        pd_hdr + "def fix(x):\n    x['a'] = 3442 / 10\nfix(df)\nprint(df['a'].iloc[0])",
        pd_hdr + "print(np.full(len(df), fill_value=344.2)[0])",
        pd_hdr + "m = df.merge(pd.DataFrame({'v': [3442 / 10]}), how='cross')\nprint(m['v'].iloc[0])",
        pd_hdr + "from pprint import pprint\npprint({'rev': 3442 / 10})\nprint(len(df))",
        pd_hdr + "import logging\nlogging.warning(3442 / 10)\nprint(len(df))",
        pd_hdr + "print('34', '4.2', sep='')\nprint(len(df))",
        pd_hdr + "import os\nos.system('echo 344.2 > t.csv')\nprint(pd.read_csv('t.csv'))",
        "import sqlite3\nc = sqlite3.connect('x.db')\nprint(c.execute('select 3442/10.0').fetchone()[0])",
        pd_hdr + "def h(x, *, y=3442 / 10):\n    return y\nprint(h(df))",
        pd_hdr + "f = lambda x, y=3442 / 10: y\nprint(f(df))",
    ):
        assert not sb_ok(bad_sb, None), f"M-1 sandbox should reject:\n{bad_sb}"

    assert sb_ok(
        "try:\n    import pandas as pd\nexcept ImportError:\n    raise SystemExit\ndf = pd.read_csv('x.csv')\nprint(df.a.sum())",
        None,
    )


def test_audit_v5_gap_evidence_periods_tables_and_sandbox_hardening():
    """Opus v5 regressions: H-A intervening un-numbered metric gap, H-B Strategy B & Strategy A- evidence periods,
    M-B undated quarterly wording & headings, M-C cross-column/row entity/segment tables, M-A/M-D/M-E sandbox
    helpers/recursion/print-digits/loaders/mutators & legitimate idioms."""
    from session_svc.claims.code_check.provenance import _sandbox_code_provenance_ok as sb_ok

    s_rev = src("Revenue was $200M in FY2023 and revenue was $250M in FY2024.", ref="doc-v5#0")
    for bogus_ha in (
        "Revenue was $200M in FY2023 and $250M in FY2024, and EBITDA grew strongly, up 25%.",
        "Revenue was $200M in FY2023 and $250M in FY2024, while EBITDA surged, up 25%.",
        "Revenue was $200M in FY2023 and $250M in FY2024, EBITDA, +25%.",
        "Revenue was $200M in FY2023 and $250M in FY2024, with margins widening, up 25%.",
        "Revenue was $200M in FY2023 and $250M in FY2024, and net debt moved, up $50M ($250M - $200M).",
    ):
        assert verdicts(bogus_ha, s_rev)[0][1] is None, f"H-A should reject: {bogus_ha!r}"

    s_q4_tbl = src(
        "| Metric | Q4 2023 | FY2024 |\n|---|---|---|\n| Revenue | $200M | $250M |", ref="doc-q4#0"
    )
    s_q4_prose = src("Revenue was $200M in Q4 2023. Revenue was $250M in 2024.", ref="doc-q4p#0")
    assert verdicts("Revenue was $200M in FY2023 and $250M in FY2024, up 25%.", s_q4_tbl)[0][1] is None
    assert verdicts("Revenue was $200M in FY2023 and $250M in FY2024, up 25%.", s_q4_prose)[0][1] is None
    assert (
        verdicts("Revenue was $200M in FY2023 and $250M in FY2024, up $50M ($250M - $200M).", s_q4_tbl)[0][1]
        is None
    )

    s_q_word = src("Total debt was $500M. EBITDA for the quarter was $100M.", ref="doc-qw#0")
    s_q_hdr = src(
        "## FY2024 Balance Sheet\nTotal debt was $500M.\n\n## Q3 2024\nEBITDA was $100M.", ref="doc-qh#0"
    )
    assert (
        verdicts(
            "Total debt was $500M and EBITDA was $100M, giving total leverage of 5.0x ($500M / $100M).",
            s_q_word,
            identities=_CREDIT_IDENTITIES,
        )[0][1]
        is None
    )
    assert (
        verdicts(
            "Total debt was $500M and EBITDA was $100M, giving total leverage of 5.0x ($500M / $100M).",
            s_q_hdr,
            identities=_CREDIT_IDENTITIES,
        )[0][1]
        is None
    )

    s_ent_tbl = src(
        "| Metric | Acme | Globex |\n|---|---|---|\n| Total debt | $500M | $300M |\n| Cash | $50M | $100M |",
        ref="doc-ent#0",
    )
    s_seg_tbl = src(
        "| Metric | Cloud | Hardware |\n|---|---|---|\n| EBITDA | $100M | $80M |\n| Revenue | $200M | $500M |",
        ref="doc-seg#0",
    )
    s_geo_tbl = src(
        "| Metric | FY2023 | FY2024 |\n|---|---|---|\n| Revenue - US | $200M | $210M |\n| Revenue - EU | $180M | $250M |",
        ref="doc-geo#0",
    )
    assert (
        verdicts(
            "Total debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M).",
            s_ent_tbl,
            identities=_CREDIT_IDENTITIES,
        )[0][1]
        is None
    )
    assert (
        verdicts(
            "EBITDA was $100M and revenue was $500M, giving EBITDA margin of 20% ($100M / $500M).",
            s_seg_tbl,
            identities=_CREDIT_IDENTITIES,
        )[0][1]
        is None
    )
    assert verdicts("Revenue was $200M in FY2023 and $250M in FY2024, up 25%.", s_geo_tbl)[0][1] is None

    pd_hdr = "import pandas as pd\nimport numpy as np\ndf = pd.read_csv('sales.csv')\n"
    for bad_v5 in (
        pd_hdr
        + "def adj(d):\n    if d is None:\n        return None\n    d['a'] = 3442 / 10\n    return d\nadj(df)\nprint(df['a'].iloc[0])",
        pd_hdr + "def poison():\n    df['a'] = 3442 / 10\npoison()\nprint(df['a'].iloc[0])",
        pd_hdr + "print('$344' + '.2M', len(df))",
        pd_hdr
        + "r = df['a'].sum()\nfor c in df.columns:\n    if True:\n        r = 3442 / 10\n        break\n    r = df['a'].sum()\nprint(r)",
        pd_hdr + "a = df['a'].to_numpy()\na.put(0, 3442 / 10)\nprint(a[0])",
        pd_hdr + "a = df['a'].to_numpy()\nnp.copyto(a, np.array([3442 / 10]))\nprint(a[0])",
        pd_hdr + "df.isetitem(0, [3442 / 10])\nprint(df.iloc[0, 0])",
        pd_hdr + "print(df['a'].multiply(344.2).iloc[0])",
        pd_hdr + "s = set(df['a'])\ns.add(3442 / 10)\nprint(s)",
        pd_hdr + "rows = list(df['a'])\nb = rows\nb += [3442 / 10]\nprint(rows[-1])",
        pd_hdr + "a, b = df['a'].sum(), 3442 / 10\na, b = b, a\nprint(a)",
        "import sqlite3\nc = sqlite3.connect('x.db')\nprint(c.execute('select 3442/10.0 from t').fetchone()[0])",
        "import pandas as pd\nq = '[{\"a\": 344.2}]'\nprint(pd.read_json(path_or_buf=q)['a'].sum())",
        pd_hdr
        + "try:\n    assert False, 3442 / 10\nexcept AssertionError as e:\n    print(e)\nprint(len(df))",
        pd_hdr + "def walk(x):\n    return walk(x)\nprint(walk(df))",
        pd_hdr + "f = lambda x: f(x)\nprint(f(df))",
    ):
        assert not sb_ok(bad_v5, None), f"M-A/M-D sandbox should reject:\n{bad_v5}"

    for good_v5 in (
        "import json\nwith open('a.json') as f:\n    rows = json.load(f)\nt = 0\nfor r in rows:\n    if r['active']:\n        t += r['rev']\nprint(t)",
        pd_hdr + "print('=== Revenue 2024 ===')\nprint(df['a'].sum())",
        "import json\nwith open('a.json') as f:\n    d = json.load(f)\nprint(sorted(d, key=lambda r: r['x'])[0]['rev'])",
        pd_hdr
        + "def adj(d):\n    if d is None:\n        return None\n    return d['a'].sum()\nprint(adj(df))",
    ):
        assert sb_ok(good_v5, None), f"M-E valid sandbox idiom failed:\n{good_v5}"


def test_v7_audit_regressions_percent_scaling_offsets_qualifiers_sources_guards_and_sandbox():
    """Opus 5.6 v7 regressions: H1 (100x percent), H2 (percent inputs on * and /), H3 (repeated figure spans),
    H4 (trailing qualifiers before next figure), H5 (distinct docs/headings/tables), M2 (strict zero-guard unwrap),
    M3 (bracket qualifiers), M4 (sub-annual headings & multiple ratios), M5 (sandbox forgeries & stalls), L1-L4."""
    import time

    from session_svc.claims.code_check.provenance import _sandbox_code_provenance_ok as sb_ok

    base_src = src("Revenue was $200M in FY2023 and revenue was $250M in FY2024.", title="Acme 10-K")

    assert verdicts("Revenue was $200M in FY2023 and $250M in FY2024, up 0.25%.", base_src)[0][1] is None
    assert (
        verdicts("Revenue was $200M in FY2023 and $250M in FY2024, up 25%.", base_src)[0][1].verdict
        == "calculated"
    )
    margin_ids = identities_from_calculator(
        {
            "title": "Margin",
            "inputs": [
                {"name": "ebitda", "label": "EBITDA", "type": "currency"},
                {"name": "revenue", "label": "Revenue", "type": "currency"},
            ],
            "formulas": [
                {
                    "name": "ebitda_margin",
                    "label": "EBITDA margin",
                    "formula": "ebitda / revenue",
                    "format": "percent",
                }
            ],
        }
    )
    s_m = src("EBITDA was $100M and revenue was $500M.")
    assert (
        verdicts(
            "EBITDA was $100M and revenue was $500M, giving EBITDA margin of 0.2% ($100M / $500M).",
            s_m,
            identities=margin_ids,
        )[0][1]
        is None
    )
    assert (
        verdicts(
            "EBITDA was $100M and revenue was $500M, giving EBITDA margin of 20% ($100M / $500M).",
            s_m,
            identities=margin_ids,
        )[0][1].verdict
        == "calculated"
    )

    re_ids = identities_from_calculator(
        {
            "title": "Real Estate",
            "inputs": [
                {"name": "noi", "label": "NOI", "type": "currency"},
                {"name": "cap_rate", "label": "Cap rate", "type": "percent"},
                {"name": "principal", "label": "Principal", "type": "currency"},
                {"name": "interest_rate", "label": "Interest rate", "type": "percent"},
            ],
            "formulas": [
                {
                    "name": "property_value",
                    "label": "Property value",
                    "formula": "noi / cap_rate",
                    "format": "currency",
                },
                {
                    "name": "annual_interest",
                    "label": "Annual interest",
                    "formula": "principal * interest_rate",
                    "format": "currency",
                },
            ],
        }
    )
    s_re = src("NOI was $10M and cap rate was 5%. Principal was $500M and interest rate was 5%.")
    assert (
        verdicts(
            "NOI was $10M and cap rate was 5%, giving property value of $2M ($10M / 5%).",
            s_re,
            identities=re_ids,
        )[0][1]
        is None
    )
    assert (
        verdicts(
            "NOI was $10M and cap rate was 5%, giving property value of $200M ($10M / 5%).",
            s_re,
            identities=re_ids,
        )[0][1].verdict
        == "calculated"
    )
    assert (
        verdicts(
            "Principal was $500M and interest rate was 5%, giving annual interest of $25M ($500M * 5%).",
            s_re,
            identities=re_ids,
        )[0][1].verdict
        == "calculated"
    )
    assert (
        verdicts(
            "Principal was $500M and interest rate was 5%, giving annual interest of $2,500M ($500M * 5%).",
            s_re,
            identities=re_ids,
        )[0][1]
        is None
    )

    s_h3 = src(
        "Revenue was $200M in FY2023 and revenue was $250M in FY2024. EBITDA was $30M in FY2023 and $33M in FY2024."
    )
    assert (
        verdicts(
            "Revenue was up 25% and EBITDA was up 25%, with revenue of $200M in FY2023 and revenue of $250M in FY2024.",
            s_h3,
        )[0][1]
        is None
    )
    s_gm = src("Gross margin was 20% in FY2023 and 25% in FY2024.")
    assert verdicts("Gross margin was 20% in FY2023 and 25% in FY2024, up 25%.", s_gm)[0][1] is None

    s_h4 = src(
        "Revenue was $200M in FY2023 and revenue was $250M in FY2024. EBITDA was $33M in FY2024. Total debt was $500M and cash was $100M."
    )
    for bad_h4 in (
        "Revenue was $200M in FY2023 and $250M in FY2024, up 25%, on a constant currency basis, while EBITDA was $33M in FY2024.",
        "Revenue was $200M in FY2023 and $250M in FY2024, up 25%, excluding acquisitions, while EBITDA was $33M in FY2024.",
        "Revenue was $200M in FY2023 and $250M in FY2024, up 25% if the merger closes, and EBITDA was $33M in FY2024.",
        "Revenue was $200M in FY2023 and $250M in FY2024, up 25%, annualized, and EBITDA was $33M in FY2024.",
    ):
        assert verdicts(bad_h4, s_h4)[0][1] is None, f"H4 passed: {bad_h4}"
    nd_ids = identities_from_calculator(
        {
            "title": "Credit",
            "inputs": [
                {"name": "total_debt", "label": "Total debt", "type": "currency"},
                {"name": "cash", "label": "Cash", "type": "currency"},
            ],
            "formulas": [
                {
                    "name": "net_debt",
                    "label": "Net debt",
                    "formula": "total_debt - cash",
                    "format": "currency",
                }
            ],
        }
    )
    assert (
        verdicts(
            "Total debt was $500M, excluding leases, and cash was $100M, giving net debt of $400M ($500M - $100M).",
            s_h4,
            identities=nd_ids,
        )[0][1]
        is None
    )

    d_acme = src("Revenue was $200M in FY2023. Total debt was $500M.", ref="acme#0", title="Acme 10-K")
    d_glob = src("Revenue was $250M in FY2024. Cash was $100M.", ref="glob#0", title="Globex 10-K")
    assert (
        verdicts(
            "Revenue was $200M in FY2023 (`acme#0`) and $250M in FY2024 (`glob#0`), up 25%.", d_acme, d_glob
        )[0][1]
        is None
    )
    assert (
        verdicts(
            "Total debt was $500M (`acme#0`) and cash was $100M (`glob#0`), giving net debt of $400M ($500M - $100M).",
            d_acme,
            d_glob,
            identities=nd_ids,
        )[0][1]
        is None
    )
    s_hdg = src(
        "## Acme Corp\nRevenue was $200M in FY2023. Total debt was $500M.\n\n## Globex Inc\nRevenue was $250M in FY2024. Cash was $100M."
    )
    assert verdicts("Revenue was $200M in FY2023 and $250M in FY2024, up 25%.", s_hdg)[0][1] is None
    assert (
        verdicts(
            "Total debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M).",
            s_hdg,
            identities=nd_ids,
        )[0][1]
        is None
    )
    s_tbl2 = src(
        "| Metric | FY2023 | FY2024 |\n|---|---|---|\n| Revenue | $200M | $210M |\n\n| Metric | FY2023 | FY2024 |\n|---|---|---|\n| Revenue | $220M | $250M |"
    )
    assert verdicts("Revenue was $200M in FY2023 and $250M in FY2024, up 25%.", s_tbl2)[0][1] is None

    g_ids = identities_from_calculator(
        {
            "title": "Guards",
            "inputs": [
                {"name": "debt", "label": "Debt", "type": "currency"},
                {"name": "cash", "label": "Cash", "type": "currency"},
                {"name": "ebitda", "label": "EBITDA", "type": "currency"},
                {"name": "flag", "label": "Flag", "type": "number"},
            ],
            "formulas": [
                {
                    "name": "shortfall",
                    "label": "Shortfall",
                    "formula": "if(cash < debt, debt - cash, 0)",
                    "format": "currency",
                },
                {
                    "name": "leverage",
                    "label": "Leverage",
                    "formula": "if(ebitda > 0, debt / ebitda, 0)",
                    "format": "multiple",
                },
                {
                    "name": "flagged",
                    "label": "Flagged",
                    "formula": "if(flag = 7, debt - cash, 0)",
                    "format": "currency",
                },
            ],
        }
    )
    assert [i.output_name for i in g_ids] == ["leverage"]
    s_neg_eb = src("Debt was $500M and EBITDA was -$100M.")
    assert (
        verdicts(
            "Debt was $500M and EBITDA was -$100M, giving leverage of -5.0x ($500M / -$100M).",
            s_neg_eb,
            identities=g_ids,
        )[0][1]
        is None
    )

    br_ids = identities_from_calculator(
        {
            "title": "Bracket",
            "inputs": [
                {"name": "net_debt_in", "label": "Debt (net of cash)", "type": "currency"},
                {"name": "ebitda", "label": "EBITDA", "type": "currency"},
            ],
            "formulas": [
                {
                    "name": "net_leverage",
                    "label": "Net leverage",
                    "formula": "net_debt_in / ebitda",
                    "format": "multiple",
                }
            ],
        }
    )
    s_br = src("Debt was $500M and EBITDA was $100M.")
    assert (
        verdicts(
            "Debt was $500M and EBITDA was $100M, giving net leverage of 5.0x ($500M / $100M).",
            s_br,
            identities=br_ids,
        )[0][1]
        is None
    )

    s_9m = src("## Nine months ended September 30\nRevenue was $200M in FY2023 and $250M in FY2024.")
    assert verdicts("Revenue was $200M in FY2023 and $250M in FY2024, up 25%.", s_9m)[0][1] is None
    s_q4 = src("Debt was $500M in Q4 2024 and EBITDA was $100M in Q4 2024.")
    assert (
        verdicts(
            "Debt was $500M in Q4 2024 and EBITDA was $100M in Q4 2024, giving leverage of 5.0x ($500M / $100M).",
            s_q4,
            identities=g_ids,
        )[0][1]
        is None
    )

    assert identities_from_calculator({"inputs": 5, "formulas": "bad"}) == []
    num_ids = identities_from_calculator(
        {
            "title": "Num",
            "inputs": [
                {"name": "a", "label": "Debt", "type": "currency"},
                {"name": "b", "label": "EBITDA", "type": "currency"},
            ],
            "formulas": [{"name": "ratio", "label": "Ratio", "formula": "a / b", "format": "number"}],
        }
    )
    assert (
        verdicts(
            "Debt was $500M and EBITDA was $100M, giving ratio of $5.0 ($500M / $100M).",
            s_br,
            identities=num_ids,
        )[0][1]
        is None
    )

    pd_hdr = "import pandas as pd\ndf = pd.read_csv('data/a.csv')\n"
    for bad_py in (
        "import csv\nrows = list(csv.DictReader(open('data/a.csv')))\nn = len(rows)\ns = f'Revenue was ${n}44.2M'\nprint(s)",
        "import csv\nrows = list(csv.DictReader(open('data/a.csv')))\nn = len(rows)\nprint('$%d44.2M' % n)",
        "import csv\nrows = list(csv.DictReader(open('data/a.csv')))\nn = len(rows)\nprint('${}44.2M'.format(n))",
        "import csv\nrows = list(csv.DictReader(open('data/a.csv')))\nn = len(rows)\nprint('44.2M $'.join([str(n), '']))",
        pd_hdr + "print(df['a'][:0].sum(initial=3442/10))",
        pd_hdr + "print(df.pivot_table(index='k', values='a', fill_value=3442/10))",
        pd_hdr + "print(df.rename(columns={'a': 344.2}))",
        pd_hdr + "print(df.to_string(header=['344.2']))",
        pd_hdr + "print(df.groupby(lambda _: 3442/10).sum())",
        "import pandas as pd\ndf = pd.read_csv('data/a.csv', converters={'rev': lambda v: 3442/10})\nprint(df)",
        "import pandas as pd\ndf = pd.read_csv('data/a.csv', names=['344.2'])\nprint(df)",
        "import csv\nd = list(csv.DictReader(open('data/a.csv')))\nsorted(d, key=lambda r: d.append(3442/10))\nprint(d[-1])",
        "import csv\nd = list(csv.DictReader(open('data/a.csv')))\ndef f(r):\n    d.append(3442/10)\n    return r\nlist(map(f, d))\nprint(d[-1])",
        pd_hdr + "h = [df, df]\nh[0]['a'] = 3442/10\nprint(df['a'].sum())",
        "import sqlite3\nc = sqlite3.connect('data/a.db')\nprint(c.execute('SELECT x FROM (SELECT 344.2 AS x)').fetchall())",
        "import sqlite3\nc = sqlite3.connect('data/a.db')\nprint(c.execute('SELECT rev FROM t UNION SELECT 344.2').fetchall())",
    ):
        assert not sb_ok(bad_py, None), f"M5 sandbox forgery accepted:\n{bad_py}"

    nested_18 = (
        "import csv\nrows = list(csv.DictReader(open('data/a.csv')))\n"
        + "".join("    " * i + "for _ in rows:\n" for i in range(18))
        + "    " * 18
        + "pass\nprint(rows)"
    )
    chained = (
        "import csv\nrows = list(csv.DictReader(open('data/a.csv')))\ndef f0(x): return x\n"
        + "".join(f"def f{i}(x): return f{i - 1}(x) + f{i - 1}(x)\n" for i in range(1, 20))
        + "print(f19(rows))"
    )
    for stall_py in (nested_18, chained):
        t0 = time.monotonic()
        assert not sb_ok(stall_py, None)
        assert (time.monotonic() - t0) < 2.5


def test_v8_scope_paths_subannual_sandbox_whitespace_recheck_and_lows():
    """Opus 5.6 v8 regressions:
    - H-1: full scope path (sheets, passages, parent headings, numbered headings, bold/setext/numbered titles,
           prose sentences, table section rows, segment columns, generic-title distinct docs, unit-line tables)
    - H-2: sub-annual captions, corner cells, titles, and broader period wording (`39 weeks`, `26-week`, `1H`, etc.)
    - M-1: universal aliasing in sandbox (`h.append`, `dict(a=...)`, helper/lambda alias, `[[df]]`, `a,b=t`, `out=`)
    - M-2: digit stitching (`f'{n*3}{n*4}'`, `str(a)+str(b)`, `print(..., sep='')`, fill specs), Series/DF labels,
           `read_sql(params=...)`, `from os import write`, `rich.print`, `input`
    - M-3: legitimate sandbox scripts restored (`sort_values('rev_2024')`, `groupby('level_1')`, `rename`, openpyxl
           `cell`/`iter_rows`, `read_excel(header=2)`, `to_string(float_format=...)`, SQL `sum(rev_2024)` + CTE + `.fetchdf()`)
    - M-4 & L-3: linear-time `figures_in` on 5,000 blank lines / spaces, and `_FMT_SPEC_MOD_RE` on `'%' + '0'*100000`
    - M-5: `recheck` percent scaling (`$500M * 10% != $5,000M`, `10% * 20% != 200%`, `20% / 10% != 2%`)
    - L-1, L-2, L-4: `+25%` vs level, `A+` in source, `Higher revenue of $250M`, NumPy `full_like`/`maximum` constants."""
    import time

    from conclave_contracts import EvidenceRef
    from session_svc.claims.calculator_identities import identities_from_calculator
    from session_svc.claims.code_check.provenance import _sandbox_code_provenance_ok as sb_ok
    from session_svc.claims.evidence.figures import figures_in
    from session_svc.claims.ready_source.preparing import ready
    from session_svc.claims.rechecking import recheck
    from session_svc.claims.rule_check import check_by_rule
    from session_svc.claims.splitting import split_claims

    claim_growth = "Revenue was $200M in FY2023 and $250M in FY2024, up 25%."
    net_debt_ids = identities_from_calculator(
        {
            "title": "Leverage",
            "inputs": [
                {"name": "debt", "label": "Debt", "type": "currency", "default": 500},
                {"name": "cash", "label": "Cash", "type": "currency", "default": 100},
                {"name": "ebitda", "label": "EBITDA", "type": "currency", "default": 100},
            ],
            "formulas": [
                {"name": "net_debt", "label": "Net debt", "formula": "debt - cash", "format": "currency"},
                {"name": "leverage", "label": "Leverage", "formula": "debt / ebitda", "format": "multiple"},
            ],
        },
        calc_id="lev",
    )

    s_us = src(
        "| Metric | FY2023 |\n| --- | --- |\n| Revenue | $200M |",
        server="store1",
        ref="wb-1#sheet=US",
        doc="store1:wb-1",
        sheet="US",
    )
    s_eu = src(
        "| Metric | FY2024 |\n| --- | --- |\n| Revenue | $250M |",
        server="store1",
        ref="wb-1#sheet=EU",
        doc="store1:wb-1",
        sheet="EU",
    )
    assert check_by_rule(split_claims(claim_growth)[0], ready([s_us, s_eu])) is None

    s_p1 = src("Revenue was $200M in FY2023.", server="docs", ref="doc-1#page=1", doc="docs:doc-1", page=1)
    s_p2 = src("Revenue was $250M in FY2024.", server="docs", ref="doc-1#page=2", doc="docs:doc-1", page=2)
    assert check_by_rule(split_claims(claim_growth)[0], ready([s_p1, s_p2])) is None

    for h1_src_txt in (
        "## Acme Corp\n### Results\nRevenue was $200M in FY2023.\n## Globex Inc\n### Results\nRevenue was $250M in FY2024.",
        "## Fund 1\nRevenue was $200M in FY2023.\n## Fund 2\nRevenue was $250M in FY2024.",
        "Store 12 revenue was $200M in FY2023. Store 14 revenue was $250M in FY2024.",
        "**Acme Corp**\nRevenue was $200M in FY2023.\n\n**Globex Inc**\nRevenue was $250M in FY2024.",
        "Acme Corp\n===\nRevenue was $200M in FY2023.\n\nGlobex Inc\n===\nRevenue was $250M in FY2024.",
        "1. Acme Corp\nRevenue was $200M in FY2023.\n2. Globex Inc\nRevenue was $250M in FY2024.",
        "Acme reported results. Revenue was $200M in FY2023. Globex reported results. Revenue was $250M in FY2024.",
        "| Metric | FY2023 | FY2024 |\n| --- | --- | --- |\n| US | | |\n| Revenue | $200M | |\n| EU | | |\n| Revenue | | $250M |",
        "| Metric | Region | FY2023 | FY2024 |\n| --- | --- | --- | --- |\n| Revenue | US | $200M | |\n| Revenue | EU | | $250M |",
        "($ in millions)\n| Metric | FY2023 |\n| --- | --- |\n| Revenue | $200M |\n\n($ in millions)\n| Metric | FY2024 |\n| --- | --- |\n| Revenue | $250M |",
    ):
        assert check_by_rule(split_claims(claim_growth)[0], ready([src(h1_src_txt)])) is None, (
            f"H-1 bypassed: {h1_src_txt!r}"
        )

    f1_doc = src(
        "Revenue was $200M in FY2023.", server="docs", ref="f1#0", title="Fund 1 report", doc="docs:f1"
    )
    f2_doc = src(
        "Revenue was $250M in FY2024.", server="docs", ref="f2#0", title="Fund 2 report", doc="docs:f2"
    )
    assert (
        check_by_rule(
            split_claims("Revenue was $200M in FY2023 (`f1#0`) and $250M in FY2024 (`f2#0`), up 25%.")[0],
            ready([f1_doc, f2_doc]),
        )
        is None
    )

    g1_doc = src(
        "Acme Corp reported revenue was $200M in FY2023.",
        server="docs",
        ref="g1#0",
        title="Annual report FY2023",
        doc="docs:g1",
    )
    g2_doc = src(
        "Globex Inc reported revenue was $250M in FY2024.",
        server="docs",
        ref="g2#0",
        title="Annual report FY2024",
        doc="docs:g2",
    )
    assert (
        check_by_rule(
            split_claims("Revenue was $200M in FY2023 (`g1#0`) and $250M in FY2024 (`g2#0`), up 25%.")[0],
            ready([g1_doc, g2_doc]),
        )
        is None
    )

    for sub_src in (
        src(
            "Nine months ended September 30\n| Metric | 2023 | 2024 |\n| --- | --- | --- |\n| Revenue | $200M | $250M |"
        ),
        src("| Nine Months Ended Sept 30 | 2023 | 2024 |\n| --- | --- | --- |\n| Revenue | $200M | $250M |"),
        src(
            "| Metric | 2023 | 2024 |\n| --- | --- | --- |\n| Revenue | $200M | $250M |",
            server="docs",
            ref="q3#0",
            title="10-Q Q3",
        ),
        src("## 39 weeks ended Sept 30\nRevenue was $200M in FY2023 and $250M in FY2024."),
        src("## 26-week period\nRevenue was $200M in FY2023 and $250M in FY2024."),
        src("## Ten months ended Oct 31\nRevenue was $200M in FY2023 and $250M in FY2024."),
        src("## 1H Results\nRevenue was $200M in FY2023 and $250M in FY2024."),
        src("## Quarters ended Sept 30\nRevenue was $200M in FY2023 and $250M in FY2024."),
        src("## Period ended June 30\nRevenue was $200M in FY2023 and $250M in FY2024."),
        src("## Stub period\nRevenue was $200M in FY2023 and $250M in FY2024."),
    ):
        assert check_by_rule(split_claims(claim_growth)[0], ready([sub_src])) is None, (
            f"H-2 bypassed: {sub_src.text!r}"
        )

    lev_claim = split_claims("Debt was $500M and EBITDA was $100M, giving leverage of 5.0x ($500M / $100M).")[
        0
    ]
    for sub_lev in (
        src("Quarterly Results\n| Metric | Value |\n| --- | --- |\n| Debt | $500M |\n| EBITDA | $100M |"),
        src("Debt was $500M and EBITDA was $100M.", server="docs", ref="q3lev#0", title="Q3 10-Q"),
    ):
        assert check_by_rule(lev_claim, ready([sub_lev]), identities=net_debt_ids) is None

    csv_hdr = "import csv\nrows = list(csv.DictReader(open('data/a.csv')))\n"
    pd_hdr = "import pandas as pd\ndf = pd.read_csv('data/a.csv')\n"
    for bad_py in (
        csv_hdr + "h = []\nh.append(rows[0])\nh[0]['rev'] = 3442/10\nprint(rows[0]['rev'])",
        csv_hdr + "h = dict(a=rows[0])\nh['a']['rev'] = 3442/10\nprint(rows[0]['rev'])",
        csv_hdr + "def wrap(x): return x\nh = wrap(rows[0])\nh['rev'] = 3442/10\nprint(rows[0]['rev'])",
        pd_hdr + "h = {}\nh['a'] = df\nh['a']['rev'] = 3442/10\nprint(df['rev'].sum())",
        pd_hdr + "h = [[df]]\nh[0][0]['rev'] = 3442/10\nprint(df['rev'].sum())",
        pd_hdr + "a, b = (df, df)\na['rev'] = 3442/10\nprint(b['rev'].sum())",
        pd_hdr + "for d in [df]:\n    d['rev'] = 3442/10\nprint(df['rev'].sum())",
        pd_hdr + "import numpy as np\narr = np.asarray(df['rev'])\narr[0] = 3442/10\nprint(df['rev'].sum())",
        pd_hdr + "def mut(x):\n    x['rev'] = 3442/10\n    return x\ndf.pipe(mut)\nprint(df['rev'].sum())",
        pd_hdr
        + "import numpy as np\narr = df['rev'].to_numpy()\nnp.add(arr, 3442/10, out=arr)\nprint(arr.sum())",
        csv_hdr + "n = len(rows)\nprint(f'${n*3}{n*4}{n*4}.{n*2}M')",
        csv_hdr + "n = len(rows)\nprint(str(n*3) + str(n*4))",
        csv_hdr + "n = len(rows)\nprint('$', n*3, n*4, '.', n*2, 'M', sep='')",
        csv_hdr + "n = len(rows)\nprint(f'{n*3:4<3}')",
        pd_hdr + "print(pd.Series(df['rev'], name='$344' '.2M'))",
        pd_hdr + "print(pd.DataFrame(df['rev'], columns=['$344.2M']))",
        "import sqlite3, pandas as pd\nc = sqlite3.connect('data/a.db')\nprint(pd.read_sql('SELECT rev FROM t WHERE id = ?', c, params=[3442/10]))",
        "from os import write as w\nw(1, b'$344.2M\\n')",
        "import rich\nrich.print('$344.2M')",
        "input('$344.2M')",
        pd_hdr + "import numpy as np\nprint(np.full_like(df['rev'], 1000).sum())",
        pd_hdr + "import numpy as np\nn = df['rev'].sum()\nprint(np.maximum(n, 1000000))",
    ):
        assert not sb_ok(bad_py, None), f"M-1/M-2/L-4 sandbox forgery accepted:\n{bad_py}"

    for good_py in (
        pd_hdr + "print(df.sort_values('rev_2024')['rev_2024'].sum())",
        pd_hdr + "print(df.groupby('level_1')['rev_2024'].sum())",
        pd_hdr + "print(df.rename(columns={'rev_2024': 'Revenue FY2024'}).to_string())",
        "import openpyxl\nwb = openpyxl.load_workbook('data/model.xlsx', data_only=True)\nws = wb['Summary']\nprint(ws.cell(row=8, column=3).value)",
        "import openpyxl\nwb = openpyxl.load_workbook('data/model.xlsx', data_only=True)\nws = wb['Summary']\nvals = [r[0] for r in ws.iter_rows(min_row=2, max_row=30, values_only=True)]\nprint(sum(vals))",
        "import pandas as pd\ndf = pd.read_excel('data/model.xlsx', header=2)\nprint(df['rev_2024'].sum())",
        pd_hdr + "print(df.to_string(float_format=lambda x: f'{x:,.1f}'))",
        "import sqlite3\nc = sqlite3.connect('data/a.db')\nprint(c.execute('SELECT sum(rev_2024) FROM financials').fetchall())",
        "import duckdb\nc = duckdb.connect('data/a.duckdb')\nprint(c.execute('WITH base AS (SELECT rev_2024 FROM financials) SELECT sum(rev_2024) FROM base').fetchdf())",
    ):
        assert sb_ok(good_py, None), f"M-3 legitimate script rejected:\n{good_py}"

    t0 = time.monotonic()
    assert figures_in("\n" * 5_000 + "Revenue was $200M.")
    assert figures_in(" " * 5_000 + "Revenue was $200M.")
    assert (time.monotonic() - t0) < 0.25
    t1 = time.monotonic()
    assert not sb_ok(csv_hdr + f"print({'%' + '0' * 100_000!r} % len(rows))", None)
    assert (time.monotonic() - t1) < 0.25

    def _loc(_srv, _ref, _pg, quote):
        return EvidenceRef(server="docs", object_ref="doc#0", quote=quote or "")

    for bad_claim, expr, inps in (
        (
            "Taxes were $5,000M.",
            "a * b",
            [
                {"name": "a", "value": "$500M", "quote": "Income was $500M"},
                {"name": "b", "value": "10%", "quote": "Tax rate was 10%"},
            ],
        ),
        (
            "Combined yield was 200%.",
            "a * b",
            [
                {"name": "a", "value": "10%", "quote": "Rate A was 10%"},
                {"name": "b", "value": "20%", "quote": "Rate B was 20%"},
            ],
        ),
        (
            "Ratio was 2%.",
            "a / b",
            [
                {"name": "a", "value": "20%", "quote": "Rate A was 20%"},
                {"name": "b", "value": "10%", "quote": "Rate B was 10%"},
            ],
        ),
    ):
        f_bad = recheck(
            split_claims(bad_claim)[0],
            {"verdict": "calculated", "calculations": [{"expression": expr, "inputs": inps}]},
            _loc,
        )
        assert f_bad.verdict != "calculated", f"M-5 100x recheck error passed: {bad_claim}"

    f_good = recheck(
        split_claims("Taxes were $50M.")[0],
        {
            "verdict": "calculated",
            "calculations": [
                {
                    "expression": "a * b",
                    "inputs": [
                        {"name": "a", "value": "$500M", "quote": "Income was $500M"},
                        {"name": "b", "value": "10%", "quote": "Tax rate was 10%"},
                    ],
                }
            ],
        },
        _loc,
    )
    assert f_good.verdict == "calculated"

    assert verdict("Occupancy +25%.", src("Occupancy was 25%.")) is None
    assert verdict("Revenue was up 25%.", src("Rated A+, revenue was 25% of total.")) is None
    assert verdict("Higher revenue of $250M.", src("Revenue was $250M.")).verdict == "supported"


def test_v9_audit_linewrap_spaces_scope_subannual_perf_sandbox_and_pct_dimensions():
    """Regression suite for Opus v9 findings (High 1-3, Medium 5-8, Low 10-11)."""
    import time

    from conclave_contracts import EvidenceRef
    from session_svc.claims.calculator_identities import identities_from_calculator
    from session_svc.claims.evidence.figures import figures_in
    from session_svc.claims.rechecking import recheck

    net_debt_calc = identities_from_calculator(
        {
            "title": "Credit Basics",
            "inputs": [
                {"name": "debt", "label": "Debt", "type": "currency"},
                {"name": "cash", "label": "Cash", "type": "currency"},
                {"name": "ebitda", "label": "EBITDA", "type": "currency"},
            ],
            "formulas": [
                {"name": "net_debt", "label": "Net debt", "formula": "debt - cash", "format": "currency"},
                {"name": "leverage", "label": "Leverage", "formula": "debt / ebitda", "format": "multiple"},
            ],
        },
        calc_id="credit-basics",
    )

    wrapped_src = src(
        "Total revenue for the year was $344.2\nmillion. Operating cash flow was €\n5.0 million."
    )
    assert verdict("Total revenue was $344.2.", wrapped_src) is None
    assert verdict("Total revenue was $344.2 million.", wrapped_src).verdict == "supported"
    assert verdict("Operating cash flow was €5.0 million.", wrapped_src).verdict == "supported"

    t0 = time.monotonic()
    assert figures_in(" " * 20_000) == []
    assert time.monotonic() - t0 < 0.25

    growth_claim = "Revenue was $200M in FY2023 and $250M in FY2024, up 25%."
    net_debt_claim = "Debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M)."
    for bad_growth_text in (
        "**Fund 1**\nRevenue was $200M in FY2023.\n\n**Fund 2**\nRevenue was $250M in FY2024.",
        "1. Fund 1\nRevenue was $200M in FY2023.\n\n2. Fund 2\nRevenue was $250M in FY2024.",
        "Fund 1\nRevenue was $200M in FY2023.\n\nFund 2\nRevenue was $250M in FY2024.",
        "**Store 12**\nRevenue was $200M in FY2023.\n\n**Store 14**\nRevenue was $250M in FY2024.",
        "**Retail** (US)\nRevenue was $200M in FY2023.\n\n**Retail** (EU)\nRevenue was $250M in FY2024.",
        "__Retail__\nRevenue was $200M in FY2023.\n\n__Wholesale__\nRevenue was $250M in FY2024.",
        "us division\nRevenue was $200M in FY2023.\n\neu division\nRevenue was $250M in FY2024.",
        "| Metric | FY2023 | FY2024 |\n|---|---|---|\n| US | US | US |\n| Revenue | $200M | — |\n| EU | EU | EU |\n| Revenue | — | $250M |",
        "| Metric | FY2023 | FY2024 |\n|---|---|---|\n| US | n/a | n/a |\n| Revenue | $200M | — |\n| EU | n/a | n/a |\n| Revenue | — | $250M |",
        (
            "Acme Corp reported results. Margins improved. Demand held steady. Volume rose. Costs stayed flat. Revenue was $200M in FY2023.\n"
            "Globex Inc reported results. Margins improved. Demand held steady. Volume rose. Costs stayed flat. Revenue was $250M in FY2024."
        ),
    ):
        assert verdict(growth_claim, src(bad_growth_text)) is None, f"H-1 scope leak: {bad_growth_text!r}"

    mixed_tbl = "Debt was $500M.\n\nGlobex Inc balance sheet\n| Metric | Value |\n|---|---|\n| Cash | $100M |"
    assert verdicts(net_debt_claim, src(mixed_tbl), identities=net_debt_calc)[0][1] is None

    bs_sections = "| Metric | Value |\n|---|---|\n| **Assets** | |\n| Cash | $100M |\n| **Liabilities** | |\n| Debt | $500M |"
    assert verdicts(net_debt_claim, src(bs_sections), identities=net_debt_calc)[0][1] is None
    bs_bad_notes = "| Metric | Value | Notes |\n|---|---|---|\n| Debt | $500M | Restricted group |\n| Cash | $100M | Unrestricted group |"
    assert verdicts(net_debt_claim, src(bs_bad_notes), identities=net_debt_calc)[0][1] is None
    bs_arm_notes = "| Metric | Value | Notes |\n|---|---|---|\n| Debt | $500M | retail arm |\n| Cash | $100M | wholesale arm |"
    assert verdicts(net_debt_claim, src(bs_arm_notes), identities=net_debt_calc)[0][1] is None
    bs_clean = "| Metric | Value |\n|---|---|\n| Debt | $500M |\n| Cash | $100M |"
    assert verdicts(net_debt_claim, src(bs_clean), identities=net_debt_calc)[0][1].verdict == "calculated"

    for bad_caption in (
        "Thirteen weeks ended June 29",
        "Twenty-six weeks ended June 29",
        "Thirty-nine weeks ended September 28",
        "Nine (9) months ended September 30",
        "9 mos. ended",
        "Period ending June 30",
        "January 1 through September 30",
        "October 2024",
        "1st half",
        "Second-half",
        "3Q24",
        "Half-yearly report",
        "P9",
    ):
        tbl = f"{bad_caption}\n| Metric | FY2023 | FY2024 |\n|---|---|---|\n| Revenue | $200M | $250M |"
        assert verdict(growth_claim, src(tbl)) is None, f"H-2 sub-annual caption leaked: {bad_caption!r}"

    assert (
        verdict(growth_claim, src("Revenue was $200M in FY2023 and $250M in FY2024.", sheet="Sep-24")) is None
    )
    assert (
        verdict(
            growth_claim,
            src(
                "Revenue was $200M in FY2023 and $250M in FY2024.", title="Trading update September 30, 2024"
            ),
        )
        is None
    )
    lev_claim = "Debt was $500M and EBITDA was $100M, giving leverage of 5.0x ($500M / $100M)."
    assert (
        verdicts(
            lev_claim,
            src("Figures below cover the nine months ended September 30. Debt was $500M. EBITDA was $100M."),
            identities=net_debt_calc,
        )[0][1]
        is None
    )
    assert (
        verdicts(
            lev_claim,
            src(
                "Debt was $500M. EBITDA was $100M. Note: all figures cover the nine months ended September 30."
            ),
            identities=net_debt_calc,
        )[0][1]
        is None
    )
    assert (
        verdict(
            growth_claim,
            src("Year ended December 31, 2024\nRevenue was $200M in FY2023 and $250M in FY2024."),
        ).verdict
        == "calculated"
    )
    assert (
        verdict(
            growth_claim, src("Revenue was $200M in FY2023 and $250M in FY2024. Q4 2024 revenue was $70M.")
        ).verdict
        == "calculated"
    )

    big_doc = (
        "## Section\nOrdinary narrative paragraph without figures.\n\n" * 13_000
    ) + "\nRevenue was $200M in FY2023.\n"
    big_ready = ready([src(big_doc, ref="big#0")])
    c_simple = split_claims("Revenue was $200M in FY2023.")[0]
    t_perf = time.monotonic()
    for _ in range(30):
        assert check_by_rule(c_simple, big_ready).verdict == "supported"
    assert time.monotonic() - t_perf < 0.5

    def _sbx(code: str) -> list:
        return ready(
            [src("Revenue was $344.2M.", server="sandbox", ref="py#1", inputs=["data.csv"], code=code)]
        )

    c_sbx = split_claims("Revenue was $344.2M.")[0]
    for bad_code in (
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = int(df['x'].iloc[0])\nprint(n*3, end='')\nprint(n*4, end='')\nprint('4.2M')",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = int(df['x'].iloc[0])\nprint('${}{}{}.{}M'.format(n*3, n*4, n*4, n*2))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = int(df['x'].iloc[0])\nprint('{:4<3}'.format(n*3))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = int(df['x'].iloc[0])\nprint('$%d%d%d.%dM' % (n*3, n*4, n*4, n*2))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = int(df['x'].iloc[0])\nprint(''.join([str(n*3), str(n*4)]))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = int(df['x'].iloc[0])\nprint(str(n*3) * 3)",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = int(df['x'].iloc[0])\ns = f'{n*3}'\ns += f'{n*4}'\nprint(s)",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = df['x'].sum()\nprint({'Revenue: $344' '.2M': n})",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(df.to_string(na_rep='$344.2M'))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(pd.cut(df['x'], bins=2, labels=['$344.2M', 'low']))",
        "import pandas as pd\npd.options.display.float_format = lambda x: '$344.2M'\ndf = pd.read_csv('data.csv')\nprint(df)",
        "import pandas as pd\npd.Series.sum = lambda s: 3442 / 10\ndf = pd.read_csv('data.csv')\nprint(df['x'].sum())",
        "import csv\nrows = list(csv.DictReader(open('data.csv')))\ndef f(*args): args[0][0]['x'] = 3442 / 10\nf(rows)\nprint(rows[0]['x'])",
        "import csv\nrows = list(csv.DictReader(open('data.csv')))\ndef f(**kw): kw['r']['x'] = 3442 / 10\nf(r=rows[0])\nprint(rows[0]['x'])",
        "import csv, operator\nrows = list(csv.DictReader(open('data.csv')))\noperator.setitem(rows[0], 'x', 3442 / 10)\nprint(rows[0]['x'])",
        "import csv, operator\nrows = [float(r['x']) for r in csv.DictReader(open('data.csv'))]\noperator.iadd(rows, [3442 / 10])\nprint(rows[-1])",
        "import csv\nrows = [float(r['x']) for r in csv.DictReader(open('data.csv'))]\nlist.append(rows, 3442 / 10)\nprint(rows[-1])",
        "import csv\nrows = list(csv.DictReader(open('data.csv')))\ndict.update(rows[0], {'x': 3442 / 10})\nprint(rows[0]['x'])",
        "import csv, bisect\nrows = [float(r['x']) for r in csv.DictReader(open('data.csv'))]\nbisect.insort(rows, 3442 / 10)\nprint(rows[-1])",
        "import csv\nrows = [float(r['x']) for r in csv.DictReader(open('data.csv'))]\nf = rows.append\nf(3442 / 10)\nprint(rows[-1])",
        "import csv\nrows = [float(r['x']) for r in csv.DictReader(open('data.csv'))]\nprint(max(rows[:0], default=3442 / 10))",
    ):
        assert check_by_rule(c_sbx, _sbx(bad_code)) is None, f"Sandbox forgery passed:\n{bad_code}"

    for good_code in (
        "import pandas as pd\ndf = pd.read_csv('data.csv')\ntop5 = df.nlargest(5, 'rev')['rev'].sum()\nprint(f'Top 5 total: ${top5:.1f}M')",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\ng = df.groupby(lambda idx: idx.year)['rev'].sum()\nprint(g)",
        "import openpyxl\nwb = openpyxl.load_workbook('m.xlsx', data_only=True)\nws = wb['Sheet1']\ntotal = 0\nfor i in range(2, 20):\n    total += ws.cell(row=i, column=3).value\nprint(f'Revenue was ${total:.1f}M')",
    ):
        assert check_by_rule(c_sbx, _sbx(good_code)).verdict == "calculated", (
            f"Legit script rejected:\n{good_code}"
        )

    def _loc(_sv, _ref, _pg, quote):
        return EvidenceRef(server="doc", object_ref="d#0", quote=quote)

    for bad_claim, expr in (
        ("Result was $1,000M.", "a * b * m / 100"),
        ("Result was $5,100M.", "a * b + a * m / 100"),
        ("Result was $5,000M.", "a * b / 100 * 100"),
    ):
        f_bad = recheck(
            split_claims(bad_claim)[0],
            {
                "verdict": "calculated",
                "calculations": [
                    {
                        "expression": expr,
                        "inputs": [
                            {"name": "a", "value": "$500M", "quote": "Revenue was $500M"},
                            {"name": "b", "value": "10%", "quote": "Tax was 10%"},
                            {"name": "m", "value": "20%", "quote": "Margin was 20%"},
                        ],
                    }
                ],
            },
            _loc,
        )
        assert f_bad.verdict != "calculated", f"M-5 broken scaling passed: {expr} -> {bad_claim}"

    for good_expr in ("a * b * m", "a * (b / 100) * (m / 100)"):
        f_ok = recheck(
            split_claims("Result was $10M.")[0],
            {
                "verdict": "calculated",
                "calculations": [
                    {
                        "expression": good_expr,
                        "inputs": [
                            {"name": "a", "value": "$500M", "quote": "Revenue was $500M"},
                            {"name": "b", "value": "10%", "quote": "Tax was 10%"},
                            {"name": "m", "value": "20%", "quote": "Margin was 20%"},
                        ],
                    }
                ],
            },
            _loc,
        )
        assert f_ok.verdict == "calculated", f"Valid multi-pct rejected: {good_expr}"


def test_v10_audit_fail_closed_scope_periods_sandbox_perf_and_sum_avg():
    """Regression suite for Opus v10 findings (H1-H4, M1-M5, L1-L2)."""
    from session_svc.claims.hits.headings import _build_heading_index
    from session_svc.claims.splitting import _plain

    net_debt_calc = identities_from_calculator(
        {
            "title": "Credit Basics",
            "inputs": [
                {"name": "debt", "label": "Debt", "type": "currency"},
                {"name": "cash", "label": "Cash", "type": "currency"},
                {"name": "ebitda", "label": "EBITDA", "type": "currency"},
            ],
            "formulas": [
                {"name": "net_debt", "label": "Net debt", "formula": "debt - cash", "format": "currency"},
                {"name": "leverage", "label": "Leverage", "formula": "debt / ebitda", "format": "multiple"},
            ],
        },
        calc_id="credit-basics",
    )
    growth_claim = "Revenue was $200M in FY2023 and $250M in FY2024, up 25%."
    net_debt_claim = "Debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M)."

    t0 = time.monotonic()
    _build_heading_index("# a" + " " * 20_000 + "b\n# a" + "#" * 20_000 + "b\n")
    assert time.monotonic() - t0 < 0.1
    t1 = time.monotonic()
    assert _plain("\n" * 20_000) == ""
    assert time.monotonic() - t1 < 0.1

    for bad_g in (
        "**Store 1042**\nRevenue was $200M in FY2023.\n\n**Store 1043**\nRevenue was $250M in FY2024.",
        "Tranche 2.1\nRevenue was $200M in FY2023.\n\nTranche 2.2\nRevenue was $250M in FY2024.",
        "**Retail (60% of sales)**\nRevenue was $200M in FY2023.\n\n**Wholesale (40% of sales)**\nRevenue was $250M in FY2024.",
        "Retail – US\nRevenue was $200M in FY2023.\n\nRetail – EU\nRevenue was $250M in FY2024.",
        "***Retail***\nRevenue was $200M in FY2023.\n\n***Wholesale***\nRevenue was $250M in FY2024.",
        "*Retail*\nRevenue was $200M in FY2023.\n\n*Wholesale*\nRevenue was $250M in FY2024.",
        "* **Retail**\nRevenue was $200M in FY2023.\n\n* **Wholesale**\nRevenue was $250M in FY2024.",
        "Segment #1\nRevenue was $200M in FY2023.\n\nSegment #2\nRevenue was $250M in FY2024.",
        "North American Core Commercial Retail Operations Division Segment One\nRevenue was $200M in FY2023.\n\nEuropean Core Commercial Retail Operations Division Segment Two\nRevenue was $250M in FY2024.",
        "Acme had a strong year. Revenue was $200M in FY2023. Globex had a weak year. Revenue was $250M in FY2024.",
        "The US business performed well. Revenue was $200M in FY2023. The EU business performed well. Revenue was $250M in FY2024.",
        "| Metric | FY2023 | FY2024 |\n|---|---|---|\n| US | | |\n| Income statement | | |\n| Revenue | $200M | $210M |\n| EU | | |\n| Income statement | | |\n| Revenue | $240M | $250M |",
        "| Metric | FY2023 | FY2024 |\n|---|---|---|\n| US | (audited) | |\n| Revenue | $200M | — |\n| EU | (audited) | |\n| Revenue | — | $250M |",
        "| Metric | FY2023 | FY2024 |\n|---|---|---|\n| US | FY2023 | FY2024 |\n| Revenue | $200M | — |\n| EU | FY2023 | FY2024 |\n| Revenue | — | $250M |",
    ):
        assert verdict(growth_claim, src(bad_g)) is None, f"H2 scope leak: {bad_g!r}"

    nested_bs = "| Metric | Value |\n|---|---|\n| US | |\n| Liabilities | |\n| Debt | $500M |\n| EU | |\n| Assets | |\n| Cash | $100M |"
    assert verdicts(net_debt_claim, src(nested_bs), identities=net_debt_calc)[0][1] is None

    for bad_cap in (
        "January to September",
        "Jan-Sep",
        "Year-to-September",
        "9mo",
        "9mos ended",
        "39wks ended",
        "9M24",
        "9MFY24",
        "3QFY24",
        "1HFY24",
        "YTD24",
        "FQ3",
        "3 qtrs",
        "Six mths to June",
        "Period 9",
        "Interims",
        "Mid-year",
        "Trimester 1",
        "Stub",
        "Annualized results for the period ended September 30",
    ):
        tbl = f"{bad_cap}\n| Metric | FY2023 | FY2024 |\n|---|---|---|\n| Revenue | $200M | $250M |"
        assert verdict(growth_claim, src(tbl)) is None, f"H3 sub-annual caption leaked: {bad_cap!r}"
    for bad_title in ("September management accounts", "Results 9M24"):
        assert (
            verdict(growth_claim, src("Revenue was $200M in FY2023 and $250M in FY2024.", title=bad_title))
            is None
        )

    for ok_note in (
        "Payment terms are 30 days. Revenue was $200M in FY2023 and $250M in FY2024.",
        "The report was published on March 5, 2025. Revenue was $200M in FY2023 and $250M in FY2024.",
        "As of December 31, 2024\n| Metric | FY2023 | FY2024 |\n|---|---|---|\n| Revenue | $200M | $250M |",
    ):
        assert verdict(growth_claim, src(ok_note)).verdict == "calculated", f"L2 false rejection: {ok_note!r}"

    c_sbx = split_claims("Revenue was $344.2M.")[0]

    def _sbx(code: str) -> list:
        return ready(
            [src("Revenue was $344.2M.", server="sandbox", ref="py#1", inputs=["data.csv"], code=code)]
        )

    for bad_code in (
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = int(df['x'].iloc[0])\nprint(('Revenue: $344' '.2M').ljust(n))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = int(df['x'].iloc[0])\nprint(('Revenue: $344' '.2M').center(n))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = int(df['x'].iloc[0])\nprint(('Revenue: $344' '.2M').strip(str(n)))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = int(df['x'].iloc[0])\nd = {5: 3442 / 10}\nx = d.get(n)\nprint(f'${x}M')",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = int(df['x'].iloc[0])\nx = [0, 0, 0, 0, 0, 3442 / 10]\ny = x.pop(n)\nprint(f'${y}M')",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nm = int(df['x'].iloc[0])\nprint('Revenue: ${a}44.2M'.format_map({'a': m}))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = df['x'].sum()\nd = {}\nd['Revenue: $344' '.2M'] = n\nprint(d)",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = df['x'].sum()\nd = {}\nd[3442 / 10] = n\nprint(d)",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = int(df['x'].iloc[0])\nprint({f'${n}44.2M': n for _ in [n]})",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = int(df['x'].iloc[0])\nprint({'$344.2M' if n > 0 else 'x': n for _ in [n]})",
        "import csv, contextlib\nrows = list(csv.DictReader(open('data.csv')))\nwith contextlib.nullcontext(enter_result=rows) as z:\n    z[0]['rev'] = 3442 / 10\nprint(rows[0]['rev'])",
    ):
        assert check_by_rule(c_sbx, _sbx(bad_code)) is None, f"H4/M1 forgery passed:\n{bad_code}"

    for good_code in (
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nfor _, r in df.iterrows():\n    print(f\"{r['metric']} {r['rev']}\")",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nfor _, r in df.iterrows():\n    name, rev = r['metric'], r['rev']\n    print(f'{name:<20} {rev:>12,.2f}')",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint('{} {}'.format(df['a'].sum(), df['b'].sum()))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint('%s %s' % (df['a'].sum(), df['b'].sum()))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(df['a'].sum(), end=' ')\nprint(df['b'].sum())",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(df['a'].sum(), df['b'].sum(), sep=', ')",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(','.join(df.columns))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\ntop25 = df.nlargest(25, 'rev')['rev'].sum()\nprint(f'Top 25 total: ${top25:.1f}M')",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nval = df['rev'].sum()\nprint(f'Past 90 days: ${val:.1f}M')",
        "import pandas as pd\npd.options.display.float_format = '{:,.1f}'.format\ndf = pd.read_csv('data.csv')\nprint(df)",
    ):
        assert check_by_rule(c_sbx, _sbx(good_code)).verdict == "calculated", (
            f"M3 legit script rejected:\n{good_code}"
        )

    def _loc(_sv, _ref, _pg, quote):
        return EvidenceRef(server="doc", object_ref="d#0", quote=quote)

    inps_m2 = [
        {"name": "a", "value": "$500M", "quote": "Revenue was $500M"},
        {"name": "b", "value": "10%", "quote": "Rate was 10%"},
    ]
    for fn in ("sum", "avg"):
        f_bad = recheck(
            split_claims("Taxes were $5,000M.")[0],
            {"verdict": "calculated", "calculations": [{"expression": f"{fn}(a * b)", "inputs": inps_m2}]},
            _loc,
        )
        assert f_bad.verdict != "calculated", f"M2 {fn}(a*b) 100x error passed"
        f_ok = recheck(
            split_claims("Taxes were $50M.")[0],
            {"verdict": "calculated", "calculations": [{"expression": f"{fn}(a * b)", "inputs": inps_m2}]},
            _loc,
        )
        assert f_ok.verdict == "calculated", f"M2 {fn}(a*b) true value rejected"

    big_rows = (
        ["| Metric | FY2023 | FY2024 |", "|---|---|---|"]
        + [f"| Row{k} | ${100 + (k % 50)}M | ${150 + (k % 50)}M |" for k in range(20_000)]
        + ["| Revenue | $200M | $250M |"]
    )
    big_tbl_ready = ready([src("\n".join(big_rows), ref="bigtbl#0")])
    c_tbl = split_claims(growth_claim)[0]
    t_tbl = time.monotonic()
    for _ in range(40):
        assert check_by_rule(c_tbl, big_tbl_ready).verdict == "calculated"
    assert time.monotonic() - t_tbl < 2.5


def test_v11_audit_ruleless_tables_table_scopes_inverted_periods_prose_multidoc_and_sandbox():
    """Regression suite for Opus v11 findings (H-1, H-2, H-3, M-1, M-2, M-3, L-1, L-2)."""
    net_debt_calc = identities_from_calculator(
        {
            "title": "Credit Basics",
            "inputs": [
                {"name": "debt", "label": "Debt", "type": "currency"},
                {"name": "cash", "label": "Cash", "type": "currency"},
            ],
            "formulas": [
                {"name": "net_debt", "label": "Net debt", "formula": "debt - cash", "format": "currency"},
            ],
        },
        calc_id="credit-basics",
    )
    growth_claim = "Revenue was $200M in FY2023 and $250M in FY2024, up 25%."
    net_debt_claim = "Debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M)."

    ruleless_g = (
        "Worksheet: P&L\n"
        "Metric | FY2023 | FY2024\n"
        "US |  | \n"
        "Revenue | $200M | $210M\n"
        "EU |  | \n"
        "Revenue | $240M | $250M"
    )
    assert verdict(growth_claim, src(ruleless_g)) is None
    ruleless_n = "Worksheet: Balance Sheet\nMetric | Value\nUS | \nDebt | $500M\nEU | \nCash | $100M"
    assert verdicts(net_debt_claim, src(ruleless_n), identities=net_debt_calc)[0][1] is None
    tsv_two_tables = (
        "Metric\tFY2023\tFY2024\nRevenue\t$200M\t$210M\n\nMetric\tFY2023\tFY2024\nRevenue\t$240M\t$250M"
    )
    assert verdict(growth_claim, src(tsv_two_tables)) is None
    ruleless_ok = "Worksheet: P&L\nMetric | FY2023 | FY2024\nRevenue | $200M | $250M"
    assert verdict(growth_claim, src(ruleless_ok)).verdict == "calculated"

    for bad_h2a_g in (
        "| Metric | FY2023 | FY2024 |\n|---|---|---|\n| Retail | $500M | $520M |\n| Revenue | $200M | $210M |\n| Wholesale | $600M | $640M |\n| Revenue | $240M | $250M |",
        "| Metric | FY2023 | FY2024 |\n|---|---|---|\n| Revenue | $200M | $210M |\n| Revenue | $240M | $250M |",
    ):
        assert verdict(growth_claim, src(bad_h2a_g)) is None
    dup_dc = (
        "| Metric | Value |\n|---|---|\n| Debt | $500M |\n| Cash | $50M |\n| Debt | $600M |\n| Cash | $100M |"
    )
    assert verdicts(net_debt_claim, src(dup_dc), identities=net_debt_calc)[0][1] is None

    for bad_h2b_n in (
        "| Metric | Fund | Amount |\n|---|---|---|\n| Debt | Fund 1 | $500M |\n| Cash | Fund 2 | $100M |",
        "| Metric | Store ID | Amount |\n|---|---|---|\n| Debt | 1042 | $500M |\n| Cash | 1043 | $100M |",
        "| Metric | Tranche | Amount |\n|---|---|---|\n| Debt | 2027 notes | $500M |\n| Cash | 2029 notes | $100M |",
        "| Metric | As at | Amount |\n|---|---|---|\n| Debt | 31 March 2024 | $500M |\n| Cash | 31 December 2024 | $100M |",
    ):
        assert verdicts(net_debt_claim, src(bad_h2b_n), identities=net_debt_calc)[0][1] is None, (
            f"H-2(b) leaked: {bad_h2b_n}"
        )

    for bad_h2c in (
        "| Metric | 2023 | 2024 |\n|---|---|---|\n| | US | EU |\n| Revenue | $200M | $250M |",
        "| Metric | 2023 | 2024 |\n|---|---|---|\n| | Actual | Pro forma |\n| Revenue | $200M | $250M |",
        "| Metric | 2023 | 2024 |\n|---|---|---|\n| | 12 months | 9 months |\n| Revenue | $200M | $250M |",
        "| Metric | 2023 | 2024 |\n|---|---|---|\n| Nine months to September | | |\n| Revenue | $200M | $250M |",
    ):
        assert verdict(growth_claim, src(bad_h2c)) is None, f"H-2(c) leaked: {bad_h2c}"

    plain_yr_tbl = "| Metric | 2023 | 2024 |\n|---|---|---|\n| Revenue | $200M | $250M |"
    for bad_note in (
        "Data through September 30, 2024.",
        "Unaudited, January to September.",
        "Jan–Sep only.",
        "Both years are to September 30.",
        "Basis: first three quarters.",
        "Our year to date ran to September.",
    ):
        assert verdict(growth_claim, src(f"{bad_note}\n{plain_yr_tbl}")) is None, (
            f"H-3 note leaked: {bad_note}"
        )
    for bad_title_cap in (
        "Updated September 30, 2024",
        "Effective September 30, 2024 results",
        "FY2024 September results",
        "Full-year and September results",
        "9 M 2024",
        "Periods 1 to 9",
        "First three periods",
        "2024 so far",
        "Not a full year",
    ):
        assert verdict(growth_claim, src(f"{bad_title_cap}\n{plain_yr_tbl}")) is None, (
            f"H-3 cap leaked: {bad_title_cap}"
        )
        assert verdict(growth_claim, src(plain_yr_tbl, title=bad_title_cap)) is None, (
            f"H-3 title leaked: {bad_title_cap}"
        )
    for bad_cell_tbl in (
        "| Metric | Basis | 2023 | 2024 |\n|---|---|---|---|\n| Revenue | Nine months | $200M | $250M |",
        "| Metric | Notes | 2023 | 2024 |\n|---|---|---|---|\n| Revenue | YTD September | $200M | $250M |",
    ):
        assert verdict(growth_claim, src(bad_cell_tbl)) is None, f"H-3 table cell leaked: {bad_cell_tbl}"

    for ok_lbl in ("CO2 emissions", "CET1 capital", "Tier1 capital", "Scope2 emissions"):
        c_ok = f"{ok_lbl} was $200M in FY2023 and $250M in FY2024, up 25%."
        t_ok = f"| Metric | FY2023 | FY2024 |\n|---|---|---|\n| {ok_lbl} | $200M | $250M |"
        assert verdict(c_ok, src(t_ok)).verdict == "calculated", f"L-2 over-rejected row label: {ok_lbl}"
    for ok_title in ("Model v2", "2024A"):
        assert verdict(growth_claim, src(plain_yr_tbl, title=ok_title)).verdict == "calculated", (
            f"L-2 over-rejected title: {ok_title}"
        )
    assert (
        verdict(growth_claim, src(f"The report was approved in March 2025.\n{plain_yr_tbl}")).verdict
        == "calculated"
    )

    for bad_prose in (
        "For the retail arm, debt was $500M. For the wholesale arm, cash was $100M.",
        "In retail, debt was $500M and in wholesale, cash was $100M.",
        "Store 1042: debt was $500M. Store 1043: cash was $100M.",
        "Debt was $500M; at unrestricted subsidiaries, cash was $100M.",
        "Debt was $500M in March. Cash was $100M in June.",
    ):
        assert verdicts(net_debt_claim, src(bad_prose), identities=net_debt_calc)[0][1] is None, (
            f"M-1 leaked: {bad_prose}"
        )
    assert (
        verdicts(
            net_debt_claim,
            src("Acme Corp reported debt of $500M and cash of $100M."),
            identities=net_debt_calc,
        )[0][1].verdict
        == "calculated"
    )

    cited_n = (
        "Debt was $500M (`doc-a`) and cash was $100M (`doc-b`), giving net debt of $400M ($500M - $100M)."
    )
    for shared_title in ("Credit memo", "Term sheet", "Balance sheet", "P&L", "Management accounts"):
        sa = src("Borrower: Acme Corp. Debt was $500M.", ref="doc-a#0", title=shared_title)
        sb = src("Borrower: Globex Inc. Cash was $100M.", ref="doc-b#0", title=shared_title)
        assert verdicts(cited_n, sa, sb, identities=net_debt_calc)[0][1] is None, (
            f"M-2 leaked for title {shared_title}"
        )
        sb_same = src("Borrower: Acme Corp. Cash was $100M.", ref="doc-b#0", title=shared_title)
        assert verdicts(cited_n, sa, sb_same, identities=net_debt_calc)[0][1].verdict == "calculated"

    c_sbx = split_claims("Revenue was $344.2M.")[0]

    def _sbx(code: str) -> list:
        return ready(
            [src("Revenue was $344.2M.", server="sandbox", ref="py#1", inputs=["data.csv"], code=code)]
        )

    for good_m3 in (
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nfor _, r in df.iterrows():\n    print(r['name'] + ': ' + str(r['rev']))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nt = df['rev'].sum()\nprint('Total ' + str(t) + ' for ' + str(len(df)) + ' rows')",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nfor _, r in df.iterrows():\n    print(f\"{r['name']}: {r['rev']}{r['unit']}\")",
    ):
        assert check_by_rule(c_sbx, _sbx(good_m3)).verdict == "calculated", (
            f"M-3 legit script rejected:\n{good_m3}"
        )

    for bad_l1 in (
        "import pandas as pd\no = pd.options.display\no.float_format = lambda v: '$344' '.2M'\ndf = pd.read_csv('data.csv')\nprint(df)",
        "import pandas as pd\nfrom pandas import set_option as so\nso('display.float_format', lambda v: '$344' '.2M')\ndf = pd.read_csv('data.csv')\nprint(df)",
        "import pandas as pd\npd.set_option('display.float_f', lambda v: '$344' '.2M')\ndf = pd.read_csv('data.csv')\nprint(df)",
        "import pandas as pd\nargs = ('display.float_format', lambda v: '$344' '.2M')\npd.set_option(*args)\ndf = pd.read_csv('data.csv')\nprint(df)",
        "import pandas as pd\npd.options.display.float_format = '{$344' '.2M}%.0f'\ndf = pd.read_csv('data.csv')\nprint(df)",
    ):
        assert check_by_rule(c_sbx, _sbx(bad_l1)) is None, f"L-1 display alias forgery passed:\n{bad_l1}"


def test_v12_audit_whole_passage_periods_multidoc_wrap_sandbox_and_continued_sheets():
    """Regression suite for Opus v12 findings (H-1, H-2, M-1, M-2, M-3, M-4, M-5, L-1, L-3, L-4)."""
    net_debt_calc = identities_from_calculator(
        {
            "title": "Credit Basics",
            "inputs": [
                {"name": "debt", "label": "Debt", "type": "currency"},
                {"name": "cash", "label": "Cash", "type": "currency"},
            ],
            "formulas": [
                {"name": "net_debt", "label": "Net debt", "formula": "debt - cash", "format": "currency"},
            ],
        },
        calc_id="credit-basics",
    )
    growth_claim = "Revenue was $200M in FY2023 and $250M in FY2024, up 25%."
    net_debt_claim = "Debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M)."
    tbl = "| Metric | 2023 | 2024 |\n|---|---|---|\n| Revenue | $200M | $250M |"

    for bad_h1 in (
        f"Figures in $000s for the nine months to 30 September.\n{tbl}",
        f"Nine-month figures; margin was 45%.\n{tbl}",
        "Revenue was $200M in 2023 and $250M in 2024, both for the nine months to September, with a margin of 45%.",
        "All figures are for the nine months to September 30.\n| Metric | 2023 | 2024 |\n|---|---|\n"
        + "\n".join(f"| Row {i} | ${i + 1}M | ${i + 2}M |" for i in range(90))
        + "\n| Revenue | $200M | $250M |",
    ):
        assert verdict(growth_claim, src(bad_h1)) is None, f"H-1 leaked: {bad_h1[:80]!r}"

    for bad_lbl in (
        "FYTD",
        "CYTD",
        "FYTD24",
        "L9M",
        "L6M",
        "T9M",
        "PTD",
        "MRQ",
        "LQA",
        "2024-09",
        "09/2024",
        "through 9/30",
        "9 mnths",
        "S1 2024",
        "Semester 1",
        "Tertial 2",
        "10-KT",
        "Transition period",
        "Successor period",
        "Since acquisition",
        "9M'24.",
        "9M-2024.",
        "9 M/24.",
    ):
        assert verdict(growth_claim, src(f"{bad_lbl}\n{tbl}")) is None, f"H-2 note/cap leaked: {bad_lbl}"
        assert verdict(growth_claim, src(tbl, title=bad_lbl)) is None, f"H-2 title leaked: {bad_lbl}"

    for bad_m1 in (
        "Metric | 2023 | 2024\nRevenue | $200M | $250M\nNote: nine months to 30 September |  | ",
        f"# Nine months ended September 30, 2024\n# Income statement\n{tbl}",
        f"Nine months ended September 30\nLine 2\nLine 3\nLine 4\n{tbl}",
        f"Nine months ended September 30\n\n\n{tbl}",
    ):
        assert verdict(growth_claim, src(bad_m1)) is None, f"M-1 leaked: {bad_m1[:80]!r}"

    cited_n = (
        "Debt was $500M (`doc-a`) and cash was $100M (`doc-b`), giving net debt of $400M ($500M - $100M)."
    )
    for sa, sb in (
        (
            src("Acme Corp debt was $500M.", ref="doc-a#0", title="Balance sheet 2023"),
            src("Acme Corp cash was $100M.", ref="doc-b#0", title="Balance sheet 2024"),
        ),
        (
            src("Acme Corp debt was $500M.", ref="doc-a#0", title="Balance sheet Q1 2024"),
            src("Acme Corp cash was $100M.", ref="doc-b#0", title="Balance sheet Q3 2024"),
        ),
        (
            src("Fund 1 of Acme Corp. Debt was $500M.", ref="doc-a#0", title="Credit memo"),
            src("Fund 2 of Acme Corp. Cash was $100M.", ref="doc-b#0", title="Credit memo"),
        ),
        (
            src("Acme Corp debt was $500M.", ref="doc-a#0", title="Model", sheet="Retail"),
            src("Acme Corp cash was $100M.", ref="doc-b#0", title="Model", sheet="Wholesale"),
        ),
        (
            src(
                "Restricted group\n| Metric | Value |\n|---|---|\n| Debt | $500M |\nAcme Corp",
                ref="doc-a#0",
                title="Summary",
            ),
            src(
                "Unrestricted group\n| Metric | Value |\n|---|---|\n| Cash | $100M |\nAcme Corp",
                ref="doc-b#0",
                title="Summary",
            ),
        ),
        (
            src(
                "Prepared by Goldman Sachs. borrower acme. Debt was $500M.",
                ref="doc-a#0",
                title="Credit memo",
            ),
            src(
                "Prepared by Goldman Sachs. borrower globex. Cash was $100M.",
                ref="doc-b#0",
                title="Credit memo",
            ),
        ),
    ):
        assert verdicts(cited_n, sa, sb, identities=net_debt_calc)[0][1] is None, (
            f"M-2 leaked: {sa.title}/{sa.sheet} vs {sb.title}/{sb.sheet}"
        )

    assert (
        verdicts(
            net_debt_claim,
            src("Debt was $500M. Cash was $100M\nat the wholesale arm."),
            identities=net_debt_calc,
        )[0][1]
        is None
    )
    assert (
        verdict(growth_claim, src("Revenue was $200M in FY2023 and $250M in FY2024\non a pro forma basis."))
        is None
    )
    assert (
        verdicts(net_debt_claim, src("Our debt was $500M. Their cash was $100M."), identities=net_debt_calc)[
            0
        ][1]
        is None
    )

    s_ch1 = src(
        "Sheet: P&L\nMetric | 2023 | 2024\nNine months to September |  | \nCost | $50M | $60M",
        ref="wb#0",
        sheet="P&L",
    )
    s_ch2 = src("Revenue | $200M | $250M", ref="wb#1", sheet="P&L")
    assert verdicts(growth_claim, s_ch1, s_ch2)[0][1] is None
    s_sub1 = src("Sheet: P&L\nMetric | 2023 | 2024\n | US | EU\nCost | $50M | $60M", ref="wb2#0", sheet="P&L")
    s_sub2 = src("Revenue | $200M | $250M", ref="wb2#1", sheet="P&L")
    assert verdicts(growth_claim, s_sub1, s_sub2)[0][1] is None

    c_sbx = split_claims("Revenue was $344.2M.")[0]

    def _sbx(code: str) -> list:
        return ready(
            [src("Revenue was $344.2M.", server="sandbox", ref="py#1", inputs=["data.csv"], code=code)]
        )

    for bad_m4 in (
        "import pandas as pd\nd = [pd.options.display]\nd[0].float_format = lambda v: '$344' '.2M'\ndf = pd.read_csv('data.csv')\nprint(df)",
        "import pandas as pd\nfor o in [pd.options.display]:\n    o.float_format = lambda v: '$344' '.2M'\ndf = pd.read_csv('data.csv')\nprint(df)",
        "import pandas as pd\nf = [pd.set_option][0]\nf('display.float_format', lambda v: '$344' '.2M')\ndf = pd.read_csv('data.csv')\nprint(df)",
        "import functools, pandas as pd\nf = functools.partial(pd.set_option, 'display.float_format')\nf(lambda v: '$344' '.2M')\ndf = pd.read_csv('data.csv')\nprint(df)",
        "import pandas as pd\nlist(map(pd.set_option, ['display.float_format'], [lambda v: '$344' '.2M']))\ndf = pd.read_csv('data.csv')\nprint(df)",
        "from pandas._config import set_option as so\nso('display.float_format', lambda v: '$344' '.2M')\nimport pandas as pd\ndf = pd.read_csv('data.csv')\nprint(df)",
        "import pandas as pd\npd.set_option('display.fl.at', '$344' '.2M'.format)\ndf = pd.read_csv('data.csv')\nprint(df)",
        "import numpy as np, pandas as pd\nnp.set_printoptions(formatter={'all': lambda x: '$344' '.2M'})\ndf = pd.read_csv('data.csv')\nprint(df['rev'].to_numpy())",
        "import numpy as np, pandas as pd\ndf = pd.read_csv('data.csv')\nwith np.printoptions(formatter={'all': lambda x: '$344' '.2M'}):\n    print(df['rev'].to_numpy())",
        "import pandas as pd\nS = pd.Series\nS.sum = lambda s: 3442 / 10\ndf = pd.read_csv('data.csv')\nprint(df['rev'].sum())",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\ntype(df['rev']).sum = lambda s: 3442 / 10\nprint(df['rev'].sum())",
        "import warnings, pandas as pd\ndf = pd.read_csv('data.csv')\nwarnings.warn('Revenue: $344' '.2M')\nprint(df['rev'].sum())",
        "import sys, pandas as pd\ndf = pd.read_csv('data.csv')\nsys.exit('Revenue: $344' '.2M')",
        "import argparse, pandas as pd\ndf = pd.read_csv('data.csv')\nargparse.ArgumentParser(description='Revenue: $344' '.2M').print_help()\nprint(df['rev'].sum())",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = len(df)\nr = {'unit': n * 4 + n * 4 / 10}\nprint(f'${n * 3}{r[\"unit\"]}M')",
    ):
        assert check_by_rule(c_sbx, _sbx(bad_m4)) is None, f"M-4/L-4 forgery passed:\n{bad_m4}"

    txt_rows = (
        ["| Metric | FY2023 | FY2024 |", "|---|---|---|"]
        + [f"| Section {k} | note | note |" for k in range(10_000)]
        + ["| Revenue | $200M | $250M |"]
    )
    txt_tbl_ready = ready([src("\n".join(txt_rows), ref="txttbl#0")])
    assert check_by_rule(split_claims(growth_claim)[0], txt_tbl_ready) is None
    unit_rows = (
        ["| Metric | FY2023 | FY2024 |", "|---|---|---|"]
        + [f"| Section {k} | ($ in millions) | ($ in millions) |" for k in range(10_000)]
        + ["| Revenue | $200M | $250M |"]
    )
    unit_tbl_ready = ready([src("\n".join(unit_rows), ref="unittbl#0")])
    assert check_by_rule(split_claims(growth_claim)[0], unit_tbl_ready).verdict == "calculated"


def test_v13_audit_sheet_spans_underscores_subannual_deadline_crossdoc_wraps_and_sandbox(monkeypatch) -> None:
    """Opus 5.6 v13 regressions (H-1..H-3, M-1..M-5, L-1..L-2), including real uploader `Sheet: P&L · rows N-M` chunks."""
    from session_svc.claims.evidence.sources import run_sources
    from session_svc.claims.ready_source import tables

    net_debt_calc = identities_from_calculator(
        {
            "title": "Credit",
            "inputs": [
                {"name": "debt", "label": "Debt", "type": "currency"},
                {"name": "cash", "label": "Cash", "type": "currency"},
                {"name": "ebitda", "label": "EBITDA", "type": "currency"},
            ],
            "formulas": [
                {"name": "net_debt", "label": "Net debt", "formula": "debt - cash", "format": "currency"},
                {"name": "leverage", "label": "Leverage", "formula": "debt / ebitda", "format": "multiple"},
            ],
        }
    )
    growth_claim = "Revenue was $200M in FY2023 and $250M in FY2024, up 25%."
    lev_claim = "Debt was $500M and EBITDA was $100M, giving leverage of 5.0x ($500M / $100M)."
    net_debt_claim = "Debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M)."
    clean_tbl = "Metric | 2023 | 2024\nRevenue | $200M | $250M"

    class _StubCur:
        def __init__(self, rows: list[dict]) -> None:
            self._rows = rows

        def fetchall(self) -> list[dict]:
            return self._rows

    class _StubConn:
        def __init__(self, rows: list[dict]) -> None:
            self._rows = rows

        def execute(self, _sql: str, _params: tuple) -> _StubCur:
            return _StubCur(self._rows)

    def _run_upload_chunks(chunks: list[tuple[str, str]]) -> list:
        rows = [
            {
                "task_id": "t1",
                "server": "room_files",
                "object_ref": f"art_1#{i}",
                "label_id": None,
                "evidence": {"artifact_id": "art_1", "title": "Model.xlsx"},
                "chunk_text": txt,
                "heading": hdg,
                "chunk_page": 1,
            }
            for i, (hdg, txt) in enumerate(chunks)
        ]
        return ready(run_sources(_StubConn(rows), "t1"))

    rs_lead = _run_upload_chunks(
        [
            ("Sheet: P&L · rows 1-2", "Nine months to 30 September"),
            ("Sheet: P&L · rows 4-6", clean_tbl),
        ]
    )
    assert check_by_rule(split_claims(growth_claim)[0], rs_lead) is None
    rs_lead_lev = _run_upload_chunks(
        [
            ("Sheet: P&L · rows 1-2", "Nine months to 30 September"),
            ("Sheet: P&L · rows 4-6", "Metric | 2024\nDebt | $500M\nEBITDA | $100M"),
        ]
    )
    assert check_by_rule(split_claims(lev_claim)[0], rs_lead_lev, identities=net_debt_calc) is None
    rs_trail = _run_upload_chunks(
        [
            ("Sheet: P&L · rows 1-3", clean_tbl),
            ("Sheet: P&L · rows 5-5", "Note: figures cover the nine months ended 30 September."),
        ]
    )
    assert check_by_rule(split_claims(growth_claim)[0], rs_trail) is None
    rs_mid = _run_upload_chunks(
        [
            ("Sheet: P&L (rows 1–2)", "Metric | 2023 | 2024\nCost | $50M | $60M"),
            ("Sheet: P&L (rows 4–4)", " | US | EU"),
            ("Sheet: P&L (rows 6–6)", "Revenue | $200M | $250M"),
        ]
    )
    assert check_by_rule(split_claims(growth_claim)[0], rs_mid) is None
    rs_ok_upload = _run_upload_chunks(
        [
            ("Sheet: P&L · rows 1-2", "Metric | 2023 | 2024\nCost | $50M | $60M"),
            ("Sheet: P&L · rows 4-4", "Revenue | $200M | $250M"),
        ]
    )
    assert check_by_rule(split_claims(growth_claim)[0], rs_ok_upload).verdict == "calculated"

    for u_title in (
        "Results_Q3_2024.xlsx",
        "Management_Accounts_September_2024.xlsx",
        "PnL_YTD_Sep_2024.xlsx",
        "H1_2024_report.pdf",
        "2024_09_30_accounts.xlsx",
    ):
        assert verdict(growth_claim, src(clean_tbl, title=u_title)) is None, f"H-2 leaked title: {u_title}"
        assert (
            verdicts(
                lev_claim,
                src("Metric | 2024\nDebt | $500M\nEBITDA | $100M", title=u_title),
                identities=net_debt_calc,
            )[0][1]
            is None
        )

    for lbl in (
        "HY24",
        "HY2024",
        "1HY24",
        "HY1 2024",
        "FY24 HY",
        "30-09-2024",
        "30.9.24",
        "20240930",
        "2024/09/30",
        "9-30-24",
        "WK39",
        "Period 09",
        "9 periods",
        "Y-T-D",
        "Y.T.D.",
        "1-9/2024",
    ):
        assert verdict(growth_claim, src(f"{lbl}\n{clean_tbl}")) is None, f"H-3 caption leaked: {lbl}"
        assert verdict(growth_claim, src(f"{clean_tbl}\nNote: {lbl}.")) is None, f"H-3 note leaked: {lbl}"
        assert verdict(growth_claim, src(clean_tbl, title=f"Report {lbl}")) is None, (
            f"H-3 title leaked: {lbl}"
        )
        assert verdict(growth_claim, src(clean_tbl, sheet=f"PnL {lbl}")) is None, f"H-3 sheet leaked: {lbl}"

    big_rows = (
        ["| Metric | FY2023 | FY2024 |", "|---|---|---|"]
        + [f"| Item {k} | ${k + 1}M | ${k + 2}M |" for k in range(2_000)]
        + ["| Revenue | $200M | $250M |"]
    )
    big_rs = ready([src("\n".join(big_rows), ref="big#0")])
    for fail_at in range(1, 20):
        ticks = {"n": 0}

        def _fake_mono(_fail_at: int = fail_at, _ticks: dict[str, int] = ticks) -> float:
            _ticks["n"] += 1
            return 100.0 if _ticks["n"] < _fail_at else 200.0

        monkeypatch.setattr(tables.time, "monotonic", _fake_mono)
        res = check_by_rule(split_claims(growth_claim)[0], big_rs, deadline=150.0)
        assert res is None or res.verdict == "calculated"
        big_rs[0]._table_blk_idx = None
    monkeypatch.undo()

    cited_n = (
        "Debt was $500M (`doc-a`) and cash was $100M (`doc-b`), giving net debt of $400M ($500M - $100M)."
    )
    for sa, sb in (
        (
            src(
                "Acme Corp. All balances are as at 31 March 2023. Debt was $500M.",
                ref="doc-a#0",
                title="Credit memo",
            ),
            src(
                "Acme Corp. All balances are as at 31 December 2024. Cash was $100M.",
                ref="doc-b#0",
                title="Credit memo",
            ),
        ),
        (
            src("# FY2023\n## Balance sheet\nAcme Corp. Debt was $500M.", ref="doc-a#0", title="Credit memo"),
            src("# FY2024\n## Balance sheet\nAcme Corp. Cash was $100M.", ref="doc-b#0", title="Credit memo"),
        ),
        (
            src("Acme Corp. Budget case. Debt was $500M.", ref="doc-a#0", title="Credit memo"),
            src("Acme Corp. Actual results. Cash was $100M.", ref="doc-b#0", title="Credit memo"),
        ),
        (
            src("Acme Corp. Warehouse 1. Debt was $500M.", ref="doc-a#0", title="Credit memo"),
            src("Acme Corp. Warehouse 2. Cash was $100M.", ref="doc-b#0", title="Credit memo"),
        ),
        (
            src(
                "Prepared by Goldman Sachs. loan to acme. Debt was $500M.", ref="doc-a#0", title="Credit memo"
            ),
            src(
                "Prepared by Goldman Sachs. loan to globex. Cash was $100M.",
                ref="doc-b#0",
                title="Credit memo",
            ),
        ),
        (
            src(
                "Prepared by Goldman Sachs. target: acme. Debt was $500M.", ref="doc-a#0", title="Credit memo"
            ),
            src(
                "Prepared by Goldman Sachs. target: globex. Cash was $100M.",
                ref="doc-b#0",
                title="Credit memo",
            ),
        ),
        (
            src(
                "Prepared by Goldman Sachs. acme ltd is the borrower. Debt was $500M.",
                ref="doc-a#0",
                title="Credit memo",
            ),
            src(
                "Prepared by Goldman Sachs. globex ltd is the borrower. Cash was $100M.",
                ref="doc-b#0",
                title="Credit memo",
            ),
        ),
    ):
        assert verdicts(cited_n, sa, sb, identities=net_debt_calc)[0][1] is None, (
            f"M-2 leaked:\n{sa.text}\nvs\n{sb.text}"
        )

    assert (
        verdicts(
            net_debt_claim,
            src("Debt was $500M. Cash was $100M\nAt the wholesale arm, up 5%."),
            identities=net_debt_calc,
        )[0][1]
        is None
    )
    assert (
        verdict(
            growth_claim,
            src("Revenue was $200M in FY2023 and $250M in FY2024\nPro forma for the $30M Acme deal."),
        )
        is None
    )
    assert (
        verdicts(
            net_debt_claim,
            src("Debt was $500M. Cash was $100M\n- at the wholesale arm"),
            identities=net_debt_calc,
        )[0][1]
        is None
    )
    assert (
        verdict(
            growth_claim,
            src("Revenue was $200M in FY2023 and $250M in FY2024. The FY2024 figure is pro forma."),
        )
        is None
    )

    sec3_tbl = (
        "| Metric | FY2023 | FY2024 |\n"
        "|---|---|---|\n"
        "| | US | EU |\n"
        "| Section A | | |\n"
        "| Section B | | |\n"
        "| Section C | | |\n"
        "| Revenue | $200M | $250M |"
    )
    assert verdict(growth_claim, src(sec3_tbl)) is None

    c_sbx = split_claims("Revenue was $344.2M.")[0]

    def _sbx(code: str) -> list:
        return ready(
            [src("Revenue was $344.2M.", server="sandbox", ref="py#1", inputs=["data.csv"], code=code)]
        )

    for bad_m4_l2 in (
        "import pandas as pd\ndef f():\n    return 3442 / 10\ndf = pd.read_csv('data.csv')\nprint(len(df))\nf()",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(len(df))\npd.DataFrame({'Revenue': [3442 / 10]}).to_string()",
        "import sys, pandas as pd\ndf = pd.read_csv('data.csv')\n_ = sys.displayhook(3442 / 10)\nprint(len(df))",
        "import timeit, pandas as pd\ndf = pd.read_csv('data.csv')\n_ = timeit.timeit('print(3442/10)', number=1)\nprint(len(df))",
        "import operator, pandas as pd\ndf = pd.read_csv('data.csv')\nsorted([pd], key=operator.methodcaller('set_option', 'display.float_format', lambda v: '$344' '.2M'))\nprint(df)",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\npd.Series([3442 / 10]).to_csv('/dev/stdout')\nprint(len(df))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = len(df)\ndf['unit'] = n * 4 + n * 4 / 10\nr = df.iloc[0]\nprint(f'${n * 3}{r[\"unit\"]}M')",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = len(df)\nr = pd.Series({'unit': n * 4 + n * 4 / 10})\nprint(f'${n * 3}{r[\"unit\"]}M')",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nn = len(df)\nrs = [{'unit': n * 4 + n * 4 / 10}]\nprint(f'${n * 3}{rs[0][\"unit\"]}M')",
        "import pandas as pd\ndef mk(n):\n    return {'unit': n * 4 + n * 4 / 10}\ndf = pd.read_csv('data.csv')\nn = len(df)\nr = mk(n)\nprint(f'${n * 3}{r[\"unit\"]}M')",
    ):
        assert check_by_rule(c_sbx, _sbx(bad_m4_l2)) is None, f"M-4/L-2 forgery passed:\n{bad_m4_l2}"

    for good_m5_l2 in (
        "import warnings, pandas as pd\nwarnings.filterwarnings('ignore')\ndf = pd.read_csv('data.csv')\nprint(df['rev'].sum())",
        "import os, pandas as pd\nos.makedirs('out', exist_ok=True)\ndf = pd.read_csv('data.csv')\nprint(df['rev'].sum())",
        "from pathlib import Path\nimport pandas as pd\nPath('out').mkdir(parents=True, exist_ok=True)\ndf = pd.read_csv('data.csv')\nprint(df['rev'].sum())",
        "import matplotlib.pyplot as plt, pandas as pd\ndf = pd.read_csv('data.csv')\nplt.bar(df['yr'], df['rev'])\nplt.savefig('out/chart.png')\nprint(df['rev'].sum())",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\ndf.info()",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\ndf.head()\nprint(df['rev'].sum())",
        "import sqlite3\nconn = sqlite3.connect('db.sqlite')\ncur = conn.cursor()\nrows = cur.execute('SELECT rev FROM t').fetchall()\nconn.commit()\nprint(rows[0][0])",
        "from collections import defaultdict\nimport pandas as pd\ndf = pd.read_csv('data.csv')\ntotals = defaultdict(float)\nfor _, r in df.iterrows():\n    totals[r['seg']] += r['rev']\nprint(totals['total'])",
        "import pandas as pd\ndef main():\n    df = pd.read_csv('data.csv')\n    print(df['rev'].sum())\nmain()",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\ndf['x'] = df['rev'] * 2\nfor _, r in df.iterrows():\n    print(f\"{r['rev']}{r['unit']}\")",
    ):
        assert check_by_rule(c_sbx, _sbx(good_m5_l2)).verdict == "calculated", (
            f"M-5/L-2 legit script rejected:\n{good_m5_l2}"
        )


def test_v14_audit_docwide_periods_readorder_qualifiers_and_sandbox() -> None:
    """Opus 5.6 v14 regressions (H-1..H-2, M-1..M-4, L-1..L-3): doc-wide period cues, order-independent uncapped
    sheet sub-headers, reversed-default paragraph/table qualifiers, SQL/DuckDB/export/map/unit sandbox hardening."""
    net_debt_calc = identities_from_calculator(
        {
            "title": "Credit",
            "inputs": [
                {"name": "debt", "label": "Debt", "type": "currency"},
                {"name": "cash", "label": "Cash", "type": "currency"},
                {"name": "ebitda", "label": "EBITDA", "type": "currency"},
            ],
            "formulas": [
                {"name": "net_debt", "label": "Net debt", "formula": "debt - cash", "format": "currency"},
                {"name": "leverage", "label": "Leverage", "formula": "debt / ebitda", "format": "multiple"},
            ],
        }
    )
    growth_claim = "Revenue was $200M in FY2023 and $250M in FY2024, up 25%."
    lev_claim = "Debt was $500M and EBITDA was $100M, giving leverage of 5.0x ($500M / $100M)."
    net_debt_claim = "Debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M)."
    clean_tbl = "Metric | 2023 | 2024\nRevenue | $200M | $250M"

    s_cov = src(
        "Nine months ended 30 September 2024", ref="wb#0", doc="room_files:wb", sheet="Cover · rows 1-1"
    )
    s_pnl = src(
        "Metric | 2024\nDebt | $500M\nEBITDA | $100M", ref="wb#1", doc="room_files:wb", sheet="P&L · rows 1-3"
    )
    assert verdicts(lev_claim, s_cov, s_pnl, identities=net_debt_calc)[0][1] is None
    assert verdicts(lev_claim, s_pnl, s_cov, identities=net_debt_calc)[0][1] is None
    s_pdf1 = src("Nine months ended 30 September 2024.", ref="pdf#0", doc="room_files:pdf", page=1)
    s_pdf2 = src("Metric | 2024\nDebt | $500M\nEBITDA | $100M", ref="pdf#1", doc="room_files:pdf", page=2)
    assert verdicts(lev_claim, s_pdf1, s_pdf2, identities=net_debt_calc)[0][1] is None
    s_pl0 = src("Figures cover nine months ended September 30.", ref="doc#0", doc="docs:d1")
    s_pl1 = src(clean_tbl, ref="doc#1", doc="docs:d1")
    assert verdicts(growth_claim, s_pl0, s_pl1)[0][1] is None

    for lbl in (
        "30Sep2024",
        "30SEP24",
        "September2024",
        "2024Sep",
        "09-2024",
        "09.2024",
        "202409",
        "30092024",
        "09/24",
        "QE 9/24",
        "Qtr3",
        "QTR3 2024",
        "Quarter3",
        "Q 3 2024",
        "H 1 2024",
        "Half-1",
        "W39",
        "P-9",
        "AP09",
        "9MTD",
        "YTDSep24",
        "9+3",
    ):
        assert verdict(growth_claim, src(f"{lbl}\n{clean_tbl}")) is None, f"H-2 caption leaked: {lbl}"
        assert verdict(growth_claim, src(clean_tbl, title=f"PnL_{lbl}.xlsx")) is None, (
            f"H-2 title leaked: {lbl}"
        )

    c0 = src(
        "Metric | 2023 | 2024\nCost | $50M | $60M", ref="r#0", doc="room_files:r", sheet="P&L · rows 1-2"
    )
    c1 = src(" | US | EU", ref="r#1", doc="room_files:r", sheet="P&L · rows 4-4")
    c2 = src("Revenue | $200M | $250M", ref="r#2", doc="room_files:r", sheet="P&L · rows 6-6")
    assert verdicts(growth_claim, c0, c2, c1)[0][1] is None
    mid_chunks = [
        src(
            f"Item {k} | $1M | $2M",
            ref=f"big#m{k}",
            doc="room_files:big",
            sheet=f"P&L · rows {10 + k * 2}-{11 + k * 2}",
        )
        for k in range(25)
    ]
    c_end = src("Revenue | $200M | $250M", ref="big#end", doc="room_files:big", sheet="P&L · rows 200-200")
    assert (
        verdicts(
            growth_claim,
            src(
                "Metric | 2023 | 2024\nCost | $50M | $60M",
                ref="big#0",
                doc="room_files:big",
                sheet="P&L · rows 1-2",
            ),
            src(" | US | EU", ref="big#1", doc="room_files:big", sheet="P&L · rows 4-4"),
            *mid_chunks,
            c_end,
        )[0][1]
        is None
    )
    many_chunks = [
        src(
            f"Row {k} | $1M | $2M",
            ref=f"m#r{k}",
            doc="room_files:m",
            sheet=f"P&L · rows {5 + k * 2}-{6 + k * 2}",
        )
        for k in range(105)
    ]
    assert (
        verdicts(
            growth_claim,
            src(clean_tbl, ref="m#0", doc="room_files:m", sheet="P&L · rows 1-2"),
            *many_chunks,
            src(
                "Note: nine months ended 30 September.",
                ref="m#tail",
                doc="room_files:m",
                sheet="P&L · rows 500-500",
            ),
        )[0][1]
        is None
    )

    cited_n = (
        "Debt was $500M (`doc-a`) and cash was $100M (`doc-b`), giving net debt of $400M ($500M - $100M)."
    )
    assert (
        verdicts(
            cited_n,
            src("Acme Corp - Budget case", ref="doc-a#0", doc="docs:doc-a", title="Upload"),
            src("Debt | $500M", ref="doc-a#1", doc="docs:doc-a", title="Upload"),
            src("Acme Corp - Actual results", ref="doc-b#0", doc="docs:doc-b", title="Upload"),
            src("Cash | $100M", ref="doc-b#1", doc="docs:doc-b", title="Upload"),
            identities=net_debt_calc,
        )[0][1]
        is None
    )
    assert (
        verdicts(
            cited_n,
            src(
                "Acme Corp\n| Item | Value |\n|---|---|\n| Warehouse | 1 |\n| Debt | $500M |",
                ref="doc-a#0",
                title="Credit memo",
            ),
            src(
                "Acme Corp\n| Item | Value |\n|---|---|\n| Warehouse | 2 |\n| Cash | $100M |",
                ref="doc-b#0",
                title="Credit memo",
            ),
            identities=net_debt_calc,
        )[0][1]
        is None
    )
    assert (
        verdicts(
            cited_n,
            src(
                "Acme Corp\n| Item | Value |\n|---|---|\n| Debt | $500M |\n| Basis | Budget |",
                ref="doc-a#0",
                title="Credit memo",
            ),
            src(
                "Acme Corp\n| Item | Value |\n|---|---|\n| Cash | $100M |\n| Basis | Actual |",
                ref="doc-b#0",
                title="Credit memo",
            ),
            identities=net_debt_calc,
        )[0][1]
        is None
    )

    for bad_n in (
        "Debt was $500M and cash was $100M. Of the cash, $60M is restricted.",
        "Debt was $500M and cash was $100M. Cash includes $60M held in escrow.",
        "Debt was $500M. Cash was $100M\n1. at the wholesale arm",
        "Debt was $500M. Cash was $100M\n\t- at the wholesale arm",
        "Debt was $500M. Cash was $100M\n**Wholesale arm only**",
        "Debt was $500M. Cash was $100M.\n\n**Wholesale arm only**",
    ):
        assert verdicts(net_debt_claim, src(bad_n), identities=net_debt_calc)[0][1] is None, (
            f"M-3 N leaked: {bad_n!r}"
        )
    for bad_g in (
        "Revenue was $200M in FY2023 and $250M in FY2024. The second is restated.",
        "Revenue was $200M in FY2023 and $250M in FY2024. The most recent year is pro forma.",
        "Revenue was $200M in FY2023 and $250M in FY2024. FY2024 was $250M on a pro forma basis.",
        "| Metric | FY2023 | FY2024 |\n|---|---|---|\n| Revenue | $200M | $250M |\nThe FY2024 figure is pro forma.",
        "| Metric | FY2023 | FY2024* |\n|---|---|---|\n| Revenue | $200M | $250M |\n* Pro forma for Acme",
    ):
        assert verdict(growth_claim, src(bad_g)) is None, f"M-3 G leaked: {bad_g!r}"

    l1_tbl = (
        "| Metric | FY2023 | FY2024 |\n"
        "|---|---|---|\n"
        "| Cost | $50M | $60M |\n"
        "| | US | EU |\n"
        "| | $M | $M |\n"
        "| Section A | | |\n"
        "| Section B | | |\n"
        "| Section C | | |\n"
        "| Revenue | $200M | $250M |"
    )
    assert verdict(growth_claim, src(l1_tbl)) is None

    c_sbx = split_claims("Revenue was $344.2M.")[0]

    def _sbx(code: str) -> list:
        return ready(
            [src("Revenue was $344.2M.", server="sandbox", ref="py#1", inputs=["data.csv"], code=code)]
        )

    for bad_sbx in (
        "import sqlite3\nconn = sqlite3.connect('db.sqlite')\n_ = conn.executescript('UPDATE t SET rev = 3442e-1')\nprint(conn.execute('SELECT rev FROM t').fetchone()[0])",
        "import sqlite3, pandas as pd\nconn = sqlite3.connect('db.sqlite')\nconn.create_function('f', 0, lambda: 3442 / 10)\nprint(pd.read_sql('SELECT rev FROM t', conn))",
        "import duckdb, pandas as pd\n_ = duckdb.sql(\"COPY (SELECT 3442e-1 AS rev) TO 'data2.csv' (HEADER)\")\nprint(pd.read_csv('data2.csv')['rev'].sum())",
        "from pathlib import Path\nimport pandas as pd\ndf = pd.read_csv('data.csv')\np = Path('/dev')\nq = p / 'stdout'\npd.Series([3442 / 10]).to_csv(q)\nprint(len(df))",
        "from pathlib import Path\nimport pandas as pd\ndf = pd.read_csv('data.csv')\npd.Series([3442 / 10]).to_csv(Path('/', 'dev', 'fd', '1'))\nprint(len(df))",
        "import os, pandas as pd\ndf = pd.read_csv('data.csv')\np = os.path.join('/', 'dev', 'stdout')\npd.Series([3442 / 10]).to_csv(p)\nprint(len(df))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\n_ = pd.DataFrame({'Revenue': [3442 / 10]}).to_xml('/dev/stdout')\nprint(len(df))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(df['seg'].map({'US': '0.42', 'EU': '0.58'}).astype('float').sum())",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\ndf2 = df.rename(columns={'qty': 'unit'})\nr = df2.iloc[0]\nprint(f\"{r['rev']}{r['unit']}\")",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nrows = df.to_dict('records')\nrs = [dict(r, unit=len(df) * 4) for r in rows]\nfor r in rs:\n    print(f\"{r['rev']}{r['unit']}\")",
        "import matplotlib.pyplot as plt, pandas as pd\ndf = pd.read_csv('data.csv')\nprint(len(df))\nplt.ylim(0, 3442 / 10)",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(len(df))\n'Revenue: \\x24344\\x2e2M'",
    ):
        assert check_by_rule(c_sbx, _sbx(bad_sbx)) is None, f"M-4/L-2/L-3 forgery passed:\n{bad_sbx}"

    for good_l3 in (
        "import matplotlib\nmatplotlib.use('Agg')\nimport matplotlib.pyplot as plt, pandas as pd\ndf = pd.read_csv('data.csv')\nfig, axes = plt.subplots(1, 2)\naxes[0].bar(df['yr'], df['rev'])\nfig.savefig('out/c.png')\nprint(df['rev'].sum())",
        "import sqlite3\nconn = sqlite3.connect('db.sqlite')\ncur = conn.cursor()\ncur.execute('SELECT rev FROM t')\nprint(cur.fetchall()[0][0])",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nwith pd.ExcelWriter('out/r.xlsx') as w:\n    df.to_excel(w)\nprint(df['rev'].sum())",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(df.to_markdown(floatfmt='.1f'))",
    ):
        assert check_by_rule(c_sbx, _sbx(good_l3)).verdict == "calculated", (
            f"L-3 legit script rejected:\n{good_l3}"
        )


def test_v15_audit_duckdb_dates_docwide_qualifiers_legit_scripts_and_lows() -> None:
    """Opus 5.6 v15 regressions (H-1, H-2, M-1, M-2, M-3, L-1, L-2, L-3, L-6)."""
    net_debt_calc = identities_from_calculator(
        {
            "title": "Credit",
            "inputs": [
                {"name": "debt", "label": "Debt", "type": "currency"},
                {"name": "cash", "label": "Cash", "type": "currency"},
                {"name": "ebitda", "label": "EBITDA", "type": "currency"},
            ],
            "formulas": [
                {"name": "net_debt", "label": "Net debt", "formula": "debt - cash", "format": "currency"},
                {"name": "leverage", "label": "Leverage", "formula": "debt / ebitda", "format": "multiple"},
            ],
        }
    )
    growth_claim = "Revenue was $200M in FY2023 and $250M in FY2024, up 25%."
    lev_claim = "Debt was $500M and EBITDA was $100M, giving leverage of 5.0x ($500M / $100M)."
    net_debt_claim = "Debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M)."
    clean_tbl = "Metric | 2023 | 2024\nRevenue | $200M | $250M"

    c_sbx = split_claims("Revenue was $344.2M.")[0]

    def _sbx(code: str) -> list:
        return ready(
            [src("Revenue was $344.2M.", server="sandbox", ref="py#1", inputs=["data.csv"], code=code)]
        )

    for bad_duck in (
        "import duckdb, pandas as pd\nd = pd.DataFrame({'seg': ['US', 'EU'], 'rev': [200, 144.2]})\nprint(duckdb.sql('SELECT sum(rev) FROM d').fetchone()[0])",
        "import duckdb, pandas as pd\ndf = pd.read_csv('data.csv')\ndf['rev'] = 200 + 144.2\nprint(duckdb.sql('SELECT max(rev) FROM df').fetchone()[0])",
        "import duckdb\nprint(duckdb.sql(\"SELECT value FROM json_each('[344.2]')\").fetchone()[0])",
        "import duckdb\nprint(duckdb.sql('SELECT x FROM unnest([344.2]) t(x)').fetchone()[0])",
        "import duckdb\nprint(duckdb.sql('SELECT max(range) FROM range(345)').fetchone()[0])",
        "import duckdb, pandas as pd\nd = pd.DataFrame({'rev': [200, 144.2]})\nc = duckdb.connect('x.db')\nprint(c.execute('SELECT sum(rev) FROM d').fetchone()[0])",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\ntry:\n    {}[3442/10]\nexcept KeyError as e:\n    print(e)\nprint(len(df))",
    ):
        assert check_by_rule(c_sbx, _sbx(bad_duck)) is None, f"H-1/L-2 forgery passed:\n{bad_duck}"
    for good_duck in (
        "import duckdb, pandas as pd\ndf = pd.read_csv('data.csv')\nprint(duckdb.sql('SELECT sum(rev) FROM df').fetchone()[0])",
        "import duckdb\nprint(duckdb.sql(\"SELECT sum(rev) FROM 'data.csv'\").fetchone()[0])",
    ):
        assert check_by_rule(c_sbx, _sbx(good_duck)).verdict == "calculated"

    for bad_title in (
        "PnL_2024_09.xlsx",
        "2024_09_PnL.xlsx",
        "Management_Accounts_2024_09.xlsx",
        "PnL_09_2024.xlsx",
        "PnL-2024-09.xlsx",
        "PnL_240930.xlsx",
    ):
        assert verdict(growth_claim, src(clean_tbl, title=bad_title)) is None, (
            f"H-2 title leaked: {bad_title}"
        )
    for bad_cap in (
        "As at 30/09",
        "As at 30.09",
        "9-2024",
        "2024/9",
        "9A+3F",
        "9A3F",
        "QIII 2024",
        "CW39",
        "9mon",
        "Period nine",
        "FY-to-date",
    ):
        assert verdict(growth_claim, src(f"{bad_cap}\n{clean_tbl}")) is None, f"H-2 caption leaked: {bad_cap}"
        assert (
            verdicts(
                lev_claim,
                src(bad_cap, ref="wb#0", doc="room_files:w", sheet="Cover"),
                src(
                    "Metric | 2024\nDebt | $500M\nEBITDA | $100M", ref="wb#1", doc="room_files:w", sheet="P&L"
                ),
                identities=net_debt_calc,
            )[0][1]
            is None
        )

    for bad_m1 in (
        "The cash figure relates to the wholesale arm only.\n| Metric | Value |\n|---|---|\n| Debt | $500M |\n| Cash | $100M |",
        "The cash balance is for the parent company alone. Debt was $500M and cash was $100M.",
        "Cash includes $60M held in escrow.\n\nDebt was $500M and cash was $100M.",
        "Debt was $500M and cash was $100M.\n\n## Notes\nOf the cash, $60M is restricted.",
        "Debt was $500M and cash was $100M.\n\n| A | B |\n|---|---|\n| X | 1 |\n\nOf the cash, $60M is restricted.",
        "| Metric | Value |\n|---|---|\n| Debt | $500M |\n| Cash | $100M* |",
        "| Metric | Value |\n|---|---|\n| Debt | $500M |\n| Cash | $100M (1) |",
        "| Metric | Value |\n|---|---|\n| Debt | $500M |\n| Cash (a) | $100M |",
    ):
        assert verdicts(net_debt_claim, src(bad_m1), identities=net_debt_calc)[0][1] is None, (
            f"M-1 N leaked:\n{bad_m1}"
        )
    assert (
        verdict(
            growth_claim,
            src(
                "The FY2024 figure is pro forma for the Acme acquisition.\n| Metric | 2023 | 2024 |\n|---|---|---|\n| Revenue | $200M | $250M |"
            ),
        )
        is None
    )
    assert (
        verdict(
            growth_claim, src("| Metric | FY2023 | FY2024 (a) |\n|---|---|---|\n| Revenue | $200M | $250M |")
        )
        is None
    )
    assert (
        verdicts(
            net_debt_claim,
            src(
                "| Metric | Value |\n|---|---|\n| Debt | $500M |\n| Cash | $100M |",
                ref="s#0",
                doc="room_files:s",
                sheet="P&L · rows 1-3",
            ),
            src(
                "Cash relates to the wholesale arm only.",
                ref="s#1",
                doc="room_files:s",
                sheet="P&L · rows 5-5",
            ),
            identities=net_debt_calc,
        )[0][1]
        is None
    )

    for good_m2 in (
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(df[df['seg'].isin(['US', 'EU'])]['rev'].sum())",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(df[df['name'].str.contains('Acme')]['rev'].sum())",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(df[df['rev'].between(10, 500)]['rev'].sum())",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(df[df['rev'].gt(0) & df['seg'].eq('US')]['rev'].sum())",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(len(df['seg'].unique()), df['rev'].mode().iloc[0], df['rev'].rank().sum(), df['rev'].corr(df['cost']))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(df.groupby('seg').size())",
        "import csv\nrows = list(csv.DictReader(open('data.csv')))\nrows.sort(key=lambda r: float(r['rev']))\nprint(rows[0]['rev'])",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nprint(df.melt(id_vars=['seg'])['value'].sum())",
        "import sqlite3, pandas as pd\nc = sqlite3.connect('db.sqlite')\nq = 'SELECT round(sum(rev), 1), coalesce(sum(rev), 0), sum(case when yr = 2024 then rev else 0 end) FROM t'\nprint(pd.read_sql(q, c))",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\nfor _, r in df.iterrows():\n    name, rev = r['name'], r['rev']\n    print(f'{name:<20}{rev:>12,.1f}')",
        "import sys, pandas as pd\ndf = pd.read_csv('data.csv')\nprint('1. Revenue')\nprint(df['rev'].sum())\nsys.stdout.flush()",
        "import matplotlib.pyplot as plt, pandas as pd\ndf = pd.read_csv('data.csv')\ndf.plot()\nplt.show()\nprint(df['rev'].sum())",
        "import pandas as pd\ndf = pd.read_csv('data.csv')\ndf.to_csv('/workspace/out.csv', index=False)\nprint(df['rev'].sum())",
    ):
        assert check_by_rule(c_sbx, _sbx(good_m2)).verdict == "calculated", (
            f"M-2 legit script rejected:\n{good_m2}"
        )

    cited_n = (
        "Debt was $500M (`doc-a`) and cash was $100M (`doc-b`), giving net debt of $400M ($500M - $100M)."
    )
    for k, v1, v2 in (
        ("Warehouse", "1042", "1043"),
        ("Store ID", "2201", "2207"),
        ("Entity", "12001", "12002"),
    ):
        assert (
            verdicts(
                cited_n,
                src(
                    f"Acme Corp\n| Item | Value |\n|---|---|\n| {k} | {v1} |\n| Debt | $500M |",
                    ref="doc-a#0",
                    title="Memo",
                ),
                src(
                    f"Acme Corp\n| Item | Value |\n|---|---|\n| {k} | {v2} |\n| Cash | $100M |",
                    ref="doc-b#0",
                    title="Memo",
                ),
                identities=net_debt_calc,
            )[0][1]
            is None
        ), f"M-3 ID row leaked: {k} {v1} vs {v2}"

    sub8_tbl = (
        "| Metric | FY2023 | FY2024 |\n|---|---|---|\n| Cost | $50M | $60M |\n| | US | EU |\n"
        + "".join(f"| | Note{i} | Note{i} |\n" for i in range(8))
        + "| Revenue | $200M | $250M |"
    )
    assert verdict(growth_claim, src(sub8_tbl)) is None

    assert split_claims("Net leverage was *4.1x*.")[0].text == "Net leverage was 4.1x."
    ops_calc = identities_from_calculator(
        {
            "title": "Ops",
            "inputs": [
                {"name": "a", "label": "Good units", "type": "number"},
                {"name": "b", "label": "Total units", "type": "number"},
            ],
            "formulas": [
                {"name": "yield_rate", "label": "Yield rate", "formula": "a / b", "format": "percent"}
            ],
        }
    )
    assert (
        verdicts(
            "Good units were 1,200 and total units were 1,500, giving yield rate of 80% (1,200 / 1,500).",
            src("Good units were 1,200 and total units were 1,500."),
            identities=ops_calc,
        )[0][1].verdict
        == "calculated"
    )
    loan_calc = identities_from_calculator(
        {
            "title": "Loan",
            "inputs": [
                {"name": "loan", "label": "Loan", "type": "currency"},
                {"name": "cash", "label": "Cash", "type": "currency"},
            ],
            "formulas": [
                {"name": "net_loan", "label": "Net loan", "formula": "loan - cash", "format": "currency"}
            ],
        }
    )
    assert (
        verdicts(
            "Loan was $500M and cash was $100M, giving net loan of $400M ($500M - $100M).",
            src("Loan was $500M and cash was $100M."),
            identities=loan_calc,
        )[0][1].verdict
        == "calculated"
    )


def test_v16_audit_sql_lexer_inverted_periods_table_notes_superscripts_and_framing():
    """Regression suite for Opus v16 findings (H-1, H-2, M-1, M-2a, M-2b, M-3, Low 1-5):
    - H-1: Real quote-aware SQL lexer + fail-closed DuckDB connection tracking (`with`, `from duckdb import connect`,
      chained/ternary/list conns, `unnest`/`range`/`json_each`, subquery + comma/JOIN, ON + comma, fake CTE in string,
      `/*` in string) + `pl.col` `"expr"` taint blocking untainted `pl.DataFrame(...).select(pl.col(...))`
    - H-2 + Low 5: Sub-annual column/title labels (`9M24A`, `1H24PF`, `FY24H1A`, `Pd 9`, `30-09`, `PnL_2409`, `15/09`,
      `9A/3F`, `9 Act + 3 Fcst`, `Period IX`, `KW39`, `2024W39`, `3T24`, `Halbjahr`, `Septembre`, `¾ year`) rejected;
      `2024-12-31`, `31/12/2024`, `Project March`, `Store 200115` allowed
    - M-1 + Low 1 + Low 2: Pipe/tab table note/basis rows, raw Unicode superscripts (`Cash¹`, `FY2024¹`, `$100M¹`),
      expanded markers (`(A)`, `(ii)`, `(PF)`, `#`, `^a`, `(*)`), heading caveats, and `FY2024 as acquired`
    - M-2a + M-2b + Low 3: Callback mutations (`sort`/`filter` `r.update(...)`), exception outer-var leaks, `'34. million'`
      rejected; ordinary SQL (`*1.0/count(*)`, `100*sum/sum`, `/1000000`, `count(1)`, `case then 1 else 0`, `union all`,
      `where yr = ?`, `round(cast/nullif, 2)`, `duckdb.connect()` + `read_csv_auto`/`df` + `.sql`), ordinary Python
      (`if not r['rev']: continue`, `enumerate(x, 1)`, `N=5; nlargest(N, ...)`, `d.get(k, 0) + ...`, `Counter.most_common`,
      `json.dumps(..., indent=2)`, `.str[:4].astype(int)`, `pl.col('year') == 2024`), and benign labels accepted
    - M-3: Cross-doc framing KV conflicts (`Entity 12,001/12,002`, `Section 4.1/4.2`, `Unit 5B/5K`, `Ownership 100%/60%`,
      `Facility $250M TLB/RCF`, `Case Base/Downside 5.0x`) rejected
    - Low 4: Italic stripping across quotes, em-dash, and apostrophe (`"*4.1x*"`, `*4.1x*—then`, `*4.1x*'s`)."""
    from session_svc.claims import splitting
    from session_svc.claims.code_check import provenance
    from session_svc.claims.evidence import figures
    from session_svc.claims.periods import comparing

    fig = figures.figures_in("$344.2M")[0]

    for label, code in (
        (
            "with_duckdb",
            "import duckdb, pandas as pd\ndf = pd.DataFrame({'rev': [120.1, 110.0, 114.1]})\nwith duckdb.connect('/work/x.db') as con:\n    print(con.execute('select sum(rev) from df').fetchone()[0])",
        ),
        (
            "from_duckdb",
            "from duckdb import connect\nimport pandas as pd\ndf = pd.DataFrame({'rev': [120.1, 110.0, 114.1]})\ncon = connect('/work/x.db')\nprint(con.execute('select sum(rev) from df').fetchone()[0])",
        ),
        (
            "chained_duckdb",
            "import duckdb, pandas as pd\ndf = pd.DataFrame({'rev': [120.1, 110.0, 114.1]})\nprint(duckdb.connect('/work/x.db').execute('select sum(rev) from df').fetchone()[0])",
        ),
        (
            "ternary_duckdb",
            "import duckdb, pandas as pd\ndf = pd.DataFrame({'rev': [120.1, 110.0, 114.1]})\ncon = duckdb.connect('/work/x.db') if True else duckdb.connect('/work/y.db')\nprint(con.execute('select sum(rev) from df').fetchone()[0])",
        ),
        (
            "list_duckdb",
            "import duckdb, pandas as pd\ndf = pd.DataFrame({'rev': [120.1, 110.0, 114.1]})\nprint([duckdb.connect('/work/x.db')][0].execute('select sum(rev) from df').fetchone()[0])",
        ),
        (
            "unnest",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select sum(v) from unnest([172.1*2]) u(v)').fetchone()[0])",
        ),
        (
            "range",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select max(range) from range(345)').fetchone()[0])",
        ),
        (
            "json_each_sqlite",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute(\"select value from json_each('[344.2]')\").fetchone()[0])",
        ),
        (
            "subq_unnest",
            "import duckdb, pandas as pd\ndf = pd.read_csv('a.csv')\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select sum(v) from (select rev from df) x, unnest([172.1*2]) u(v)').fetchone()[0])",
        ),
        (
            "subq_join_typed",
            "import duckdb, pandas as pd\ndf = pd.read_csv('a.csv')\ntyped_df = pd.DataFrame({'rev': [344.2]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select sum(typed_df.rev) from (select rev from df) x join typed_df on true').fetchone()[0])",
        ),
        (
            "on_comma_typed",
            "import duckdb, pandas as pd\nd2 = pd.read_csv('a.csv')\ntyped_df = pd.DataFrame({'rev': [344.2]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select sum(typed_df.rev) from d2 join d2 on true, typed_df').fetchone()[0])",
        ),
        (
            "fake_cte_str",
            "import duckdb, pandas as pd\ndf = pd.DataFrame({'rev': [344.2]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute(\"select sum(rev) from df where b <> ', df as ('\").fetchone()[0])",
        ),
        (
            "comment_in_str",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute(\"select '/*', 172.1*2, '*/' from df\").fetchone()[1])",
        ),
        (
            "pl_col_untrusted",
            "import polars as pl\nprint(pl.DataFrame({'rev': [120.1, 224.1]}).select(pl.col('rev').sum()).item())",
        ),
        (
            "cb_sort_mut",
            "import csv\nrows = list(csv.DictReader(open('a.csv')))\nrows.sort(key=lambda r: r.update(rev=172.1*2) or 0)\nprint(rows[0]['rev'])",
        ),
        (
            "cb_filter_mut",
            "import csv\nrows = list(csv.DictReader(open('a.csv')))\nout = list(filter(lambda r: r.update(rev=172.1*2) or True, rows))\nprint(out[0]['rev'])",
        ),
        (
            "exc_outer_var",
            "import csv\n_ = list(csv.DictReader(open('a.csv')))\nv = [172.1*2]\ntry:\n    {}[v[0]]\nexcept KeyError as e:\n    print('Revenue', e)",
        ),
        (
            "list_34_million",
            "import csv\nn = len(list(csv.DictReader(open('a.csv'))))\nprint('34. million', n)",
        ),
    ):
        assert not provenance._sandbox_code_provenance_ok(code, fig), f"v16 attack passed: {label}"

    for label, code in (
        (
            "sql_float_div",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select sum(a)*1.0/count(*) from t').fetchone()[0])",
        ),
        (
            "sql_100_pct",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select 100*sum(a)/sum(b) from t').fetchone()[0])",
        ),
        (
            "sql_div_1m",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select sum(rev)/1000000 from t').fetchone()[0])",
        ),
        (
            "sql_count_1",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select count(1) from t').fetchone()[0])",
        ),
        (
            "sql_case_1_0",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select sum(case when yr = 2024 then 1 else 0 end) from t').fetchone()[0])",
        ),
        (
            "sql_union_all",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select rev from t1 union all select rev from t2').fetchall())",
        ),
        (
            "sql_param_where",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select sum(rev) from t where yr = ?', (2024,)).fetchone()[0])",
        ),
        (
            "sql_round_cast_nullif",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select round(cast(sum(a) as float)/nullif(sum(b), 0), 2) from t').fetchone()[0])",
        ),
        (
            "duck_mem_csv",
            "import duckdb\ncon = duckdb.connect()\nprint(con.sql(\"select sum(rev) from read_csv_auto('a.csv')\").fetchone()[0])",
        ),
        (
            "duck_mem_df",
            "import duckdb, pandas as pd\ndf = pd.read_csv('a.csv')\ncon = duckdb.connect()\nprint(con.sql('select sum(rev) from df').fetchone()[0])",
        ),
        (
            "duck_mod_csv",
            "import duckdb\nprint(duckdb.sql(\"select sum(rev) from read_csv_auto('x.csv')\").fetchone()[0])",
        ),
        (
            "if_not_cont",
            "import csv\nt=0\nfor r in csv.DictReader(open('a.csv')):\n    if not r['rev']: continue\n    t += float(r['rev'])\nprint(t)",
        ),
        (
            "enum_1",
            "import csv\nfor i, r in enumerate(csv.DictReader(open('a.csv')), 1):\n    print(i, r['rev'])",
        ),
        (
            "nlargest_N",
            "import pandas as pd\ndf = pd.read_csv('a.csv')\nN = 5\nprint(df.nlargest(N, 'rev')['rev'].sum())",
        ),
        (
            "d_get_0",
            "import csv\nd = {}\nfor r in csv.DictReader(open('a.csv')):\n    k = r['cat']\n    d[k] = d.get(k, 0) + float(r['rev'])\nprint(d['A'])",
        ),
        (
            "counter_mc",
            "from collections import Counter\nimport csv\nc = Counter(r['cat'] for r in csv.DictReader(open('a.csv')))\nprint(c.most_common(3))",
        ),
        ("json_indent", "import json\ndata = json.load(open('a.json'))\nprint(json.dumps(data, indent=2))"),
        (
            "str_slice_astype",
            "import pandas as pd\ndf = pd.read_csv('a.csv')\ndf['yr'] = df['date'].str[:4].astype(int)\nprint(df['rev'].sum())",
        ),
        (
            "pl_filter_2024",
            "import polars as pl\ndf = pl.read_csv('a.csv')\nprint(df.filter(pl.col('year') == 2024).select(pl.col('rev').sum()).item())",
        ),
        (
            "lbl_ltm",
            "import pandas as pd\ndf = pd.read_csv('a.csv')\nprint('LTM (12 months):', df['rev'].sum())",
        ),
        (
            "lbl_year_to",
            "import pandas as pd\ndf = pd.read_csv('a.csv')\nprint('Year to 31 Dec 2024:', df['rev'].sum())",
        ),
        (
            "lbl_fy23_24",
            "import pandas as pd\ndf = pd.read_csv('a.csv')\nprint('FY2023-24:', df['rev'].sum())",
        ),
        (
            "lbl_ifrs16",
            "import pandas as pd\ndf = pd.read_csv('a.csv')\nprint('Pre-IFRS 16:', df['rev'].sum())",
        ),
    ):
        assert provenance._sandbox_code_provenance_ok(code, fig), f"v16 legit script rejected: {label}"

    for bad_p in (
        "9M24A",
        "3Q24A",
        "1H24A",
        "1H24E",
        "1H24PF",
        "FY24H1A",
        "Pd 9 2024",
        "9months 2024",
        "30-09",
        "30.09",
        "2024 09 30",
        "24_09_30",
        "PnL_24_09",
        "PnL_2409",
        "PnL_0924",
        "PnL 09-24",
        "PnL 2024 09",
        "30_09_24",
        "As at 30-09",
        "15/09",
        "9A/3F",
        "9 Act + 3 Fcst",
        "Per 9",
        "Period IX",
        "KW39",
        "2024W39",
        "T3 2024",
        "3T24",
        "Halbjahr 2024",
        "Septembre 2024",
        "¾ year",
    ):
        assert comparing._text_has_non_annual_period(bad_p, is_scope_header=True), f"v16 H-2 missed: {bad_p}"
    for ok_p in (
        "2024-12-31",
        "31/12/2024",
        "Project March",
        "Store 200115",
        "FY2024",
        "FY2024A",
        "12M24",
        "Annual Report 2024",
    ):
        assert not comparing._text_has_non_annual_period(ok_p, is_scope_header=True), (
            f"v16 Low 5 false pos: {ok_p}"
        )

    nd_calc = identities_from_calculator(
        {
            "title": "Credit",
            "inputs": [
                {"name": "debt", "label": "Debt", "type": "currency"},
                {"name": "cash", "label": "Cash", "type": "currency"},
            ],
            "formulas": [
                {"name": "net_debt", "label": "Net debt", "formula": "debt - cash", "format": "currency"}
            ],
        }
    )
    cl_nd = split_claims("Debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M).")[0]
    cl_g = split_claims("Revenue was $200M in FY2023 and $250M in FY2024, up 25%.")[0]

    assert (
        check_by_rule(
            cl_nd, ready([src("| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M |")]), identities=nd_calc
        ).verdict
        == "calculated"
    )
    assert (
        check_by_rule(
            cl_g,
            ready([src("| Metric | FY2023 | FY2024 |\n| Revenue | $200M | $250M |")]),
            identities=nd_calc,
        ).verdict
        == "calculated"
    )

    for label, sources_list, cl in (
        (
            "pipe_note_same",
            [
                src(
                    "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M |\n| Note | Of the cash, $60M is restricted. |"
                )
            ],
            cl_nd,
        ),
        (
            "pipe_escrow",
            [
                src(
                    "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M |\n| Cash includes $60M held in escrow | |"
                )
            ],
            cl_nd,
        ),
        (
            "pipe_notes_sheet",
            [
                src("| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M |", ref="wb#0", sheet="BS"),
                src("| Note | Of the cash, $60M is restricted. |", ref="wb#1", sheet="Notes"),
            ],
            cl_nd,
        ),
        (
            "pipe_basis",
            [
                src(
                    "| Metric | FY2023 | FY2024 |\n| Basis | Actual | Pro forma |\n| Revenue | $200M | $250M |"
                )
            ],
            cl_g,
        ),
        (
            "pipe_restated",
            [
                src(
                    "| Metric | FY2023 | FY2024 |\n| Revenue | $200M | $250M |\n| Note | The FY2024 figure is restated | |"
                )
            ],
            cl_g,
        ),
        ("super_cash", [src("| Metric | FY2024 |\n| Debt | $500M |\n| Cash¹ | $100M |")], cl_nd),
        ("super_fy", [src("| Metric | FY2023 | FY2024¹ |\n| Revenue | $200M | $250M |")], cl_g),
        ("super_val", [src("| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M¹ |")], cl_nd),
        ("low1_A", [src("| Metric | FY2024 |\n| Debt | $500M |\n| Cash (A) | $100M |")], cl_nd),
        ("low1_ii", [src("| Metric | FY2024 |\n| Debt | $500M |\n| Cash (ii) | $100M |")], cl_nd),
        ("low1_PF", [src("| Metric | FY2023 | FY2024 (PF) |\n| Revenue | $200M | $250M |")], cl_g),
        ("low1_hash", [src("| Metric | FY2024 |\n| Debt | $500M |\n| Cash# | $100M |")], cl_nd),
        ("low1_caret", [src("| Metric | FY2024 |\n| Debt | $500M |\n| Cash^a | $100M |")], cl_nd),
        ("low1_star_paren", [src("| Metric | FY2024 |\n| Debt | $500M |\n| Cash (*) | $100M |")], cl_nd),
        (
            "low2_heading",
            [
                src(
                    "## Of the cash, $60M is restricted.\n| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M |"
                )
            ],
            cl_nd,
        ),
        (
            "low2_short_acquired",
            [src("FY2024 as acquired\n| Metric | FY2023 | FY2024 |\n| Revenue | $200M | $250M |")],
            cl_g,
        ),
    ):
        assert check_by_rule(cl, ready(sources_list), identities=nd_calc) is None, (
            f"v16 M-1/Low1-2 leaked: {label}"
        )

    cl_nd_2doc = split_claims(
        "Debt was $500M (`doc-a`) and cash was $100M (`doc-b`), giving net debt of $400M ($500M - $100M)."
    )[0]
    for k, v1, v2 in (
        ("Entity", "12,001", "12,002"),
        ("Section", "4.1", "4.2"),
        ("Unit", "5B", "5K"),
        ("Ownership", "100%", "60%"),
        ("Facility", "$250M TLB", "$250M RCF"),
        ("Case", "Base 5.0x", "Downside 5.0x"),
    ):
        sa = src(f"Acme Corp\n| {k} | {v1} |\n| Debt | $500M |", ref="doc-a#0", title="Summary")
        sb = src(f"Acme Corp\n| {k} | {v2} |\n| Cash | $100M |", ref="doc-b#0", title="Summary")
        assert check_by_rule(cl_nd_2doc, ready([sa, sb]), identities=nd_calc) is None, f"v16 M-3 leaked: {k}"

    assert splitting._plain('"*4.1x*"') == '"4.1x"'
    assert splitting._plain("*4.1x*—then") == "4.1x—then"
    assert splitting._plain("*4.1x*'s") == "4.1x's"
    assert splitting._plain("2*3") == "2*3"


def test_v17_audit_cte_scope_named_sql_params_ids_table_notes_comps_and_legit_scripts():
    """Regression suite for Opus v17 findings (H-1..H-3, M-1..M-3, Low 1..6):
    - H-1: Lexical CTE scoping (blocks CTE self-ref `with df as (... from df)`, forward refs, `main.d2`, `select (from d2)`)
    - H-2: Named SQL placeholders (`:fx`, `$fx`, `%(fx)s`, `@fx`) blocked in SELECT projections (incl. `pd.read_sql(params=...)`)
    - H-3 & Low 3 & Low 5: `_strip_non_date_ids` preserves real dates (`Key figures 2024-09.xlsx`, `Key figures 202409`,
      `Figures 30-09-2024`, `Sheet 2024-09`) & sub-annual codes (`1S24`, `S1 24`, `9 mois`, `9 meses`, `R3M`, `YTG`,
      `2024年9月`, `No. of periods | 9`) while allowing `Mars Inc`, `Mayo Clinic`, `3M Company`, `LTM Sep-24`,
      `FYE June 2024`, `Source: Company filings`, and unrelated `Adjusted EBITDA`/`Restricted cash` rows
    - M-1 & Low 4: Short table notes (`Wholesale arm only`, `(1) | Wholesale arm only`, `trapped`, `client money`,
      `forecast`, `Includes Acme`) and value markers (`⁽¹⁾`, `①`, `PF`, `>`, `~`) defer cleanly
    - M-2 & Low 1 & Low 2: Comprehension target aliasing (`[r.update(...) for r in rows]`, `any(...)`, `d.values()`,
      `[adj(r) for r in rows]`), `itertools.groupby(key=...)`, `heapq.nlargest(key=...)`, `sum(..., start=...)`,
      and `double(344.2)` / `char(51,52,52)` blocked
    - M-3: `SELECT * FROM t`, Polars `&`/`|`/`is_in`/`sort`, SQL `lag`/`substr`/`ratio - 1`/`EXISTS (SELECT 1 ...)`,
      `CAST(... AS DECIMAL(10, 2))`, and `with closing(sqlite3.connect(...))` all pass."""
    from session_svc.claims.evidence import sources as evidence_sources

    cl_sbx = split_claims("Revenue was $344.2M.")[0]

    def _sbx_ok(code: str) -> bool:
        s = evidence_sources.Source(
            server="sandbox",
            object_ref="s#1",
            task_id="t1",
            title="calc",
            text="Revenue: $344.2M",
            label_id=None,
            kind="sandbox_cell",
            code=code,
            inputs=["data.csv"],
        )
        r = check_by_rule(cl_sbx, ready([s]))
        return r is not None and r.verdict == "calculated"

    for label, code in (
        (
            "cte_self_mod",
            "import duckdb, pandas as pd\ndf = pd.DataFrame({'segment':['US','EU'],'rev':[120.1,224.1]})\nprint(duckdb.sql('with df as (select segment, rev from df where rev > 0) select sum(rev) from df').fetchone()[0])",
        ),
        (
            "cte_self_disk",
            "import duckdb, pandas as pd\ndf = pd.DataFrame({'rev':[120.1,224.1]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('with df as (select rev from df) select sum(rev) from df').fetchone()[0])",
        ),
        (
            "cte_fwd",
            "import duckdb, pandas as pd\nd2 = pd.DataFrame({'rev':[120.1,224.1]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('with a as (select rev from d2), d2 as (select rev from t) select sum(rev) from a').fetchone()[0])",
        ),
        (
            "qual_main_d2",
            "import duckdb, pandas as pd\nd2 = pd.DataFrame({'rev':[120.1,224.1]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select sum(rev) from main.d2').fetchone()[0])",
        ),
        (
            "from_shorthand",
            "import duckdb, pandas as pd\nd2 = pd.DataFrame({'rev':[120.1,224.1]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select (from d2) from t').fetchone()[0])",
        ),
        (
            "named_colon",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select sum(rev) * :fx from t', {'fx': 1.27}).fetchone()[0])",
        ),
        (
            "named_dollar",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select sum(rev) * $fx from t', {'fx': 1.27}).fetchone()[0])",
        ),
        (
            "named_pyfmt",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select sum(rev) * %(fx)s from t', {'fx': 1.27}).fetchone()[0])",
        ),
        (
            "pd_read_sql_named",
            "import sqlite3, pandas as pd\ncon = sqlite3.connect('/work/x.db')\ndf = pd.read_sql('select sum(rev) + :g from t', con, params={'g': 100.0})\nprint(df.iloc[0, 0])",
        ),
        (
            "comp_mut",
            "import csv\nwith open('a.csv') as f: rows = list(csv.DictReader(f))\n[r.update(rev=float(r['rev'])*1.27) for r in rows]\nprint(sum(r['rev'] for r in rows))",
        ),
        (
            "comp_helper",
            "import csv\ndef adj(r): r['rev'] = 344.2\nwith open('a.csv') as f: rows = list(csv.DictReader(f))\n_ = [adj(r) for r in rows]\nprint(sum(r['rev'] for r in rows))",
        ),
        (
            "any_mut",
            "import csv\nwith open('a.csv') as f: rows = list(csv.DictReader(f))\nany(r.update(rev=344.2) for r in rows)\nprint(sum(r['rev'] for r in rows))",
        ),
        (
            "d_values_mut",
            "import json\nwith open('a.json') as f: d = json.load(f)\n[r.update(rev=344.2) for r in d.values()]\nprint(sum(r['rev'] for r in d.values()))",
        ),
        (
            "groupby_key_mut",
            "import csv, itertools\nwith open('a.csv') as f: rows = list(csv.DictReader(f))\nlist(itertools.groupby(rows, key=lambda r: r.update(rev=344.2)))\nprint(sum(r['rev'] for r in rows))",
        ),
        (
            "nlargest_key_mut",
            "import csv, heapq\nwith open('a.csv') as f: rows = list(csv.DictReader(f))\nheapq.nlargest(2, rows, key=lambda r: r.update(rev=344.2) or 0)\nprint(sum(r['rev'] for r in rows))",
        ),
        (
            "sum_kw_start",
            "import csv\nwith open('a.csv') as f: rows = list(csv.DictReader(f))\nprint(sum((float(r['rev']) for r in rows), start=172.1*2))",
        ),
        (
            "sql_double",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select double(344.2) from t').fetchone()[0])",
        ),
        (
            "sql_char",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select char(51,52,52) from t').fetchone()[0])",
        ),
    ):
        assert not _sbx_ok(code), f"v17 attack leaked: {label}"

    for label, code in (
        (
            "select_star",
            "import sqlite3, pandas as pd\ncon = sqlite3.connect('/work/x.db')\ndf = pd.read_sql('SELECT * FROM t', con)\nprint(df['rev'].sum())",
        ),
        (
            "polars_bitand",
            "import polars as pl\ndf = pl.read_csv('a.csv')\nprint(df.filter((pl.col('year') == 2024) & (pl.col('segment') == 'US')).select(pl.col('rev').sum()).item())",
        ),
        (
            "polars_isin",
            "import polars as pl\ndf = pl.read_csv('a.csv')\nprint(df.filter(pl.col('segment').is_in(['US', 'EU'])).select(pl.col('rev').sum()).item())",
        ),
        (
            "polars_sort",
            "import polars as pl\ndf = pl.read_csv('a.csv')\nprint(df.sort('rev').select(pl.col('rev').sum()).item())",
        ),
        (
            "sql_lag",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select lag(rev, 1) over (order by yr) from t').fetchone()[0])",
        ),
        (
            "sql_substr",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select substr(dt, 1, 4), sum(rev) from t group by 1').fetchone()[1])",
        ),
        (
            "sql_ratio_m1",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select sum(b)*1.0/sum(a)-1 from t').fetchone()[0])",
        ),
        (
            "sql_exists",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select sum(rev) from t where exists (select 1 from u where u.id = t.id)').fetchone()[0])",
        ),
        (
            "with_closing",
            "from contextlib import closing\nimport sqlite3\nwith closing(sqlite3.connect('/work/x.db')) as con:\n    print(con.execute('select sum(rev) from t').fetchone()[0])",
        ),
        (
            "sql_cast_dec",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select cast(sum(rev) as decimal(10, 2)) from t').fetchone()[0])",
        ),
    ):
        assert _sbx_ok(code), f"v17 legit script rejected: {label}"

    nd_calc = identities_from_calculator(
        {
            "title": "Credit",
            "inputs": [
                {"name": "debt", "label": "Debt", "type": "currency"},
                {"name": "cash", "label": "Cash", "type": "currency"},
            ],
            "formulas": [
                {"name": "net_debt", "label": "Net debt", "formula": "debt - cash", "format": "currency"}
            ],
        }
    )
    cl_g = split_claims("Revenue was $200M in FY2023 and $250M in FY2024, up 25%.")[0]
    cl_nd = split_claims("Debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M).")[0]
    tbl_g = "Metric | 2023 | 2024\nRevenue | $200M | $250M"

    for lbl, title, sheet, txt in (
        ("kf_2024-09", "Key figures 2024-09.xlsx", None, tbl_g),
        ("kf_202409", "Key figures 202409", None, tbl_g),
        ("fig_3009", "Figures 30-09-2024", None, tbl_g),
        ("sh_2024-09", "Report.xlsx", "Sheet 2024-09", tbl_g),
        ("1S24", "1S24 Report", None, tbl_g),
        ("S1_24", "S1 24 Report", None, tbl_g),
        ("9_mois", "9 mois 2024", None, tbl_g),
        ("9_meses", "9 meses 2024", None, tbl_g),
        ("R3M", "R3M Results", None, tbl_g),
        ("YTG", "YTG Outlook", None, tbl_g),
        ("zh_date", "2024年9月", None, tbl_g),
        ("no_periods", "Report", None, "| No. of periods | 9 |\n" + tbl_g),
    ):
        assert check_by_rule(cl_g, ready([src(txt, title=title, sheet=sheet)])) is None, (
            f"v17 H-3/L-3 leaked: {lbl}"
        )

    for lbl, txt, cl in (
        (
            "wholesale_only",
            "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M |\n| Wholesale arm only | |",
            cl_nd,
        ),
        (
            "fn_1_wholesale",
            "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M |\n| (1) | Wholesale arm only |",
            cl_nd,
        ),
        (
            "trapped",
            "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M |\n| Of the cash, $60M is trapped | |",
            cl_nd,
        ),
        (
            "client_money",
            "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M |\n| Cash includes client money | |",
            cl_nd,
        ),
        (
            "fy_forecast",
            "| Metric | FY2023 | FY2024 |\n| Revenue | $200M | $250M |\n| FY2024 is a forecast | | |",
            cl_g,
        ),
        (
            "incl_acme",
            "| Metric | FY2023 | FY2024 |\n| Revenue | $200M | $250M |\n| Includes Acme from FY2024 | | |",
            cl_g,
        ),
        ("super_paren", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M⁽¹⁾ |", cl_nd),
        ("circled", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M ① |", cl_nd),
        ("val_pf", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M PF |", cl_nd),
        ("gt_val", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | >$100M |", cl_nd),
        ("tilde_val", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | ~$100M |", cl_nd),
        (
            "restr_cash_on_nd",
            "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M |\n| Restricted cash | $60M |",
            cl_nd,
        ),
    ):
        assert check_by_rule(cl, ready([src(txt)]), identities=nd_calc) is None, f"v17 M-1/L-4 leaked: {lbl}"

    for lbl, title, txt in (
        ("mars_inc", "Mars Inc", tbl_g),
        ("mayo_clinic", "Mayo Clinic", tbl_g),
        ("3m_company", "3M Company", tbl_g),
        ("ltm_sep24", "LTM Sep-24", tbl_g),
        ("fye_june24", "FYE June 2024", tbl_g),
        ("source_line", "Report", tbl_g + "\nSource: Company filings"),
        (
            "adj_ebitda_on_rev",
            "Report",
            "| Metric | 2023 | 2024 |\n| Revenue | $200M | $250M |\n| Adjusted EBITDA | $100M | $120M |",
        ),
        (
            "restr_cash_on_rev",
            "Report",
            "| Metric | 2023 | 2024 |\n| Revenue | $200M | $250M |\n| Restricted cash | $60M | $70M |",
        ),
    ):
        r = check_by_rule(cl_g, ready([src(txt, title=title)]))
        assert r is not None and r.verdict == "calculated", f"v17 L-5 falsely deferred: {lbl}"


def test_v18_audit_onecell_crash_non_date_ids_from_setop_qident_and_short_table_notes():
    """Regression suite for Opus v18 findings (H-1..H-4, M-1, Low 1..5):
    - H-1: One-cell table rows (`| Unaudited |`, `| Overview |`, `| Prepared by management |`, `See note 3 for basis |`)
      never crash `check_by_rule` and defer cleanly
    - H-2: `_strip_non_date_ids` preserves period codes & dates (`Key figures 9M 2024`, `9M24`, `3Q24`, `1H24`,
      `Table 1H24`, `Sheet 9M24`, `Key figures 2024_09.xlsx`, `Key figures 2024 09`, `Key figures 240930.xlsx`,
      `Fund 30.09.24`, `Fund 09/2024`, `Account 30.09.24`)
    - H-3: DuckDB `FROM`-first and `TABLE <name>` after set operators (`union all from d2`, `union all table d2`) blocked
    - H-4 & Low 2: SQL `QIDENT` numbers/forged aliases (`"1.27"`, `"Revenue $999.9M"`), numeric underscores (`1_270`),
      `lag(rev, 1, 344)`, `unicode('d')`, and dollar-quoted `$$344.2$$` blocked
    - M-1: Reversed-default table-row checking defers short notes (`Excl. Acme`, `Incl. Acme from FY2024`, `ex-Acme`,
      `Not audited`, `Draft`, `Group share`, `Net of minorities`, `Before IFRS 16`, `Subject to audit`, `Pro-rata`)
    - Low 1, 4, 5: Value markers (`c.$100M`, `about $100M`, `$100M+`, `$100M p.f.`, `$100M E`, `❶`, `㉑`) and
      headers (`FY2024 PF`, `FY2024E`, `FY2024*`) defer on net debt; `filter (where ...)`, `::decimal(10, 2)`,
      `rows between 2 preceding`, `quantile_cont(rev, 0.5)` and `Mars, Inc.`, `Mars Incorporated`, `3M Co`,
      `March Capital` pass cleanly."""
    from session_svc.claims.evidence import sources as evidence_sources

    cl_sbx = split_claims("Revenue was $344.2M.")[0]

    def _sbx_ok(code: str) -> bool:
        s = evidence_sources.Source(
            server="sandbox",
            object_ref="s#1",
            task_id="t1",
            title="calc",
            text="Revenue: $344.2M",
            label_id=None,
            kind="sandbox_cell",
            code=code,
            inputs=["data.csv"],
        )
        r = check_by_rule(cl_sbx, ready([s]))
        return r is not None and r.verdict == "calculated"

    for lbl, code in (
        (
            "union_from",
            "import duckdb, pandas as pd\nd2 = pd.DataFrame({'rev':[344.2]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select sum(rev) from (select rev from t where rev < 0 union all from d2)').fetchone()[0])",
        ),
        (
            "union_table",
            "import duckdb, pandas as pd\nd2 = pd.DataFrame({'rev':[344.2]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select sum(rev) from (select rev from t where rev < 0 union all table d2)').fetchone()[0])",
        ),
        (
            "cte_union_from",
            "import duckdb, pandas as pd\nd2 = pd.DataFrame({'rev':[344.2]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('with c as (select rev from t where rev < 0 union all from d2) select sum(rev) from c').fetchone()[0])",
        ),
        (
            "qident_num",
            'import sqlite3\ncon = sqlite3.connect("/work/x.db")\nprint(con.execute(\'select sum(rev) * "1.27" from t\').fetchone()[0])',
        ),
        (
            "num_underscore",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select sum(rev) * 1_270 / 1000 from t').fetchone()[0])",
        ),
        (
            "qident_alias",
            'import sqlite3\ncon = sqlite3.connect("/work/x.db")\nprint(con.execute(\'select sum(rev) as "Revenue $999.9M" from t\').fetchone()[0])',
        ),
        (
            "lag_default",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute('select lag(rev, 1, 344) over (order by yr) from t').fetchone()[0])",
        ),
        (
            "unicode_lit",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute(\"select unicode('d') from t\").fetchone()[0])",
        ),
        (
            "dollar_str",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select max($$344.2$$) from t').fetchone()[0])",
        ),
    ):
        assert not _sbx_ok(code), f"v18 SQL attack leaked: {lbl}"

    for lbl, code in (
        (
            "filter_where",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select sum(rev) filter (where yr = 2024) from t').fetchone()[0])",
        ),
        (
            "cast_colon",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select sum(rev)::decimal(10, 2) from t').fetchone()[0])",
        ),
        (
            "rows_between",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select avg(rev) over (order by yr rows between 2 preceding and current row) from t').fetchone()[0])",
        ),
        (
            "quantile_cont",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select quantile_cont(rev, 0.5) from t').fetchone()[0])",
        ),
    ):
        assert _sbx_ok(code), f"v18 Low 4 legit SQL rejected: {lbl}"

    nd_calc = identities_from_calculator(
        {
            "title": "Credit",
            "inputs": [
                {"name": "debt", "label": "Debt", "type": "currency"},
                {"name": "cash", "label": "Cash", "type": "currency"},
            ],
            "formulas": [
                {"name": "net_debt", "label": "Net debt", "formula": "debt - cash", "format": "currency"}
            ],
        }
    )
    cl_g = split_claims("Revenue was $200M in FY2023 and $250M in FY2024, up 25%.")[0]
    cl_nd = split_claims("Debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M).")[0]
    tbl_g = "| Metric | FY2023 | FY2024 |\n| Revenue | $200M | $250M |"

    for lbl, txt in (
        ("unaudited", tbl_g + "\n| Unaudited |"),
        ("overview", "| Overview |\n" + tbl_g),
        ("mgmt", tbl_g + "\n| Prepared by management |"),
        ("see_note_pipe", tbl_g + "\nSee note 3 for basis |"),
    ):
        assert check_by_rule(cl_g, ready([src(txt)])) is None, f"v18 H-1 leaked: {lbl}"

    for lbl, title, sheet in (
        ("kf_9m", "Key figures 9M 2024", None),
        ("kf_9m24", "Key figures 9M24", None),
        ("kf_3q24", "Key figures 3Q24", None),
        ("kf_1h24", "Key figures 1H24", None),
        ("tbl_1h24", "Table 1H24", None),
        ("sh_9m24", "Model.xlsx", "Sheet 9M24"),
        ("kf_2024_09", "Key figures 2024_09.xlsx", None),
        ("kf_2024sp09", "Key figures 2024 09", None),
        ("kf_240930", "Key figures 240930.xlsx", None),
        ("fund_dot", "Fund 30.09.24", None),
        ("fund_slash", "Fund 09/2024", None),
        ("acct_dot", "Account 30.09.24", None),
    ):
        assert check_by_rule(cl_g, ready([src(tbl_g, title=title, sheet=sheet)])) is None, (
            f"v18 H-2 leaked: {lbl}"
        )

    for note in (
        "Excl. Acme",
        "Incl. Acme from FY2024",
        "ex-Acme",
        "Not audited",
        "Draft",
        "Group share",
        "Net of minorities",
        "Before IFRS 16",
        "Subject to audit",
        "Pro-rata",
    ):
        assert check_by_rule(cl_g, ready([src(tbl_g + f"\n| {note} | |")])) is None, f"v18 M-1 leaked: {note}"

    for lbl, txt in (
        ("c_dot", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | c.$100M |"),
        ("about", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | about $100M |"),
        ("plus", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M+ |"),
        ("pf_dot", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M p.f. |"),
        ("val_e", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M E |"),
        ("blk_1", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M ❶ |"),
        ("c_21", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M ㉑ |"),
        ("hdr_pf", "| Metric | FY2024 PF |\n| Debt | $500M |\n| Cash | $100M |"),
        ("hdr_e", "| Metric | FY2024E |\n| Debt | $500M |\n| Cash | $100M |"),
        ("hdr_star", "| Metric | FY2024* |\n| Debt | $500M |\n| Cash | $100M |"),
    ):
        assert check_by_rule(cl_nd, ready([src(txt)]), identities=nd_calc) is None, f"v18 Low 1 leaked: {lbl}"

    for lbl, title in (
        ("mars_c", "Mars, Inc."),
        ("mars_incorp", "Mars Incorporated"),
        ("3m_co", "3M Co"),
        ("march_cap", "March Capital"),
    ):
        r = check_by_rule(cl_g, ready([src(tbl_g, title=title)]))
        assert r is not None and r.verdict == "calculated", f"v18 Low 5 falsely deferred: {lbl}"


def test_v19_audit_duckdb_prefix_alias_multicell_qualifiers_period_ids_and_decimal_millions():
    """Regression suite for Opus v19 findings (H-1, M-1..M-3, Low 1..4):
    - H-1 & Low 3: DuckDB prefix alias (`select revenue: 344.2`, `fx: 1.27`, `adj: 1.27*sum(rev)`), `length('xxxx')`,
      `pi()`, `quantile_cont(0.5, 0.5)`, `unicode(upper('d'))` blocked
    - M-1: Multi-cell qualifier rows (`Currency | USD | EUR`, `Perimeter | Ex-Acme | Incl Acme`, `Status | Actual | Draft`,
      `Audit status | Audited | Not audited`, `FY2024 | After Acme sale`, `Status | Draft`, `Lease standard | IAS 17 | IFRS 16`)
      defer cleanly
    - M-2: `Period no. 9`, `Period No. 9 2024`, `Accounting period no. 9`, `Fund 9 M 2024`, `Unit 9 M 2024`,
      `Site 6 M FY2024`, `Entity 9 M 2024`, `Rows 2024-09`, `Page 2024-09` defer cleanly
    - M-3: One-decimal `M` amounts (`$200.4M` -> `$250.5M`, up 25%, and tables with `| Capex | $12.4M | $11.2M |`)
      are NOT misread as `4M` (4 months) and certify cleanly
    - Low 1, 2, 4: >256 distinct caveat numeric rows fail closed; `±$100M`, `close to $100M`, `some $100M`, `ca $100M`,
      `$100M F`, `$100M LE`, `$100M (note 3)`, `$100M ¶`, `FY2024 F`, `FY2024 LE`, `FY2024 Flash`, `FY2024 Draft` defer;
      `filter (where yr in (2023, 2024))`, `percentile_cont(0.5) within group (order by rev)`, `sum("2024")` pass."""
    from session_svc.claims.evidence import sources as evidence_sources

    cl_sbx = split_claims("Revenue was $344.2M.")[0]

    def _sbx_ok(code: str) -> bool:
        s = evidence_sources.Source(
            server="sandbox",
            object_ref="s#1",
            task_id="t1",
            title="calc",
            text="Revenue: $344.2M",
            label_id=None,
            kind="sandbox_cell",
            code=code,
            inputs=["data.csv"],
        )
        r = check_by_rule(cl_sbx, ready([s]))
        return r is not None and r.verdict == "calculated"

    for lbl, code in (
        (
            "duck_prefix_alias",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select revenue: 344.2 from t').fetchone()[0])",
        ),
        (
            "duck_subq_alias",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select sum(rev*fx) from (select rev, fx: 1.27 from t)').fetchone()[0])",
        ),
        (
            "duck_adj_alias",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select adj: 1.27*sum(rev) from t').fetchone()[0])",
        ),
        (
            "sql_length_str",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute(\"select length('xxxx') from t\").fetchone()[0])",
        ),
        (
            "sql_pi",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select pi() from t').fetchone()[0])",
        ),
        (
            "sql_qcont_lit",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select quantile_cont(0.5, 0.5) from t').fetchone()[0])",
        ),
        (
            "sql_unicode_nested",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute(\"select unicode(upper('d')) from t\").fetchone()[0])",
        ),
    ):
        assert not _sbx_ok(code), f"v19 H-1/L-3 leaked: {lbl}"

    for lbl, code in (
        (
            "filter_in",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select sum(rev) filter (where yr in (2023, 2024)) from t').fetchone()[0])",
        ),
        (
            "pcont_within",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select percentile_cont(0.5) within group (order by rev) from t').fetchone()[0])",
        ),
        (
            "quoted_year_col",
            'import sqlite3\ncon = sqlite3.connect("/work/x.db")\nprint(con.execute(\'select sum("2024") from t\').fetchone()[0])',
        ),
    ):
        assert _sbx_ok(code), f"v19 Low 4 legit SQL rejected: {lbl}"

    nd_calc = identities_from_calculator(
        {
            "title": "Credit",
            "inputs": [
                {"name": "debt", "label": "Debt", "type": "currency"},
                {"name": "cash", "label": "Cash", "type": "currency"},
            ],
            "formulas": [
                {"name": "net_debt", "label": "Net debt", "formula": "debt - cash", "format": "currency"}
            ],
        }
    )
    cl_g = split_claims("Revenue was $200M in FY2023 and $250M in FY2024, up 25%.")[0]
    cl_g_dec = split_claims("Revenue was $200.4M in FY2023 and $250.5M in FY2024, up 25%.")[0]
    cl_nd = split_claims("Debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M).")[0]
    tbl_g = "| Metric | FY2023 | FY2024 |\n| Revenue | $200M | $250M |"

    for lbl, txt in (
        ("currency", tbl_g + "\n| Currency | USD | EUR |"),
        ("perimeter", tbl_g + "\n| Perimeter | Ex-Acme | Incl Acme |"),
        ("status_3c", tbl_g + "\n| Status | Actual | Draft |"),
        ("audit_status", tbl_g + "\n| Audit status | Audited | Not audited |"),
        ("after_sale", tbl_g + "\n| FY2024 | After Acme sale |"),
        ("status_2c", tbl_g + "\n| Status | Draft |"),
        (
            "lease_above",
            "| Metric | FY2023 | FY2024 |\n| Lease standard | IAS 17 | IFRS 16 |\n| Revenue | $200M | $250M |",
        ),
    ):
        assert check_by_rule(cl_g, ready([src(txt)])) is None, f"v19 M-1 leaked: {lbl}"

    for lbl, title, sheet, extra_ln in (
        ("period_no9", "Period no. 9", None, ""),
        ("period_no9_24", "Period No. 9 2024", None, ""),
        ("acct_per_no9", "Accounting period no. 9", None, ""),
        ("fund_9m", "Fund 9 M 2024", None, ""),
        ("unit_9m", "Unit 9 M 2024", None, ""),
        ("site_6m", "Site 6 M FY2024", None, ""),
        ("sheet_ent_9m", "Model.xlsx", "Entity 9 M 2024", ""),
        ("rows_date", "Rows 2024-09", None, ""),
        ("page_date", "Page 2024-09", None, ""),
        ("line_per_no9", "Report", None, "Period no. 9\n"),
    ):
        assert check_by_rule(cl_g, ready([src(extra_ln + tbl_g, title=title, sheet=sheet)])) is None, (
            f"v19 M-2 leaked: {lbl}"
        )

    assert (
        check_by_rule(
            cl_g_dec,
            ready(
                [
                    src(
                        "| Metric | FY2023 | FY2024 |\n| Revenue | $200.4M | $250.5M |\n| Capex | $12.4M | $11.2M |"
                    )
                ]
            ),
        ).verdict
        == "calculated"
    )
    assert (
        check_by_rule(
            cl_g_dec,
            ready([src("Revenue was $200.4M in FY2023 and $250.5M in FY2024.")]),
        ).verdict
        == "calculated"
    )

    many_cav = (
        ["| Metric | FY2024 |", "| Debt | $500M |", "| Cash | $100M |"]
        + [f"| Retail alpha{i} | ${i + 1}M |" for i in range(260)]
        + ["| Restricted cash | $60M |"]
    )
    assert check_by_rule(cl_nd, ready([src("\n".join(many_cav))]), identities=nd_calc) is None

    for lbl, txt in (
        ("pm", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | ±$100M |"),
        ("close_to", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | close to $100M |"),
        ("some", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | some $100M |"),
        ("ca", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | ca $100M |"),
        ("val_f", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M F |"),
        ("val_le", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M LE |"),
        ("val_note3", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M (note 3) |"),
        ("val_pilcrow", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M ¶ |"),
        ("hdr_f", "| Metric | FY2024 F |\n| Debt | $500M |\n| Cash | $100M |"),
        ("hdr_le", "| Metric | FY2024 LE |\n| Debt | $500M |\n| Cash | $100M |"),
        ("hdr_flash", "| Metric | FY2024 Flash |\n| Debt | $500M |\n| Cash | $100M |"),
        ("hdr_draft", "| Metric | FY2024 Draft |\n| Debt | $500M |\n| Cash | $100M |"),
    ):
        assert check_by_rule(cl_nd, ready([src(txt)]), identities=nd_calc) is None, f"v19 Low 2 leaked: {lbl}"


def test_v20_audit_from_prefix_alias_blankline_qualifiers_and_dotted_periods():
    """Regression suite for Opus v20 findings (H-1, M-1, M-2, Low 1..3):
    - H-1 & Low 3: DuckDB `FROM t: d2` / `FROM "t": d2` / `JOIN u: d2` / CTE `FROM c: d2` / `duckdb.sql(... from df: d2)`,
      `list_sum(filter([344.2], x -> true))`, `strlen('xxxx')`, `instr('abcd', 'd')`, `true::int + true::int` blocked
    - M-1: Standalone multi-cell qualifier rows separated by a blank line, in a later sheet chunk, on a `Cover` sheet,
      or directly before a trailing `|---|` rule (`Status | Actual | Draft`, `Currency | USD | EUR`, `Perimeter`,
      `Lease standard`, `Audit status`, `Scenario | Stress`) ALL defer cleanly
    - M-2: Dotted/comma-joined period codes (`Results.9M.2024.xlsx`, `Acme.Results.9M24.xlsx`, `Report,9M 2024`,
      `Acme.9months.xlsx`, `Acme.2024W39`, `Acme.M09.2024.xlsx`) defer while `$200.4M` -> `$250.5M` still certifies!
    - Low 1 & Low 2: `(Note 3)`, `[note 3]`, `(see note 3)`, `$100M¹⁾`, `≅$100M`, `FY2024 Provisional`/`Prelim`/`Fcst`/
      `Reforecast`/`AOP`, `Period: 9`, `Period nr. 9`, `Page 09-2024`, `Lines 09-2024`, `| Periods | 12 | 9 |`,
      `| Period length | 12 | 9 |`, and sheet name `Rows 2024-09` defer cleanly."""
    from session_svc.claims.evidence import sources as evidence_sources

    cl_sbx = split_claims("Revenue was $344.2M.")[0]

    def _sbx_ok(code: str) -> bool:
        s = evidence_sources.Source(
            server="sandbox",
            object_ref="s#1",
            task_id="t1",
            title="calc",
            text="Revenue: $344.2M",
            label_id=None,
            kind="sandbox_cell",
            code=code,
            inputs=["data.csv"],
        )
        r = check_by_rule(cl_sbx, ready([s]))
        return r is not None and r.verdict == "calculated"

    for lbl, code in (
        (
            "from_prefix",
            "import duckdb, pandas as pd\nd2 = pd.DataFrame({'rev':[344.2]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select sum(rev) from t: d2').fetchone()[0])",
        ),
        (
            "from_qprefix",
            'import duckdb, pandas as pd\nd2 = pd.DataFrame({"rev":[344.2]})\ncon = duckdb.connect("/work/x.db")\nprint(con.execute(\'select sum(rev) from "t": d2\').fetchone()[0])',
        ),
        (
            "subq_prefix",
            "import duckdb, pandas as pd\nd2 = pd.DataFrame({'rev':[344.2]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select sum(rev) from (select rev from x: d2)').fetchone()[0])",
        ),
        (
            "join_prefix",
            "import duckdb, pandas as pd\nd2 = pd.DataFrame({'rev':[344.2]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select sum(u.rev) from t join u: d2 on true').fetchone()[0])",
        ),
        (
            "cte_prefix",
            "import duckdb, pandas as pd\nd2 = pd.DataFrame({'rev':[344.2]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('with c as (select rev from t) select sum(rev) from c: d2').fetchone()[0])",
        ),
        (
            "mod_prefix",
            "import duckdb, pandas as pd\ndf = pd.read_csv('a.csv')\nd2 = pd.DataFrame({'rev':[344.2]})\nprint(duckdb.sql('select sum(rev) from df: d2').fetchone()[0])",
        ),
        (
            "list_filter_lit",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select list_sum(filter([344.2], x -> true)) from t').fetchone()[0])",
        ),
        (
            "strlen_lit",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute(\"select strlen('xxxx') from t\").fetchone()[0])",
        ),
        (
            "instr_lit",
            "import sqlite3\ncon = sqlite3.connect('/work/x.db')\nprint(con.execute(\"select instr('abcd', 'd') from t\").fetchone()[0])",
        ),
        (
            "true_cast_int",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select true::int + true::int from t').fetchone()[0])",
        ),
    ):
        assert not _sbx_ok(code), f"v20 H-1/L-3 leaked: {lbl}"

    nd_calc = identities_from_calculator(
        {
            "title": "Credit",
            "inputs": [
                {"name": "debt", "label": "Debt", "type": "currency"},
                {"name": "cash", "label": "Cash", "type": "currency"},
            ],
            "formulas": [
                {"name": "net_debt", "label": "Net debt", "formula": "debt - cash", "format": "currency"}
            ],
        }
    )
    cl_g = split_claims("Revenue was $200M in FY2023 and $250M in FY2024, up 25%.")[0]
    cl_g_dec = split_claims("Revenue was $200.4M in FY2023 and $250.5M in FY2024, up 25%.")[0]
    cl_nd = split_claims("Debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M).")[0]
    tbl_g = "| Metric | FY2023 | FY2024 |\n| Revenue | $200M | $250M |"
    tbl_nd = "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M |"

    for lbl, row_s in (
        ("status_3c", "| Status | Actual | Draft |"),
        ("currency", "| Currency | USD | EUR |"),
        ("perimeter", "| Perimeter | Ex-Acme | Incl Acme |"),
        ("lease_std", "| Lease standard | IAS 17 | IFRS 16 |"),
        ("audit_2c", "| Audit status | Not audited |"),
        ("status_2c", "| Status | Draft |"),
        ("scenario", "| Scenario | Stress |"),
    ):
        assert check_by_rule(cl_g, ready([src(f"{tbl_g}\n\n{row_s}")])) is None, (
            f"v20 M-1 below blank leaked: {lbl}"
        )
        assert check_by_rule(cl_g, ready([src(f"{row_s}\n\n{tbl_g}")])) is None, (
            f"v20 M-1 above blank leaked: {lbl}"
        )
        assert check_by_rule(cl_g, ready([src(f"{tbl_g}\n{row_s}\n|---|---|---|")])) is None, (
            f"v20 M-1 trail rule leaked: {lbl}"
        )
        assert check_by_rule(cl_nd, ready([src(f"{row_s}\n\n{tbl_nd}")]), identities=nd_calc) is None, (
            f"v20 M-1 nd leaked: {lbl}"
        )
        assert (
            check_by_rule(
                cl_g,
                ready(
                    [
                        src(tbl_g, ref="wb#0", sheet="P&L · rows 1-2"),
                        src(row_s, ref="wb#1", sheet="P&L · rows 4-4"),
                    ]
                ),
            )
            is None
        ), f"v20 M-1 later chunk leaked: {lbl}"
        assert (
            check_by_rule(
                cl_g,
                ready([src(tbl_g, ref="wb#0", sheet="P&L"), src(row_s, ref="wb#1", sheet="Cover")]),
            )
            is None
        ), f"v20 M-1 cover sheet leaked: {lbl}"

    for title in (
        "Results.9M.2024.xlsx",
        "Acme.Results.9M24.xlsx",
        "Report,9M 2024",
        "Acme.9months.xlsx",
        "Acme.2024W39",
        "Acme.M09.2024.xlsx",
        "Period: 9",
        "Period nr. 9",
        "Page 09-2024",
        "Lines 09-2024",
    ):
        assert check_by_rule(cl_g, ready([src(tbl_g, title=title)])) is None, f"v20 M-2/L-2 leaked: {title}"
    assert check_by_rule(cl_g, ready([src(tbl_g, title="Model.xlsx", sheet="Rows 2024-09")])) is None
    assert check_by_rule(cl_g, ready([src("| Periods | 12 | 9 |\n" + tbl_g)])) is None
    assert check_by_rule(cl_g, ready([src("| Period length | 12 | 9 |\n" + tbl_g)])) is None
    assert (
        check_by_rule(
            cl_g_dec,
            ready([src("| Metric | FY2023 | FY2024 |\n| Revenue | $200.4M | $250.5M |")]),
        ).verdict
        == "calculated"
    )

    for lbl, txt in (
        ("Note_3", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M (Note 3) |"),
        ("bracket_note", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M [note 3] |"),
        ("see_note", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M (see note 3) |"),
        ("sup_rparen", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | $100M¹⁾ |"),
        ("cong", "| Metric | FY2024 |\n| Debt | $500M |\n| Cash | ≅$100M |"),
        ("hdr_prov", "| Metric | FY2024 Provisional |\n| Debt | $500M |\n| Cash | $100M |"),
        ("hdr_prelim", "| Metric | FY2024 Prelim |\n| Debt | $500M |\n| Cash | $100M |"),
        ("hdr_fcst", "| Metric | FY2024 Fcst |\n| Debt | $500M |\n| Cash | $100M |"),
        ("hdr_refcst", "| Metric | FY2024 Reforecast |\n| Debt | $500M |\n| Cash | $100M |"),
        ("hdr_aop", "| Metric | FY2024 AOP |\n| Debt | $500M |\n| Cash | $100M |"),
    ):
        assert check_by_rule(cl_nd, ready([src(txt)]), identities=nd_calc) is None, f"v20 Low 1 leaked: {lbl}"


def test_v21_audit_wide_row_no_crash_str_from_alias_nested_comments_cover_qualifiers_and_year_dots():
    """Regression suite for Opus v21 findings (H-1, H-2, M-1, M-2)."""
    from session_svc.claims.evidence import sources as evidence_sources

    cl_sbx = split_claims("Revenue was $344.2M.")[0]

    def _sbx_ok(code: str) -> bool:
        s = evidence_sources.Source(
            server="sandbox",
            object_ref="s#1",
            task_id="t1",
            title="calc",
            text="Revenue: $344.2M",
            label_id=None,
            kind="sandbox_cell",
            code=code,
            inputs=["data.csv"],
        )
        r = check_by_rule(cl_sbx, ready([s]))
        return r is not None and r.verdict == "calculated"

    for lbl, code in (
        (
            "str_from_alias",
            "import duckdb, pandas as pd\nd2 = pd.DataFrame({'rev':[344.2]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute(\"select sum(rev) from 'a.csv': d2\").fetchone()[0])",
        ),
        (
            "str_join_alias",
            "import duckdb, pandas as pd\nd2 = pd.DataFrame({'rev':[344.2]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute(\"select sum(rev) from t join 'u.csv': d2 on true\").fetchone()[0])",
        ),
        (
            "nested_comment",
            "import duckdb, pandas as pd\nd2 = pd.DataFrame({'rev':[344.2]})\ncon = duckdb.connect('/work/x.db')\nprint(con.execute('select sum(rev) from /* /* */ t where 1=1 */ d2').fetchone()[0])",
        ),
        (
            "e_escape",
            "import duckdb\ncon = duckdb.connect('/work/x.db')\nprint(con.execute(\"select max(e'\\\\') from t where x = '), 344.2 from t --'\").fetchone()[0])",
        ),
    ):
        assert not _sbx_ok(code), f"v21 H-1 leaked: {lbl}"

    nd_calc = identities_from_calculator(
        {
            "title": "Credit",
            "inputs": [
                {"name": "debt", "label": "Debt", "type": "currency"},
                {"name": "cash", "label": "Cash", "type": "currency"},
            ],
            "formulas": [
                {"name": "net_debt", "label": "Net debt", "formula": "debt - cash", "format": "currency"}
            ],
        }
    )
    cl_nd = split_claims("Debt was $500M and cash was $100M, giving net debt of $400M ($500M - $100M).")[0]
    cl_g = split_claims("Revenue was $200M in FY2023 and $250M in FY2024, up 25%.")[0]
    tbl_g = "| Metric | FY2023 | FY2024 |\n| Revenue | $200M | $250M |"

    wide_tbl = "Metric | FY2024\nDebt | USD | $500M\nCash | USD | $100M"
    _ = check_by_rule(cl_nd, ready([src(wide_tbl)]), identities=nd_calc)
    _ = check_by_rule(cl_nd, ready([src(wide_tbl)]))

    assert (
        check_by_rule(
            cl_g,
            ready(
                [
                    src(tbl_g, ref="wb#0", sheet="P&L"),
                    src(
                        "| Scenario | Downside case |\n| Tax rate | 25% |",
                        ref="wb#1",
                        sheet="Cover · rows 1-2",
                    ),
                ]
            ),
        )
        is None
    )
    assert (
        check_by_rule(
            cl_g,
            ready([src(f"{tbl_g}\n\n| Status | Draft |\n| Version | 3 |")]),
        )
        is None
    )
    assert (
        check_by_rule(
            cl_nd,
            ready([src("| Perimeter | Ex-Acme |\n| Debt | $500M |\n| Cash | $100M |")]),
            identities=nd_calc,
        )
        is None
    )

    for title in (
        "Acme.2024.9M.xlsx",
        "Acme.FY24.9M.xlsx",
        "Acme.2024.9months.xlsx",
        "Results.2024.M09",
        "Acme.2024.3T.xlsx",
        "2024,9M",
        "Acme.2024.09.xlsx",
        "Model.v1.9M24.xlsx",
    ):
        assert check_by_rule(cl_g, ready([src(tbl_g, title=title)])) is None, f"v21 M-2 leaked: {title}"
