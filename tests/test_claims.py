"""Splitting an answer into claims, checking them by rule, and re-checking what an agent proposes. No database."""

from __future__ import annotations

import time
from decimal import Decimal

import pytest
from conclave_contracts import EvidenceRef
from session_svc.arithmetic import BadFormula, evaluate
from session_svc.claims import check_by_rule, ready, recheck, split_claims
from session_svc.evidence import Source

REVIEW = """Northwind Logistics completed the Q3 acquisition, taking net leverage to 4.1x. Management targets 3.5x by the end of 2027.
Covenant headroom is 18% on the senior leverage test. EBITDA was $344 million in Q4 2026, up 9.4%.
The committee approved a 50m revolver increase, subject to leverage staying below 4.5x."""


def src(text=REVIEW, server="docs", ref="doc-review#0", doc=None, title="Review", **kw):
    return Source(server=server, object_ref=ref, task_id="t_1", title=title, text=text, label_id=1, doc=doc or f"{server}:{ref.split('#')[0]}", **kw)


def verdicts(answer: str, *sources: Source):
    known = ready(sources or (src(),))
    ids = {s.source.doc.split(":", 1)[1] for s in known}
    return [(c, check_by_rule(c, known)) for c in split_claims(answer, ids)]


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
    assert claims[3].context == "Revenue · Q4 2026 ($M)" and claims[3].figures[0].value == Decimal(344_000_000)
    assert claims[4].figures[0].kind == "percent"
    assert split_claims("Happy to help. Which company do you mean?") == []


def test_table_first_column_claims_are_not_skipped():
    texts = [c.text for c in split_claims("| Metric Value | Description |\n|---|---|\n| $999M | FY2026 EBITDA |\n| 2035 | Revolver maturity |\n")]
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
        (src("Guidance for FY26 EBITDA is $340–350M, with leverage of 3.0 to 3.5x."), ("FY26 EBITDA guidance is $340M to $350M.", "Target leverage is 3.0x.")),
        (src("Q4 results ($M) | Revenue | 344 | Adj. EBITDA | 57.4 | Margin (%) | 16.7"), ("Revenue was $344M.", "Margin was 16.7%.")),
        (src("Northwind debt is $344M and cash is $12M."), ("Northwind debt is $344M.", "Northwind cash is $12M.")),
    ]
    for source, answers in cases:
        for ans in answers:
            assert verdict(ans, source).verdict == "supported"


def test_swapped_metrics_negations_and_unrelated_dates_defer_to_checker():
    for ans, text in (
        ("Northwind cash is $344M.", "Northwind debt is $344M and cash is $12M."),
        ("Northwind is in compliance with its 4.5x leverage covenant.", "Northwind is not in compliance with its 4.5x leverage covenant."),
        ("The senior revolver matures in 2028.", "The Los Angeles Olympics take place in 2028."),
        ("Northwind debt is $344M.", "Northwind debt was $344M ($12M cash)."),
        ("Revenue was 344.", "Revenue was $344M."),
    ):
        assert verdict(ans, src(text)) is None


@pytest.mark.parametrize(
    "answer",
    [
        "Net leverage is 4.2x.",
        "Revenue was $344M.",  # that is the EBITDA figure
        "EBITDA fell 9.4%.",  # it rose
        "Leverage must stay above 4.5x.",  # below
        "Management targets 3.5x by 2028.",
        "| Item | Q3 2026 ($M) |\n|---|---|\n| EBITDA | 344 |",  # another quarter
        'The committee said "leverage is of no concern at all".',
        "Management is confident [doc-review].",  # only an agent can judge words without figures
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
    worked = src(said_txt, server="sandbox", ref="cell-1", code="print('Leverage is', debt / ebitda)", inputs=["art_2"])
    assert verdict("Leverage is 4.1x.", worked).verdict == "calculated"
    # Constant-folded or literal-built sandbox expressions must not pass as calculated.
    for fake_code in (
        'print(f"Revenue is ${500+499}M")',
        'x = 500\ny = 499\nprint(f"Revenue is ${x + y}M")',
        'print("Revenue is $" + str(int("9" * 3)) + "M")',
    ):
        assert verdict("Revenue is $999M.", src("Revenue is $999M", server="sandbox", ref="cell-1", code=fake_code, inputs=["doc-1"])) is None
    real = src("Revenue is $999M", server="sandbox", ref="cell-2", code="df = load('doc-1')\nprint(f'Revenue is ${df[\"rev\"].sum():.0f}M')", inputs=["doc-1"])
    assert verdict("Revenue is $999M.", real).verdict == "calculated"


def test_a1_check_by_rule_does_not_reparse_tables_per_hit_and_respects_deadline():
    # 300 claims x 60 sources x 14 KB (tables + prose) took minutes before the fix; the limit leaves room for a slow CI machine.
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
    assert check_by_rule(claims[0], known, deadline=time.monotonic() - 1.0) is None  # expired deadline defers immediately


def test_a2_split_claims_is_linear_on_many_bare_numbers():
    # 75 KB of bare numbers (25,000 figures in one sentence) — quadratic prefix scan took > 40 s before fix.
    text = "Numbers: " + " ".join(str(10 + (i % 89)) for i in range(25_000)) + "."
    t0 = time.perf_counter()
    cs = split_claims(text)
    elapsed = time.perf_counter() - t0
    assert elapsed < 6.0, f"split_claims quadratic on many numbers: {elapsed:.2f}s"
    assert len(cs) == 1 and len(cs[0].figures) == 25_000
    assert split_claims("See Section 42, Note 15, Page 99, Exhibit 12, 10-K and 5y.") == []


# ---------------------------------------------------------------- what the agent proposes


def locate(server, object_ref, page, quote):
    return EvidenceRef(server=server, object_ref=object_ref, task_id="t_2", quote=quote) if quote in REVIEW else None


def any_loc(server, ref, page, quote):
    return EvidenceRef(server="docs", object_ref="doc-1#0", task_id="t1", quote=quote)


def said(verdict_val, quotes=(), calculations=(), reason="", ref="doc-review"):
    return {
        "n": 1, "verdict": verdict_val, "reason": reason, "calculations": list(calculations),
        "sources": [{"server": "docs", "object_ref": ref, "quote": q} for q in quotes],
    }  # fmt: skip


def calc(expression, *, ref="doc-review", key="expression", **inputs):
    return {
        key: expression,
        "inputs": [
            {"name": k, "value": v, "server": "docs", "object_ref": ref, "quote": q} for k, (v, q) in inputs.items()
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
    assert recheck(c, said("supported", ["leverage is 4.1x and headroom 18%"]), locate).verdict == "unsupported"
    assert recheck(c, said("supported"), locate).verdict == "unsupported"
    wrong = recheck(c, said("not_supported", [lev], reason="The source gives no headroom."), locate)
    assert (wrong.verdict, wrong.note, len(wrong.evidence)) == ("unsupported", "The source gives no headroom.", 1)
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
    off = recheck(claim("Leverage has to fall by 20%."), said("calculated", calculations=[calc("(a - b) / a", a=lev, b=target)]), locate)
    assert off.verdict == "unsupported" and "0.1463" in off.note
    assert recheck(c, said("calculated", calculations=[calc("(a - b) / a", a=lev, b=("3.0x", "Management targets 3.0x"))]), locate).verdict == "unsupported"
    assert recheck(c, said("calculated", calculations=[calc("(a - b) / a", a=("4.8x", lev[1]), b=target)]), locate).verdict == "unsupported"


def test_arithmetic_recheck_rejects_percent_100x_inflation_and_double_scaling():
    inflated = recheck(
        split_claims("The default rate is 50%.")[0],
        said("calculated", calculations=[calc("a", ref="doc-1#0", a=("0.5%", "Default rate is 0.5%."))]),
        any_loc,
    )
    assert inflated.verdict not in ("supported", "calculated")
    doubled = recheck(
        split_claims("Growth was 750%.")[0],
        said("calculated", calculations=[calc("(a - b) / b * 100", ref="doc-1#0", a=("$344M", "Revenue was $344M."), b=("$320M", "Prior was $320M."))]),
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
        "__import__('os').system('true')", "a.real", "a if b else 1", "open('x')", "a[0]", "lambda: a", "1 + 1", "a * 0 + 344",
        "a / a * 100", "a - a + 100", "(a * 100) / a", "a - (+a) + 100", "(a + 1) - a", "a / (a + a)",
        "c + 1", "a / (b - b)", "a ** 9999", "a +", "'a' * 3", "a" + " + a" * 80, "a < b",
        "b * 100 / 100 * 1000 / 1000", "sum(*a)",
    ):  # fmt: skip
        with pytest.raises(BadFormula):
            evaluate(bad, x)


def test_finding_12_and_w8_formulas_close_constant_injection_while_keeping_ordinary_work():
    """Finding 12 + W-8: bare numbers may only scale units, count periods, or be 1 in a growth/compounding rate.
    A floor or cap taken from a source (max(sofr, floor)) works even when binding; a made-up constant doesn't."""
    # Realistic ordinary financial formulas MUST pass (including W-8 binding floor/cap taken from a source).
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

    # Whole-family constant injection, near-cancellation, and made-up floors MUST be rejected.
    vals = {"a": Decimal(50_000_000), "b": Decimal(50), "sofr": Decimal("0.5"), "floor": Decimal("1.0")}
    for bad in (
        "100 * 1000000 + a / 1000000000", "(100 + a / 1000000) * 1000000", "a / 1000000000 + 1000000",
        "a + 100", "100 - a", "sum(a, 100)", "avg(a, 100)", "max(100 * 1000000, a)",
        "max(sofr, 1.0)", "min(a, 1)", "max((a * 100) / a, floor)",
        "(1 + a / 1000000000) * 1000000", "(1 + a / 1000000000) ** 4",
        "100 * (a / (a + b / 1000000))", "(a / (a + b / 1000000)) * 1000000",
        "b * (a / a)", "a + (b - b)", "100 ** (a / a)", "(a ** (1 / 365)) * 1000000",
    ):  # fmt: skip
        with pytest.raises(BadFormula, match=r".+"):
            evaluate(bad, vals)

    # Recheck end-to-end against PoC 12's perturbation formula.
    spoofed = recheck(
        split_claims("Adjusted revenue was $100M.")[0],
        said("calculated", calculations=[calc("100 * 1000000 + a / 1000000000", ref="doc-1#0", a=("$50M", "Revolver size is $50M."))]),
        any_loc,
    )
    assert spoofed.verdict not in ("supported", "calculated")


def test_finding_12_sandbox_dataflow_blocks_fabricated_prints_and_keeps_table_scripts():
    """Finding 12: sandbox 'calculated' requires a visible data-flow path from loaded data to every printed figure."""
    claim_rev = out_rev = "Adjusted revenue was $999M."
    pd_load = 'import pandas as pd\ndf = pd.read_csv("real.csv")\n'

    # Adversarial sandbox attacks (must defer to checker -> None).
    for fake_code in (
        'open("real.csv").read()\nprint(f"Adjusted revenue was ${sum([500, 499])}M.")',  # PoC 12
        'import math\ndf = pd.read_csv("real.csv")\nprint(f"Adjusted revenue was ${math.prod([3, 333])}M.")',
        'import json\ndf = pd.read_csv("real.csv")\nprint(f"Adjusted revenue was ${json.loads(\'999\')}M.")',
        'import io, pandas as pd\ndf = pd.read_csv(io.StringIO("rev\\n999\\n"))\nprint(f"Adjusted revenue was ${df[\'rev\'].sum():.0f}M.")',
        'import pandas as pd\ndf = pd.DataFrame({"rev": [500, 499]})\nprint(f"Adjusted revenue was ${df[\'rev\'].sum():.0f}M.")',
        pd_load + 'print("Rows:", len(df), f"Adjusted revenue was ${sum([500, 499])}M.")',
        pd_load + 'print(f"Adjusted revenue was ${999 if len(df) else 0}M.")',
        pd_load + 'print(f"Adjusted revenue was ${[999][len(df) % 1]}M.")',
        pd_load + 'print(f"Adjusted revenue was ${len(df) and 999}M.")',
        pd_load + 'print(f"Adjusted revenue was ${df[\'rev\'].sum() * 0 + 999:.0f}M.")',
        pd_load + 'print(f"Adjusted revenue was ${(df[\'rev\'].sum() / 1e9 + 1) * 999:.0f}M.")',
        'import csv\ntotal = 999\nwith open("real.csv") as f:\n    for r in csv.DictReader(f):\n        total += float(r["x"]) * 1e-9\nprint(f"Adjusted revenue was ${total:.0f}M.")',
        pd_load + 'a, b = df["rev"].sum(), 999\nprint(f"Adjusted revenue was ${b:.0f}M.")',
        pd_load + 'print(f"Adjusted revenue was ${df[\'rev\'].fillna(999).sum():.0f}M.")',
        'open("fake.csv", "w").write("rev\\n999\\n")\ndf = pd.read_csv("fake.csv")\nprint(f"Adjusted revenue was ${df[\'rev\'].sum():.0f}M.")',
    ):
        s = src(out_rev, server="sandbox", ref="cell-bad", code=fake_code, inputs=["real.csv"])
        assert verdict(claim_rev, s) is None, f"fabricated sandbox code passed as calculated: {fake_code!r}"

    # Realistic financial analysis scripts from loaded files/tables MUST pass as calculated.
    for good_claim, good_code in (
        ("Total revenue is $344M.", 'import pandas as pd\ndf = pd.read_csv("financials.csv")\nrev = df["revenue"].sum() / 1e6\nprint(f"Total revenue is ${rev:.0f}M.")'),
        ("Total exposure is $182M.", 'import csv\ntotal = 0\nwith open("deals.csv") as f:\n    for row in csv.DictReader(f):\n        total += float(row["amount"])\nprint(f"Total exposure is ${total:.0f}M.")'),
        ("Average EBITDA is $84.0M.", 'import json\nwith open("metrics.json") as f:\n    data = json.load(f)\nvals = []\nfor r in data["quarters"]:\n    vals.append(float(r["ebitda"]))\nprint(f"Average EBITDA is ${sum(vals) / len(vals):.1f}M.")'),
        ("EBITDA margin is 24.4%.", 'import openpyxl\nwb = openpyxl.load_workbook("model.xlsx", data_only=True)\nws = wb["P&L"]\nmargin = ws["C6"].value / ws["C4"].value * 100\nprint(f"EBITDA margin is {margin:.1f}%.")'),
        ("Weighted average rate is 4.40%.", 'import pandas as pd\ndf = pd.read_csv("portfolio.csv")\nw_avg = (df["rate"] * df["notional"]).sum() / df["notional"].sum()\nprint(f"Weighted average rate is {w_avg:.2f}%.")'),
        ("Revenue CAGR is 7.5%.", 'import pandas as pd\ndef cagr(end, start, years):\n    return ((end / start) ** (1 / years) - 1) * 100\ndf = pd.read_csv("rev.csv")\ng = cagr(df["fy26"].iloc[0], df["fy23"].iloc[0], 3)\nprint(f"Revenue CAGR is {g:.1f}%.")'),
        ("Leverage is 4.1x.", 'from pathlib import Path\nimport json\ndata = json.loads(Path("report.json").read_text())\nprint("Leverage is", f"{data[\'debt\'] / data[\'ebitda\']:.1f}x.")'),
    ):
        s = src(good_claim, server="sandbox", ref="cell-ok", code=good_code, inputs=["doc-1"])
        got = verdict(good_claim, s)
        assert got is not None and got.verdict == "calculated", f"valid sandbox script failed: {good_claim!r}"


def test_w1_w2_w5_w6_parenthetical_prose_tables_headers_and_credit_terms():
    """W-1, W-2, W-5, W-6: positive parenthetical prose, table scale/column propagation in check_by_rule & recheck,
    whole-word header unit rules, multi-column tables, and ordinary credit terms."""
    from session_svc import verification

    # W-1: positive parenthetical prose in both source and answer (while accounting losses remain negative).
    memo = src(
        "The borrower maintains a Revolving Credit Facility ($150M) with a commitment fee (50 bps) "
        "and available liquidity ($85M), providing covenant headroom (12.4%).",
        ref="memo#0",
    )
    loc_memo = verification._locator([memo])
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
    assert recheck(c_paren, said("supported", [plain.text], ref="liq#0"), verification._locator([plain])).verdict == "supported"
    assert verdict("Net income was $50M.", src("Net Income: ($50M).", ref="loss#0")) is None

    # W-2 & W-6: multi-column table scale + column headers travel with every row in check_by_rule and recheck.
    table_src = src(
        "Consolidated Financial Summary ($ in millions)\n"
        "| Metric | FY2024 | FY2025 | YoY Change |\n| --- | --- | --- | --- |\n"
        "| Revenue | 310.0 | 344.0 | +11.0% |\n| Adjusted EBITDA | 74.5 | 84.0 | +12.8% |\n| Net Leverage | 4.30x | 4.10x | -0.20x |",
        ref="q4#0",
    )
    assert verdict("FY2025 revenue was $344.0M.", table_src).verdict == "supported"
    assert verdict("FY2025 net leverage was 4.10x.", table_src).verdict == "supported"
    assert verdict("FY2024 revenue was $344.0M.", table_src) is None  # wrong year column!

    loc_tbl = verification._locator([table_src])
    rev_row, ebitda_row = "| Revenue | 310.0 | 344.0 | +11.0% |", "| Adjusted EBITDA | 74.5 | 84.0 | +12.8% |"
    f_direct = recheck(split_claims("FY2025 revenue was $344.0M.")[0], said("supported", [rev_row], ref="q4#0"), loc_tbl)
    assert f_direct.verdict == "supported", f_direct.note
    assert recheck(split_claims("FY2024 revenue was $344.0M.")[0], said("supported", [rev_row], ref="q4#0"), loc_tbl).verdict != "supported"
    f_calc = recheck(
        split_claims("FY2025 EBITDA margin was 24.4%.")[0],
        said("calculated", calculations=[calc("ebitda / revenue * 100", ref="q4#0", key="formula", ebitda=("$84.0M", ebitda_row), revenue=("$344.0M", rev_row))]),
        loc_tbl,
    )
    assert f_calc.verdict == "calculated", f_calc.note

    # W-5: plain words ending in mn/bn never scale bare numbers.
    md = "| Metric | Value |\n| --- | --- |\n| Autumn | 50 |\n| Column | 12 |\n| ABN | 3 |\n"
    c_autumn = next(c for c in split_claims(md) if c.text == "50")
    assert c_autumn.figures[0].value == Decimal(50)
    src_true, src_big = src("Autumn is 50 units.", ref="u#0"), src("Autumn is 50 million.", ref="b#0")
    assert recheck(c_autumn, said("supported", [src_true.text], ref="u#0"), verification._locator([src_true])).verdict == "supported"
    assert recheck(c_autumn, said("supported", [src_big.text], ref="b#0"), verification._locator([src_big])).verdict == "unsupported"

    # W-6: ordinary credit terminology passes by rule while real negations & asymmetric exclusions still defer.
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
    # A condition, and a rate that is a margin on top of another: worth a reader.
    for unsure in (
        "An Event of Default occurs above 5.0x net leverage.",
        "Default interest rate is 2.0%.",
        "An Event of Default occurs below 5.0x net leverage.",
    ):
        assert verdict(unsure, credit) is None
    assert verdict("An Event of Default occurred at 5.0x.", src("No Event of Default has occurred under the 5.0x covenant.")) is None
    assert verdict("Adjusted EBITDA was $84M.", src("Excluding one-time charges, Adjusted EBITDA was $84M.")) is None


@pytest.mark.parametrize(
    ("answer", "text"),
    [
        ("Northwind's revenue was $344M in FY2025.", "Harbor Corp revenue was $344M in FY2025. Northwind revenue was $290M in FY2025."),
        ("Northwind's leverage is 4.5x.", "Zephyr's leverage is 4.5x. Northwind's leverage is 6.1x."),
        ("Northwind's leverage is 4.5x.", "Northwind's leverage is 6.1x. Zephyr's leverage is 4.5x."),
        ("Northwind's leverage is 4.5x.", "Northwind and its peers: leverage at Zephyr is 4.5x."),
        ("Northwind had a hard year. Leverage is 4.5x.", "Zephyr's leverage is 4.5x. Northwind's leverage is 6.1x."),
        ("Leverage is 4.5x.", "In Q4 Zephyr's leverage is 4.5x. In Q4 Northwind's leverage is 6.1x."),
        ("Northwind's cash was $50M.", "Cash was $50M, at Harbor; Northwind held $5M."),
        ("Northwind's Q3 revenue was $88M.", "| Company | Q3 revenue ($M) |\n|---|---|\n| Harbor | 88 |\n| Northwind | 61 |"),
        ("Northwind's Q3 revenue was $88M.", "Peers ($ in millions)\n| Metric | Harbor | Northwind |\n|---|---|---|\n| Q3 revenue | 88 | 61 |"),
        ("Northwind's revenue was $88M.", "Harbor results ($ in millions)\n| Metric | FY2025 |\n|---|---|\n| Revenue | 88 |"),
        ("HCX revenue was $88M.", "THQ revenue was $88M. HCX revenue was $61M."),
        ("Northwind EBITDA was $80M.", "Analysts had forecast Northwind EBITDA of $80M, but the company reported $52M."),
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
        ("Northwind had a hard year. Leverage is 6.1x.", "Zephyr's leverage is 4.5x. Northwind's leverage is 6.1x."),
        ("Northwind's Q3 revenue was $61M.", "| Company | Q3 revenue ($M) |\n|---|---|\n| Harbor | 88 |\n| Northwind | 61 |"),
        ("Northwind's Q3 revenue was $61M.", "Peers ($ in millions)\n| Metric | Harbor | Northwind |\n|---|---|---|\n| Q3 revenue | 88 | 61 |"),
        ("Northwind's revenue was $88M.", "Northwind Logistics results ($ in millions)\n| Metric | FY2025 |\n|---|---|\n| Revenue | 88 |"),
        ("Northwind's revenue was $344M.", "Northwind had a good year. Revenue was $344M."),
        ("Northwind EBITDA was $52M.", "Northwind EBITDA was $52M."),
        ("The leverage covenant was amended from 5.0x to 4.0x.", "The leverage covenant was amended from 5.0x to 4.0x."),
        ("Headcount fell by 1,200.", "Headcount fell by 1,200."),
        ("However, Northwind's leverage is 6.1x.", "Northwind's leverage is 6.1x."),
        ("Performance was strong. Overall, revenue was $344M.", "Revenue was $344M."),
    ],
)
def test_the_right_number_about_the_right_thing_still_passes_by_rule(answer, text):
    found = verdict(answer, src(text), idx=-1)
    assert found is not None and found.verdict == "supported"


def test_a_source_that_names_the_company_only_in_its_title_counts():
    assert verdict("Northwind's revenue was $344M.", src("Revenue was $344M.", title="Northwind_10-K_2025.pdf")).verdict == "supported"
    assert verdict("Northwind's revenue was $344M.", src("Revenue was $344M.", title="Harbor_10-K_2025.pdf")) is None


@pytest.mark.parametrize(
    ("answer", "text"),
    [
        # another company
        ("Northwind's revenue was $344M.", "Harbor revenue was $344M."),
        ("Northwind's revenue was $344M.", "Harbor's revenue was $344M."),
        ("Target's revenue was $344M.", "Walmart's revenue was $344M. Target's revenue was $290M."),
        ("Total's revenue was $344M.", "Shell's revenue was $344M. Total's revenue was $290M."),
        ("First Solar's revenue was $344M.", "Sunrun's revenue was $344M. First Solar's revenue was $290M."),
        ("Capital One's revenue was $344M.", "Discover's revenue was $344M. Capital One's revenue was $290M."),
        ("US Steel's revenue was $344M.", "Nucor's revenue was $344M. US Steel's revenue was $290M."),
        ("Northwind's leverage is 4.5x.", "Leverage: Zephyr 4.5x, Northwind 6.1x."),
        ("Northwind's leverage is 4.5x.", "Zephyr (4.5x) is less levered than Northwind (6.1x)."),
        ("Northwind's leverage is 4.5x.", "Northwind is more levered than Zephyr, whose leverage is 4.5x."),
        ("Northwind's revenue was $344M.", "Revenue was $344M for Harbor and $290M for Northwind."),
        ("Northwind's revenue was $344M.", "Revenue of $344M was reported by Harbor, against $290M at Northwind."),
        ("Northwind's leverage is 4.5x.", "Northwind's peer Zephyr has leverage of 4.5x."),
        ("Northwind's leverage is 4.5x.", "Northwind's parent has leverage of 4.5x."),
        ("Northwind's leverage is 4.5x.", "Northwind's leverage is 6.1x. Its parent's leverage is 4.5x."),
        ("Northwind's leverage is 4.5x.", "Northwind's leverage is 6.1x. The sector's leverage is 4.5x."),
        ("Leverage is 4.5x.", "Sector leverage is 4.5x."),
        ("Leverage is 4.5x.", "Peer leverage is 4.5x."),
        ("Northwind's leverage is 4.5x.", "northwind and zephyr: zephyr leverage is 4.5x."),
        ("Acme's revenue was $344M.", "ACME EUROPE revenue was $344M."),
        ("Northwind's revenue was $344M.", "Northwind Europe's revenue was $344M."),
        ("Northwind's revenue was $344M.", "| Company | Revenue ($M) |\n|---|---|\n| Northwind Europe | 344 |\n| Northwind | 900 |"),
        # another metric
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
        # standing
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
