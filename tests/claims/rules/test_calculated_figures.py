from __future__ import annotations

from decimal import Decimal

import pytest
from conclave_contracts import EvidenceRef
from session_svc.claims.arithmetic import BadFormula, evaluate
from session_svc.claims.rechecking.verdict import recheck
from session_svc.claims.splitting import split_claims

from tests.claims.rules.helpers import REVIEW, calc, said, src, verdict


def locate(server, object_ref, page, quote):
    return (
        EvidenceRef(server=server, object_ref=object_ref, task_id="t_2", quote=quote)
        if quote in REVIEW
        else None
    )


def any_loc(server, ref, page, quote):
    return EvidenceRef(server="docs", object_ref="doc-1#0", task_id="t1", quote=quote)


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


def test_formulas_refuse_injected_constants_while_keeping_ordinary_work():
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


def test_sandbox_dataflow_blocks_fabricated_prints_and_keeps_table_scripts():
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
