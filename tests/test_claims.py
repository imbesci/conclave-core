"""Splitting an answer into claims, checking them by rule, and re-checking what an agent proposes. No database."""

from __future__ import annotations

from decimal import Decimal

import pytest
from conclave_contracts import EvidenceRef
from session_svc.arithmetic import BadFormula, evaluate
from session_svc.claims import check_by_rule, ready, recheck, split_claims
from session_svc.evidence import Source

REVIEW = """Northwind Logistics completed the Q3 acquisition, taking net leverage to 4.1x. Management targets 3.5x by the end of 2027.
Covenant headroom is 18% on the senior leverage test. EBITDA was $344 million in Q4 2026, up 9.4%.
The committee approved a 50m revolver increase, subject to leverage staying below 4.5x."""


def src(text=REVIEW, server="docs", ref="doc-review#0", doc=None, **kw):
    return Source(server=server, object_ref=ref, task_id="t_1", title="Review", text=text, label_id=1, doc=doc or f"{server}:{ref.split('#')[0]}", **kw)


def verdicts(answer: str, *sources: Source):
    known = ready(sources or (src(),))
    ids = {s.source.doc.split(":", 1)[1] for s in known}
    return [(c, check_by_rule(c, known)) for c in split_claims(answer, ids)]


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
    table = "| Metric Value | Description |\n|---|---|\n| $999M | FY2026 EBITDA |\n| 2035 | Revolver maturity |\n"
    claims = split_claims(table)
    texts = [c.text for c in claims]
    assert any("$999M" in t for t in texts)
    assert any("2035" in t for t in texts)


def test_fenced_and_unclosed_blocks_cannot_hide_claims():
    fenced = "Summary table:\n```\nNorthwind leverage is 9.9x and EBITDA is $999M.\n```\n"
    assert len(split_claims(fenced)) == 1
    assert len(split_claims(fenced, include_fenced=True)) == 1
    unclosed = "Summary:\n~~~\nNorthwind leverage is 9.9x.\nEBITDA is $999M."
    assert len(split_claims(unclosed)) == 2
    plain_code = "```\nx = 500\n```\n"
    assert split_claims(plain_code) == []
    assert len(split_claims(plain_code, include_fenced=True)) == 1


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
    ((_claim, found),) = verdicts(answer)
    assert found and found.verdict == "supported" and found.method == "rule"
    assert all(e.quote in REVIEW and e.task_id == "t_1" for e in found.evidence)


def test_plain_ranges_and_header_scaled_tables_still_pass_by_rule():
    ranged = src("Guidance for FY26 EBITDA is $340–350M, with leverage of 3.0 to 3.5x.")
    assert verdicts("FY26 EBITDA guidance is $340M to $350M.", ranged)[0][1].verdict == "supported"
    assert verdicts("Target leverage is 3.0x.", ranged)[0][1].verdict == "supported"
    tbl = src("Q4 results ($M) | Revenue | 344 | Adj. EBITDA | 57.4 | Margin (%) | 16.7")
    assert verdicts("Revenue was $344M.", tbl)[0][1].verdict == "supported"
    assert verdicts("Margin was 16.7%.", tbl)[0][1].verdict == "supported"
    two = src("Northwind debt is $344M and cash is $12M.")
    assert verdicts("Northwind debt is $344M.", two)[0][1].verdict == "supported"
    assert verdicts("Northwind cash is $12M.", two)[0][1].verdict == "supported"


def test_swapped_metrics_negations_and_unrelated_dates_defer_to_checker():
    assert verdicts("Northwind cash is $344M.", src("Northwind debt is $344M and cash is $12M."))[0][1] is None
    assert (
        verdicts(
            "Northwind is in compliance with its 4.5x leverage covenant.",
            src("Northwind is not in compliance with its 4.5x leverage covenant."),
        )[0][1]
        is None
    )
    assert verdicts("The senior revolver matures in 2028.", src("The Los Angeles Olympics take place in 2028."))[0][1] is None
    assert verdicts("Northwind debt is $344M.", src("Northwind debt was $344M ($12M cash)."))[0][1] is None
    assert verdicts("Revenue was 344.", src("Revenue was $344M."))[0][1] is None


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
    claim = "Leverage is 4.1x."
    said = "Leverage is 4.1x"
    for weak in (
        src(said, server="memory", ref="mem_1"),
        src(said, server="artifacts", ref="art_1", written_by_agent=True),
        src(said, server="sandbox", ref="cell-1", code="print('Leverage is 4.1x')", inputs=["art_2"]),
        src(said, server="sandbox", ref="cell-1", code="print('Leverage is', debt / ebitda)"),
    ):
        assert verdicts(claim, weak)[0][1] is None
    worked = src(said, server="sandbox", ref="cell-1", code="print('Leverage is', debt / ebitda)", inputs=["art_2"])
    assert verdicts(claim, worked)[0][1].verdict == "calculated"
    # Constant-folded or literal-built sandbox expressions must not pass as calculated.
    for fake_code in (
        'print(f"Revenue is ${500+499}M")',
        'x = 500\ny = 499\nprint(f"Revenue is ${x + y}M")',
        'print("Revenue is $" + str(int("9" * 3)) + "M")',
    ):
        fake = src("Revenue is $999M", server="sandbox", ref="cell-1", code=fake_code, inputs=["doc-1"])
        assert verdicts("Revenue is $999M.", fake)[0][1] is None
    real = src(
        "Revenue is $999M",
        server="sandbox",
        ref="cell-2",
        code="df = load('doc-1')\nprint(f'Revenue is ${df[\"rev\"].sum():.0f}M')",
        inputs=["doc-1"],
    )
    assert verdicts("Revenue is $999M.", real)[0][1].verdict == "calculated"


# ---------------------------------------------------------------- what the agent proposes


def locate(server, object_ref, page, quote):
    return EvidenceRef(server=server, object_ref=object_ref, task_id="t_2", quote=quote) if quote in REVIEW else None


def said(verdict, quotes=(), calculations=(), reason=""):
    return {
        "n": 1, "verdict": verdict, "reason": reason, "calculations": list(calculations),
        "sources": [{"server": "docs", "object_ref": "doc-review", "quote": q} for q in quotes],
    }  # fmt: skip


def calc(expression, **inputs):
    return {
        "expression": expression,
        "inputs": [
            {"name": k, "value": v, "server": "docs", "object_ref": "doc-review", "quote": q} for k, (v, q) in inputs.items()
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
    made_up = recheck(c, said("calculated", calculations=[calc("(a - b) / a", a=lev, b=("3.0x", "Management targets 3.0x"))]), locate)
    assert made_up.verdict == "unsupported"
    misread = recheck(c, said("calculated", calculations=[calc("(a - b) / a", a=("4.8x", lev[1]), b=target)]), locate)
    assert misread.verdict == "unsupported"


def test_arithmetic_recheck_rejects_percent_100x_inflation_and_double_scaling():
    def any_loc(server, ref, page, quote):
        return EvidenceRef(server="docs", object_ref="doc-1#0", task_id="t1", quote=quote)

    c = split_claims("The default rate is 50%.")[0]
    inflated = recheck(
        c,
        {
            "verdict": "calculated",
            "calculations": [
                {
                    "expression": "a",
                    "inputs": [{"name": "a", "value": "0.5%", "server": "docs", "object_ref": "doc-1#0", "quote": "Default rate is 0.5%."}],
                }
            ],
        },
        any_loc,
    )
    assert inflated.verdict not in ("supported", "calculated")

    c750 = split_claims("Growth was 750%.")[0]
    doubled = recheck(
        c750,
        {
            "verdict": "calculated",
            "calculations": [
                {
                    "expression": "(a - b) / b * 100",
                    "inputs": [
                        {"name": "a", "value": "$344M", "server": "docs", "object_ref": "doc-1#0", "quote": "Revenue was $344M."},
                        {"name": "b", "value": "$320M", "server": "docs", "object_ref": "doc-1#0", "quote": "Prior was $320M."},
                    ],
                }
            ],
        },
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
