from __future__ import annotations

import time

import pytest
from session_svc.claims.ready_source.preparing import ready
from session_svc.claims.rule_check import check_by_rule
from session_svc.claims.splitting import split_claims

from tests.claims.rules.helpers import REVIEW, src, verdict, verdicts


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


def test_check_by_rule_does_not_reparse_tables_per_hit_and_respects_deadline():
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


def test_split_claims_is_linear_on_many_bare_numbers():
    text = "Numbers: " + " ".join(str(10 + (i % 89)) for i in range(25_000)) + "."
    t0 = time.perf_counter()
    cs = split_claims(text)
    elapsed = time.perf_counter() - t0
    assert elapsed < 6.0, f"split_claims quadratic on many numbers: {elapsed:.2f}s"
    assert len(cs) == 1 and len(cs[0].figures) == 25_000
    assert split_claims("See Section 42, Note 15, Page 99, Exhibit 12, 10-K and 5y.") == []
