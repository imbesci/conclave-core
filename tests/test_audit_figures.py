"""Small wrong readings found in the audit of figures, grids, edits and calculators."""

import json
from decimal import Decimal

import pytest
from session_svc.calculators.model import formats, normalising
from session_svc.claims.evidence.figures import figures_in
from session_svc.documents.text_edits import apply_chart_edits, apply_text_edits
from session_svc.grids.questions.dates import parse_answer
from session_svc.monitors.rules.evaluating import Verdict, headline
from session_svc.monitors.rules.values import parse_value


def test_not_applicable_is_not_no():
    for text in ("No", "n", "No.", "No, never", "false"):
        assert parse_answer(text, "yes_no") is False
    assert parse_answer("Yes, with consent", "yes_no") is True
    for text in ("N/A", "n / a", "Not stated", "None"):
        with pytest.raises(ValueError, match="yes or no"):
            parse_answer(text, "yes_no")


def test_a_full_amount_in_a_column_of_millions():
    assert parse_answer("$250,000,000", "number", "$m") == 250
    assert parse_answer("250,000,000", "number", "€bn") == 0.25
    assert parse_answer("250", "number", "$m") == 250
    assert parse_answer("12,500", "number", "$m") == 12_500
    assert parse_answer("2,500,000", "number", "$") == 2_500_000


def test_ratio_wording_leaves_ranges_alone():
    assert [(f.value, f.kind) for f in figures_in("leverage fell from 4.5 to 1.0")] == [
        (Decimal("4.5"), "amount"),
        (Decimal("1.0"), "amount"),
    ]
    assert [f.value for f in figures_in("4.5 to 1.0x")] == [Decimal("4.5"), Decimal("1.0")]
    assert [f.raw for f in figures_in("stepping down from 5.00 to 1.00 to 4.50 to 1.00")][
        -1
    ] == "4.50 to 1.00"
    assert [f.value for f in figures_in("3.00 to 1.00 and 3.50 to 1.00")] == [
        Decimal("3.00"),
        Decimal("3.50"),
    ]
    assert not any(f.kind == "multiple" for f in figures_in("a 3.5 to 1 million range"))


def test_words_that_change_the_figure_are_not_ignored():
    assert parse_value("$50m (loss)").kind == "text"
    assert parse_value("250 (C$m)").kind == "text"
    assert parse_value("4.5x (as reported)").kind == "multiple"


def test_headline_shows_every_digit_when_rounding_hides_the_change():
    before, now = parse_value("$1,234,567,890"), parse_value("$1,231,000,000")
    text = headline("Revenue", {"type": "any_change"}, now, Verdict(True, False, {}, before))
    assert text == "Revenue fell from $1,234,567,890 to $1,231,000,000"
    text = headline(
        "Revenue", {"type": "any_change"}, parse_value("$1.5bn"), Verdict(True, False, {}, before)
    )
    assert text == "Revenue rose from $1.23bn to $1.5bn"


def test_paragraphs_added_at_one_place_keep_their_order():
    edits = [
        {"ref": "L1", "old": "One.", "new": n, "action": "insert_after"} for n in ("Two.", "Three.", "Four.")
    ]
    after, outcomes = apply_text_edits("One.\n\nFive.\n", edits, paragraphs=True)
    assert [o["status"] for o in outcomes] == ["applied"] * 3
    assert after == "One.\n\nTwo.\n\nThree.\n\nFour.\n\nFive.\n"


def _chart() -> str:
    return json.dumps(
        {
            "title": "Revenue",
            "xKey": "year",
            "series": [{"key": "rev", "label": "Revenue"}],
            "data": [{"year": "2024", "rev": 3.0}],
        }
    )


def _add(row: str) -> dict:
    return {"ref": "data:0:year", "old": "2024", "new": row, "action": "insert_after"}


def test_chart_points_keep_their_order_and_must_be_numbers():
    after, outcomes = apply_chart_edits(
        _chart(), [_add('{"year": "2025", "rev": "3,500"}'), _add('{"year": "2026", "rev": 4}')]
    )
    assert [o["status"] for o in outcomes] == ["applied", "applied"]
    assert json.loads(after)["data"] == [
        {"year": "2024", "rev": 3.0},
        {"year": "2025", "rev": 3500},
        {"year": "2026", "rev": 4},
    ]
    for bad in (
        '{"rev": 4}',
        '{"year": "2025", "rev": "3.5M"}',
        '{"year": "2025"}',
        '{"year": "2025", "rev": true}',
        "[1]",
        "x",
    ):
        after, (outcome,) = apply_chart_edits(_chart(), [_add(bad)])
        assert outcome["status"] == "refused", bad
        assert len(json.loads(after)["data"]) == 1


@pytest.mark.parametrize(
    "change",
    [
        {"inputs": [{"name": "debt", "default": 10**400}]},
        {"outputs": [{"name": "cost", "good": ">= " + "9" * 400}]},
    ],
)
def test_numbers_with_hundreds_of_digits_are_refused(change):
    doc = {
        "title": "T",
        "inputs": [{"name": "debt", "default": 1}],
        "formulas": [{"name": "cost", "formula": "debt * 2"}],
        "outputs": ["cost"],
    } | change
    with pytest.raises(formats.ScenarioProblems) as err:
        normalising.normalise(doc)
    assert "too large" in str(err.value.problems)
