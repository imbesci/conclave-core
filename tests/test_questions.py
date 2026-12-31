"""What a question and an answer must look like, for each kind. No database."""

from __future__ import annotations

import pytest
from session_svc.questions.answers import read_answer, recommended_answer
from session_svc.questions.parsing import BadAnswer, BadQuestion
from session_svc.questions.question_shapes import read_question
from session_svc.questions.wording import answer_words, question_turn

BASE = {"question": "Which one?", "why": "It changes the result."}
YES_NO = {**BASE, "kind": "yes_no", "yes_label": "Include it", "no_label": "Leave it out"}
PICK = {
    **BASE,
    "kind": "pick_one",
    "options": [{"label": "Base", "description": "As in the plan"}, {"label": "Downside"}],
}
SEVERAL = {**BASE, "kind": "pick_several", "min_picks": 1, "max_picks": 2, "options": ["A", "B", "C"]}
RANK = {**BASE, "kind": "rank", "options": ["Price", "Speed", "Risk"]}
COMPARE = {
    **BASE,
    "kind": "compare",
    "points": ["Cost", "Time"],
    "recommended": ["Buy"],
    "recommended_reason": "Faster",
    "options": [{"label": "Build", "values": ["low", "long"]}, {"label": "Buy", "values": ["high", "short"]}],
}
TEXT = {**BASE, "kind": "text", "max_length": 20, "example": "For the board"}
NUMBER = {**BASE, "kind": "number", "unit": "%", "min": 0, "max": "20", "decimals": 1, "recommended": 8.5}
ASSUMED = {
    **BASE,
    "kind": "assumptions",
    "assumptions": [
        {"text": "Tax rate", "value": "25%", "source": "Last year's accounts"},
        {"text": "Currency", "value": "EUR", "source": "The request"},
    ],
}
FORM = {**BASE, "kind": "questionnaire", "questions": [PICK, {**NUMBER, "required": False}, TEXT]}


@pytest.mark.parametrize(
    ("raw", "answer", "words"),
    [
        (YES_NO, {"yes": False}, "Leave it out"),
        (PICK, {"option": "o2"}, "Downside"),
        (PICK, {"other": " Something\nelse "}, "Other: Something\nelse"),
        (SEVERAL, {"options": ["o3", "o1"]}, "A, C"),
        (SEVERAL, {"options": ["o1"], "other": "D"}, "A, Other: D"),
        (RANK, {"order": ["o3", "o1", "o2"]}, "1. Risk, 2. Price, 3. Speed"),
        (COMPARE, {"option": "o1"}, "Build"),
        (TEXT, {"text": "For the client"}, "For the client"),
        (NUMBER, {"number": 12.5}, "12.5 %"),
        (NUMBER, {"number": "07.0"}, "7 %"),
        (ASSUMED, {"items": [{"id": "a1", "keep": True}, {"id": "a2", "keep": True}]}, "All correct"),
        (
            ASSUMED,
            {"items": [{"id": "a1", "correction": "19%"}, {"id": "a2", "keep": True}]},
            "Tax rate: not 25%, but 19%; Currency: EUR is correct",
        ),
        (
            FORM,
            {"answers": {"q1": {"option": "o1"}, "q3": {"you_decide": True}}},
            "Which one? — Base\nWhich one? — not answered\nWhich one? — You decide",
        ),
    ],
)
def test_each_kind_is_read_and_answered(raw, answer, words):
    spec = read_question(raw)
    assert spec["kind"] == raw["kind"]
    got = read_answer(spec, answer)
    assert answer_words(spec, got) == words
    assert read_answer(spec, got) == got
    assert read_answer(spec, {"you_decide": True}) == {"you_decide": True}


@pytest.mark.parametrize(
    ("raw", "answer", "why"),
    [
        (YES_NO, {"yes": "maybe"}, "Choose"),
        (YES_NO, {}, "Choose"),
        (PICK, {"option": "o9"}, "not one of the options"),
        (PICK, {"option": "o1", "other": "x"}, "or Other"),
        (PICK, {"other": "  "}, "empty"),
        (SEVERAL, {"options": ["o1", "o2", "o3"]}, "at most 2"),
        (SEVERAL, {"options": ["o1", "o2"], "other": "D"}, "at most 2"),
        (SEVERAL, {"options": []}, "at least 1"),
        (SEVERAL, {"options": ["o1", "o1"]}, "twice"),
        (RANK, {"order": ["o1", "o2"]}, "every item"),
        (RANK, {}, "not one of the options"),
        (COMPARE, {"option": None}, "Choose an option"),
        (TEXT, {"text": "x" * 21}, "At most 20"),
        (TEXT, {"text": 5}, "empty"),
        (NUMBER, {"number": "about ten"}, "plain number"),
        (NUMBER, {"number": "1,5"}, "plain number"),
        (NUMBER, {"number": True}, "plain number"),
        (NUMBER, {"number": "NaN"}, "plain number"),
        (NUMBER, {"number": float("inf")}, "plain number"),
        (NUMBER, {"number": 21}, "most is 20 %"),
        (NUMBER, {"number": -1}, "least is 0 %"),
        (NUMBER, {"number": "1.25"}, "1 decimals"),
        (ASSUMED, {"items": [{"id": "a1", "keep": True}]}, "Keep or correct “Currency”"),
        (ASSUMED, {"items": 5}, "Keep or correct"),
        (ASSUMED, {"items": [{"id": "a9", "keep": True}]}, "not one of the assumptions"),
        (FORM, {"answers": {"q1": {"option": "o1"}}}, "needs an answer"),
        (FORM, {"answers": {"q1": {"option": "o7"}, "q3": {"text": "x"}}}, "not one of the options"),
        (FORM, {"answers": {"q9": {}}}, "don't fit"),
    ],
)
def test_an_answer_that_does_not_fit_is_refused_with_the_reason(raw, answer, why):
    with pytest.raises(BadAnswer) as exc:
        read_answer(read_question(raw), answer)
    assert why in exc.value.reason


@pytest.mark.parametrize(
    ("raw", "problem"),
    [
        ({}, "kind must be one of"),
        ({**PICK, "question": ""}, "question is missing"),
        ({**PICK, "why": None}, "why is missing"),
        ({**PICK, "options": ["Only one"]}, "2 to 8 entries"),
        ({**PICK, "options": ["A", "a"]}, "already an option"),
        ({**PICK, "options": ["A", "Other"]}, "always offers them"),
        ({**PICK, "recommended": ["C"]}, "not one of the options"),
        ({**PICK, "recommended": ["Base", "Downside"]}, "only one option"),
        ({**SEVERAL, "options": [str(n) for n in range(13)]}, "2 to 12 entries"),
        ({**SEVERAL, "min_picks": 3}, "more than max_picks"),
        ({**RANK, "recommended": ["Price"]}, "every item"),
        ({**COMPARE, "recommended": None}, "recommended is missing"),
        (
            {**COMPARE, "options": [{"label": "A", "values": ["x"]}, {"label": "B", "values": ["x", "y"]}]},
            "one entry for each",
        ),
        ({**COMPARE, "options": ["A", "B", "C", "D", "E"]}, "2 to 4 entries"),
        ({**NUMBER, "min": 30}, "min is more than max"),
        ({**NUMBER, "recommended": 40}, "doesn't fit"),
        ({**NUMBER, "max": "20%"}, "plain number"),
        ({**ASSUMED, "assumptions": [{"text": "Tax"}]}, "assumption 1: value is missing"),
        ({**ASSUMED, "assumptions": []}, "1 to 10 entries"),
        ({**FORM, "questions": [PICK]}, "2 to 8 entries"),
        ({**FORM, "questions": [PICK, FORM]}, "question 2: kind must be one of"),
        ({**FORM, "questions": [PICK, {**TEXT, "question": ""}]}, "question 2: question is missing"),
    ],
)
def test_a_poor_question_is_refused_with_what_to_correct(raw, problem):
    with pytest.raises(BadQuestion) as exc:
        read_question(raw)
    assert any(problem in p for p in exc.value.problems), exc.value.problems


def test_every_problem_is_told_at_once():
    with pytest.raises(BadQuestion) as exc:
        read_question({"kind": "pick_one", "options": []})
    assert len(exc.value.problems) == 3


def test_loose_writing_with_one_meaning_is_accepted():
    spec = read_question(
        {**PICK, "kind": "Pick-One", "options": ["Base", "Downside"], "recommended": "downside"}
    )
    assert spec["recommended"] == {"option": "o2"}
    assert read_question({**YES_NO, "recommended": True})["recommended"] == {"yes": True}
    assert read_question({**YES_NO, "recommended": ["leave it out"]})["recommended"] == {"yes": False}
    assert read_question({**TEXT, "long": "true", "max_length": None})["max_length"] == 4000


def test_characters_that_could_mislead_are_taken_out():
    spec = read_question(
        {**PICK, "question": "Sell \u202eton\u202c now?\x00\ud800", "options": ["A\nB", "C\u200b"]}
    )
    assert spec["question"] == "Sell ton now?"
    assert [o["label"] for o in spec["options"]] == ["A B", "C"]


def test_what_to_go_on_with_when_nobody_answers():
    assert recommended_answer(read_question(NUMBER)) == {"number": "8.5"}
    assert recommended_answer(read_question(PICK)) is None
    assert answer_words(read_question(ASSUMED), recommended_answer(read_question(ASSUMED))) == "All correct"
    assert recommended_answer(read_question(FORM)) is None
    form = read_question({**FORM, "questions": [NUMBER, {**TEXT, "required": False}]})
    assert recommended_answer(form) == {"answers": {"q1": {"number": "8.5"}}}


def test_a_settled_card_reads_as_a_turn():
    body = {
        "status": "answered",
        "spec": {"question": "Which?"},
        "answered_by_name": "Ada",
        "answer_text": "Base",
    }
    assert question_turn(body) == "I asked: Which?\nAda answered: Base"
    assert question_turn({**body, "status": "pending"}) == ""
