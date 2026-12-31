"""The questions a review grid asks: their shape, the starter sets, and turning an answer into a typed value.

A person's correction and an agent's answer go through the same ``parse_answer``, so a column of numbers only ever holds
numbers. Values are stored in the column's own unit: 4.5 in a column measured in ``x``, 250 in one measured in ``$m``.
"""

from __future__ import annotations

import re
from typing import Annotated, Any, Literal

from pydantic import BaseModel, Field, StringConstraints, model_validator

from session_svc.grids.questions.dates import parse_answer

AnswerType = Literal["text", "number", "date", "yes_no", "choice", "list"]


Short = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=80)]


RULES_FOR: dict[str, set[str]] = {
    "number": {"above", "below", "not_stated"},
    "date": {"before", "after", "not_stated"},
    "yes_no": {"is", "not_stated"},
    "choice": {"is", "is_not", "not_stated"},
    "text": {"contains", "not_stated"},
    "list": {"contains", "not_stated"},
}


_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def strip_control_chars(text: str) -> str:
    """Remove control characters that Excel/XML files cannot hold."""
    return _CONTROL_CHARS.sub("", text)


def _check_no_control_chars(value: Any) -> None:
    if isinstance(value, str):
        if _CONTROL_CHARS.search(value):
            raise ValueError("text can't contain control characters")
    elif isinstance(value, dict):
        for v in value.values():
            _check_no_control_chars(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            _check_no_control_chars(v)


class FlagRule(BaseModel):
    """When an answer deserves a second look, decided by comparing values, not by a model."""

    when: Literal["above", "below", "before", "after", "is", "is_not", "contains", "not_stated"]
    value: str = Field(default="", max_length=80)
    note: str = Field(default="", max_length=200)

    @model_validator(mode="before")
    @classmethod
    def _no_control_chars(cls, data: Any) -> Any:
        _check_no_control_chars(data)
        return data


class Question(BaseModel):
    title: Short
    question: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1000)]
    answer_type: AnswerType = "text"
    unit: Annotated[str, StringConstraints(strip_whitespace=True, max_length=20)] = ""
    options: list[Short] = Field(default_factory=list, max_length=20)
    guidance: Annotated[str, StringConstraints(strip_whitespace=True, max_length=600)] = ""
    flag_rule: FlagRule | None = None

    @model_validator(mode="before")
    @classmethod
    def _no_control_chars(cls, data: Any) -> Any:
        _check_no_control_chars(data)
        return data

    @model_validator(mode="after")
    def _fits_together(self) -> Question:
        _check_no_control_chars(self.model_dump())
        self.options = list(dict.fromkeys(self.options)) if self.answer_type == "choice" else []
        if self.answer_type == "choice" and len(self.options) < 2:
            raise ValueError(f"“{self.title}” needs at least two choices")
        if self.answer_type != "number":
            self.unit = ""
        if self.flag_rule:
            check_rule(self.flag_rule, self.title, self.answer_type, self.unit, self.options)
        return self


def check_rule(rule: FlagRule, title: str, answer_type: str, unit: str, options: list[str]) -> None:
    if rule.when not in RULES_FOR[answer_type]:
        raise ValueError(f"The flag rule for “{title}” doesn't fit its kind of answer")
    if rule.when == "not_stated":
        rule.value = ""
    elif rule.when in ("above", "below", "before", "after", "is", "is_not"):
        try:
            parse_answer(rule.value, answer_type, unit, options)
        except ValueError as exc:
            raise ValueError(f"The flag rule for “{title}” needs a value: {exc}") from exc
    elif not rule.value.strip():
        raise ValueError(f"The flag rule for “{title}” needs a word to look for")
