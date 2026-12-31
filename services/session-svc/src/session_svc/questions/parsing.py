from __future__ import annotations

import re
from decimal import Decimal, InvalidOperation
from typing import Any

from session_svc.questions.limits import _NUMBER, _UNSEEN


class BadQuestion(ValueError):
    """What is wrong with a question, worded for the agent that wrote it."""

    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = problems


class BadAnswer(ValueError):
    """Why an answer doesn't fit, worded for the person who gave it. ``question_id`` says where in a questionnaire."""

    def __init__(self, reason: str, question_id: str | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.question_id = question_id


def clean(value: Any, *, lines: bool = False) -> str:
    """Text as it may be shown. ``lines`` keeps line breaks."""
    if value is None or isinstance(value, (dict, list, bool)):
        return ""
    text = _UNSEEN.sub("", str(value).replace("\r\n", "\n").replace("\r", "\n"))
    if lines:
        return text.strip()
    return re.sub(r"\s+", " ", text).strip()


def _number(value: Any) -> Decimal | None:
    """A plain decimal number, or None. Never "12k", "1,000", "1e5" or a yes."""
    if isinstance(value, bool) or value is None:
        return None
    text = str(value).strip()
    if isinstance(value, float):
        try:
            text = format(Decimal(repr(value)), "f")
        except InvalidOperation:
            return None
    if not text.isascii() or len(text) > 40 or not _NUMBER.fullmatch(text):
        return None
    return Decimal(text)


def _plain(n: Decimal) -> str:
    """12.50 as "12.5", 100 as "100", never as "1E+2"."""
    text = format(n, "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return "0" if text in ("-0", "") else text


def _decimals(n: Decimal) -> int:
    return len(_plain(n).partition(".")[2])
