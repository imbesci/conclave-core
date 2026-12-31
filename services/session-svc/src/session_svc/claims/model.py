"""Splits an answer into the claims worth checking, and checks each one against what the run read, by rule.

A claim is a sentence, a bullet or a table cell that has a figure, a date, quoted words, or a source named next to it.
Nothing here calls a model or the database, so the same answer and sources always give the same result.
"""

from __future__ import annotations

from typing import Literal

Verdict = Literal["supported", "calculated", "partial", "unsupported", "unchecked"]


PASSING: frozenset[str] = frozenset({"supported", "calculated"})


MAX_CLAIMS = 200


MAX_CLAIM_CHARS = 800
