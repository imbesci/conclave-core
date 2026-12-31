"""House calculators: the figures a calculator is required for, the record of each run, and the check of an answer.

An approved shared calculator can name the figures it is the house method for (`calculator_def.required_for`). An agent is
told to use it for them, and an answer that states one is checked against the runs before it is posted.

The check reads prose, so it is built to stay quiet when unsure: a figure counts as stated only when a number of the right
kind sits next to its name. It never holds an answer back.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable
from typing import Any

from fastapi import HTTPException

from session_svc.calculators.library import test_cases, text_cleaning

log = logging.getLogger(__name__)


MAX_FIGURES = 10


MAX_SHOWN_RUNS = 12


MAX_CITED_RUNS = 40


MAX_CHECKED_TEXT = 60_000


MAX_SENTENCE = 1_500


_FIGURE_DROP = re.compile(r"[^\w %/&().,'+-]+")


def clean_figures(raw: Iterable[Any] | None) -> list[str]:
    """Names of figures as they may be put in front of an agent. 422 when one can't be used."""
    out: list[str] = []
    for item in raw or []:
        name = " ".join(_FIGURE_DROP.sub(" ", str(item)).split())
        if not name:
            continue
        if not 3 <= len(name) <= 60 or len(name.split()) > 8 or not re.search(r"[^\W\d_]{2}", name):
            raise HTTPException(
                422,
                f"'{name[:60]}' can't be used as a figure's name: write it as people do, such as 'Net IRR' (3 to 60 characters)",
            )
        if key(name) not in {key(o) for o in out}:
            out.append(name)
    if len(out) > MAX_FIGURES:
        raise HTTPException(422, f"a calculator can be required for at most {MAX_FIGURES} figures")
    return out


key = test_cases.figure_key


def in_rank(rows: list[dict[str, Any]]) -> list[tuple[str, dict[str, Any]]]:
    """``(figure, calculator)`` for each required figure. The widest scope wins.

    A room's approval may come from one other member, so it must not replace what the firm or a division requires.
    """
    seen: set[str] = set()
    out = []
    for r in sorted(rows, key=lambda r: -text_cleaning.VALID_SCOPES.index(r["scope"])):
        if r["scope"] == "personal":
            continue
        for name in r.get("required_for") or []:
            if key(name) and key(name) not in seen:
                seen.add(key(name))
                out.append((name, r))
    return out
