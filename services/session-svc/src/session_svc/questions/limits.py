"""The nine kinds of question an agent can ask: what a good one looks like, what a good answer looks like, and both in
words. No database here.

An agent writes a question as one flat object, and smaller models write it loosely: numbers as text, one option where a
list is meant. ``read_question`` forgives what has only one meaning and refuses the rest with a list of problems the
model can put right by itself. What it returns is what the card shows, with ids for options so that an answer names
something that exists.

An answer is one of:
  yes_no        {"yes": true}
  pick_one      {"option": "o1"} or {"other": "…"}
  compare       the same as pick_one
  pick_several  {"options": ["o1", "o3"], "other": "…"}
  rank          {"order": ["o2", "o1"]}
  text          {"text": "…"}
  number        {"number": "12.5"}
  assumptions   {"items": [{"id": "a1", "keep": true}, {"id": "a2", "correction": "…"}]}
  questionnaire {"answers": {"q1": {…}, "q2": {…}}}
and for each of them {"you_decide": true}.
"""

from __future__ import annotations

import re
from decimal import Decimal

KINDS = (
    "yes_no",
    "pick_one",
    "pick_several",
    "rank",
    "compare",
    "text",
    "number",
    "assumptions",
    "questionnaire",
)


OPTION_LIMITS = {"pick_one": (2, 8), "pick_several": (2, 12), "rank": (2, 8), "compare": (2, 4)}


MAX_POINTS = 8


MAX_ASSUMPTIONS = 10


QUESTIONNAIRE_LIMITS = (2, 8)


SHORT_TEXT, LONG_TEXT, MAX_TEXT = 200, 4000, 5000


MAX_OTHER = 1000


MAX_DECIMALS = 6


MAX_NUMBER = Decimal(10) ** 15


MAX_PROBLEMS = 8


_UNSEEN = re.compile(
    r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u115f\u1160\u200b\u200e\u200f\u2028-\u202e\u2060-\u2069\u2800\u3164\ufeff\uffa0"
    r"\ud800-\udfff\U000e0000-\U000e007f]"
)


_NUMBER = re.compile(r"[+-]?(\d+(\.\d*)?|\.\d+)")
