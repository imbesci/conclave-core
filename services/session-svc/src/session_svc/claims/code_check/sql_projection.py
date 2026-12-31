from __future__ import annotations

import re
from collections.abc import Sequence

from session_svc.claims.code_check.sql_projection_numbers import (
    CLOSE,
    COLON,
    COMMA,
    OPEN,
    OpenCall,
    Projection,
    SqlToken,
    is_word,
    number_is_harmless,
)
from session_svc.claims.code_check.strings import _str_is_forged_label

_NUMERIC_NAME_RE = re.compile(r"^[+\-]?(?:\d[\d_,]*(?:\.[\d_]*)?|\.\d[\d_]*)(?:[eE][+-]?[\d_]+)?$")
_YEAR_NAME_RE = re.compile(r"^(?:19|20)\d{2}$")

_STR_TO_INT_FUNCS = frozenset(
    "unicode ascii ord codepoint length len strlen char_length character_length octet_length bit_length instr"
    " strpos position".split()
)
_CONSTANT_FUNCS = frozenset({"pi", "e", "random", "rand"})
_WORDS_THAT_NAME_NO_COLUMN = frozenset(
    "distinct all as and or not is null true false cast in between like ilike over partition by order asc desc"
    " filter within group where rows range preceding following current row unbounded".split()
)


class _Refused(Exception):
    """The projection could print a figure that is not in the data."""


class _ProjectionCheck:
    def __init__(self, tokens: Sequence[SqlToken]) -> None:
        self.sql = Projection(tokens)
        self.has_placeholder = False
        self.names_a_column = False

    def run(self) -> bool:
        try:
            for i, (kind, _text) in enumerate(self.sql.tokens):
                if self._is_placeholder(i):
                    self.has_placeholder = True
                if kind == "PUNCT":
                    self._check_punctuation(i)
                elif kind == "STR":
                    self._check_string(i)
                elif kind == "IDENT":
                    self._check_word(i)
                elif kind == "QIDENT":
                    self._check_quoted_name(i)
                elif kind == "NUM" and not number_is_harmless(self.sql, i):
                    raise _Refused
        except _Refused:
            return False
        return not self.sql.open_calls and not self.sql.cases and self.names_a_column

    def _is_placeholder(self, i: int) -> bool:
        """``?``, ``%s``, ``%(fx)s``, ``:fx``, ``$fx`` or ``@fx``. ``name:fx`` is refused."""
        at = self.sql.at
        kind, mark = at(i)
        if kind != "PUNCT":
            return False
        if mark == ":":
            if at(i - 1) == COLON or at(i + 1)[0] not in ("IDENT", "NUM"):
                return False
            if at(i - 1)[0] in ("IDENT", "QIDENT", "STR"):
                raise _Refused
            return True
        if mark == "%":
            is_named = at(i + 1) == OPEN and at(i + 2)[0] == "IDENT" and at(i + 3) == CLOSE
            return at(i + 1) == ("IDENT", "s") or (is_named and at(i + 4) == ("IDENT", "s"))
        return (
            mark == "?"
            or (mark == "$" and at(i + 1)[0] in ("IDENT", "NUM"))
            or (mark == "@" and at(i + 1)[0] == "IDENT")
        )

    def _check_punctuation(self, i: int) -> None:
        sql = self.sql
        token, before = sql.at(i), sql.at(i - 1)
        if token == COMMA and sql.open_calls:
            sql.open_calls[-1].argument += 1
        elif token == ("PUNCT", "*"):
            if i == 0 or before in (COMMA, OPEN, ("PUNCT", ".")) or is_word(before, "distinct"):
                self.names_a_column = True
        elif token == OPEN:
            function = before[1].lower() if before[0] == "IDENT" else ""
            sql.open_calls.append(OpenCall(function, i))
        elif token == CLOSE:
            if not sql.open_calls:
                raise _Refused
            sql.open_calls.pop()

    def _check_string(self, i: int) -> None:
        turns_into_number = any(call.function in _STR_TO_INT_FUNCS for call in self.sql.open_calls)
        if turns_into_number or _str_is_forged_label(self.sql.at(i)[1]):
            raise _Refused

    def _check_word(self, i: int) -> None:
        sql = self.sql
        word = sql.at(i)[1].lower()
        if word in _CONSTANT_FUNCS and sql.at(i + 1) == OPEN:
            raise _Refused
        if word in ("true", "false") and sql.at(i + 1) == COLON and sql.at(i + 2) == COLON:
            raise _Refused
        if word == "case":
            sql.cases.append("case")
        elif word in ("when", "then", "else") and sql.cases:
            sql.cases[-1] = word
        elif word == "end" and sql.cases:
            sql.cases.pop()
        elif word not in _WORDS_THAT_NAME_NO_COLUMN:
            self.names_a_column = True

    def _check_quoted_name(self, i: int) -> None:
        """A quoted name may not be a number in disguise, apart from a year used as a column of its own."""
        text = self.sql.at(i)[1]
        name = text.strip()
        if _NUMERIC_NAME_RE.fullmatch(name):
            operators = ("*", "/", "+", "-")
            is_calculated_with = self.sql.at(i - 1)[1] in operators or self.sql.at(i + 1)[1] in operators
            if not _YEAR_NAME_RE.fullmatch(name) or is_calculated_with:
                raise _Refused
        elif _str_is_forged_label(text):
            raise _Refused
        self.names_a_column = True


def _validate_sql_projection_tokens(
    proj: Sequence[SqlToken], *, is_exists_subq: bool = False
) -> tuple[bool, bool]:
    """Check the tokens of a `SELECT` projection: whether it can only show figures from the data, and whether it has a
    placeholder. Blocks quoted numbers and forged aliases (`"1.27"`, `"Revenue $999.9M"`), `lag(rev, 1, 344)` and
    `unicode('d')`, while allowing `SELECT *`, `EXISTS (SELECT 1 ...)`, `::decimal(10, 2)`,
    `filter (where yr = 2024)`, `quantile_cont(rev, 0.5)` and `rows between 2 preceding`."""
    if not proj:
        return False, False
    if is_exists_subq and (proj == [("NUM", "1")] or proj == [("PUNCT", "*")]):
        return True, False
    check = _ProjectionCheck(proj)
    return check.run(), check.has_placeholder
