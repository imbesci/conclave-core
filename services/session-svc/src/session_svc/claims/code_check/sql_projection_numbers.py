from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

from session_svc.claims.code_check.sql_rules import (
    _SQL_SCALE_NUMS,
    _SQL_TYPE_PREC_NAMES,
    _SQL_WINDOW_STR_INT_FUNCS,
)

SqlToken = tuple[str, str]

NO_TOKEN: SqlToken = ("", "")
COMMA = ("PUNCT", ",")
OPEN = ("PUNCT", "(")
CLOSE = ("PUNCT", ")")
COLON = ("PUNCT", ":")
MINUS = ("PUNCT", "-")

_QUANTILE_FUNCS = frozenset({"quantile", "quantile_cont", "quantile_disc"})
_PERCENTILE_FUNCS = frozenset({"percentile_cont", "percentile_disc"})
_MAX_SMALL_NUMBER = 1_000


def is_word(token: SqlToken, *words: str) -> bool:
    return token[0] == "IDENT" and token[1].lower() in words


def _is_small_number(text: str) -> bool:
    return text.isdigit() and 0 <= int(text) <= _MAX_SMALL_NUMBER


@dataclass
class OpenCall:
    """An open bracket: the function it belongs to, where it opened and which argument we are in."""

    function: str = ""
    start: int = -1
    argument: int = 0


@dataclass
class Projection:
    """The tokens between ``SELECT`` and ``FROM``, and what is open at the token being looked at."""

    tokens: Sequence[SqlToken]
    open_calls: list[OpenCall] = field(default_factory=list)
    cases: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.has_division = _tokens_in_divided_items(self.tokens)

    def at(self, index: int) -> SqlToken:
        return self.tokens[index] if 0 <= index < len(self.tokens) else NO_TOKEN

    @property
    def call(self) -> OpenCall:
        return self.open_calls[-1] if self.open_calls else OpenCall()

    @property
    def case_part(self) -> str:
        return self.cases[-1] if self.cases else ""


def _tokens_in_divided_items(tokens: Sequence[SqlToken]) -> list[bool]:
    """For each token, whether the column of the result that it belongs to is worked out with a division."""
    divided: list[bool] = []
    depth = 0
    start = 0
    has_division = False
    for index, token in enumerate(tokens):
        if token == OPEN:
            depth += 1
        elif token == CLOSE:
            depth -= 1
        elif token == ("PUNCT", "/"):
            has_division = True
        elif depth == 0 and token == COMMA:
            divided += [has_division] * (index - start) + [False]
            start = index + 1
            has_division = False
    return divided + [has_division] * (len(tokens) - start)


def number_is_harmless(sql: Projection, i: int) -> bool:
    """True when a number written in a projection cannot turn up as an invented figure in the result."""
    if (
        _is_placeholder_number(sql, i)
        or _is_in_condition(sql, i)
        or _is_frame_bound(sql, i)
        or _is_case_flag(sql, i)
        or _is_function_setting(sql, i)
    ):
        return True
    if sql.call.function in _SQL_WINDOW_STR_INT_FUNCS and sql.at(i - 1) == COMMA:
        if sql.call.function in ("lag", "lead") and sql.call.argument >= 2:
            return sql.at(i)[1] in ("0", "0.0")
        if _is_small_number(sql.at(i)[1]):
            return True
    return _is_type_precision(sql, i) or _is_one_minus_ratio(sql, i) or _is_unit_scale(sql, i)


def _is_placeholder_number(sql: Projection, i: int) -> bool:
    """``$1`` or ``:1``, but not ``a:1``."""
    return (
        sql.at(i - 1) in (("PUNCT", "$"), COLON)
        and sql.at(i)[1].isdigit()
        and sql.at(i - 2)[0] not in ("IDENT", "QIDENT", "STR")
    )


def _is_in_condition(sql: Projection, i: int) -> bool:
    """In ``case when yr = 2024`` or ``filter (where yr = 2024)``."""
    return sql.case_part == "when" or any(
        call.function == "filter" and is_word(sql.at(call.start + 1), "where") for call in sql.open_calls
    )


def _is_frame_bound(sql: Projection, i: int) -> bool:
    """``rows between 2 preceding and 1 following``."""
    return (
        sql.call.function == "over"
        and is_word(sql.at(i + 1), "preceding", "following")
        and _is_small_number(sql.at(i)[1])
    )


def _is_case_flag(sql: Projection, i: int) -> bool:
    """``then 1 else 0 end``."""
    return (
        sql.case_part in ("then", "else")
        and sql.at(i)[1] in ("0", "0.0", "1", "1.0")
        and is_word(sql.at(i - 1), "then", "else")
        and is_word(sql.at(i + 1), "when", "else", "end")
    )


def _is_function_setting(sql: Projection, i: int) -> bool:
    """The decimals of ``round``, the zero of ``coalesce``, ``count(1)`` and the fraction of a quantile."""
    text = sql.at(i)[1]
    call = sql.call
    around = (sql.at(i - 1), sql.at(i + 1))
    if call.function == "round" and around == (COMMA, CLOSE) and text in ("0", "1", "2", "3", "4", "5", "6"):
        return True
    if (
        call.function in ("coalesce", "ifnull", "nullif")
        and around == (COMMA, CLOSE)
        and text in ("0", "0.0")
    ):
        return True
    if call.function == "count" and around == (OPEN, CLOSE) and text in ("0", "1"):
        return True
    is_fraction = (call.function in _QUANTILE_FUNCS and call.argument >= 1) or (
        call.function in _PERCENTILE_FUNCS and call.argument == 0
    )
    return is_fraction and _is_between_0_and_1(text)


def _is_between_0_and_1(text: str) -> bool:
    try:
        return 0.0 <= float(text) <= 1.0
    except ValueError:
        return False


def _is_type_precision(sql: Projection, i: int) -> bool:
    """``cast(rev as decimal(10, 2))`` or ``rev::decimal(10, 2)``."""
    if sql.call.function not in _SQL_TYPE_PREC_NAMES or not _is_small_number(sql.at(i)[1]):
        return False
    before_type = sql.call.start - 2
    return is_word(sql.at(before_type), "as") or (
        sql.at(before_type) == COLON and sql.at(before_type - 1) == COLON
    )


def _is_one_minus_ratio(sql: Projection, i: int) -> bool:
    """``1 - cost / rev`` or ``rev / prev - 1``."""
    return (
        sql.at(i)[1] in ("1", "1.0")
        and sql.has_division[i]
        and (sql.at(i - 1) == MINUS or sql.at(i + 1) == MINUS)
    )


def _is_unit_scale(sql: Projection, i: int) -> bool:
    """``rev / 1e6`` or ``100 * margin``, unless it scales another number or is added to something."""
    if sql.at(i)[1].lower() not in _SQL_SCALE_NUMS:
        return False
    before, after = sql.at(i - 1), sql.at(i + 1)
    times = (("PUNCT", "*"), ("PUNCT", "/"))
    scales_left = before in times and sql.at(i - 2)[0] != "NUM"
    scales_right = after in times and sql.at(i + 2)[0] != "NUM"
    return (scales_left or scales_right) and before[1] not in ("+", "-") and after[1] not in ("+", "-")
