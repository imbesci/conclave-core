from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any

from session_svc.claims.code_check.sql_rules import (
    _SQL_SCALE_NUMS,
    _SQL_TYPE_PREC_NAMES,
    _SQL_WINDOW_STR_INT_FUNCS,
)
from session_svc.claims.code_check.strings import _str_is_forged_label

_SQL_NUMERIC_QIDENT_RE = re.compile(r"^[+\-]?(?:\d[\d_,]*(?:\.[\d_]*)?|\.\d[\d_]*)(?:[eE][+-]?[\d_]+)?$")


_SQL_YEAR_QIDENT_RE = re.compile(r"^(?:19|20)\d{2}$")


_SQL_QUANTILE_DATA_FUNCS = frozenset({"quantile", "quantile_cont", "quantile_disc"})


_SQL_PERCENTILE_ORDERED_FUNCS = frozenset({"percentile_cont", "percentile_disc"})


_SQL_STR_TO_INT_FUNCS = frozenset(
    {
        "unicode",
        "ascii",
        "ord",
        "codepoint",
        "length",
        "len",
        "strlen",
        "char_length",
        "character_length",
        "octet_length",
        "bit_length",
        "instr",
        "strpos",
        "position",
    }
)


_SQL_ZERO_ARG_CONST_FUNCS = frozenset({"pi", "e", "random", "rand"})


def _mark_divided_items(proj: Sequence[tuple[str, str]], n, item_has_div: list[bool]) -> None:
    cur_start = 0
    cur_div = False
    d_pre = 0
    for idx_d, (tk_d, tv_d) in enumerate(proj):
        if tk_d == "PUNCT" and tv_d == "(":
            d_pre += 1
        elif tk_d == "PUNCT" and tv_d == ")":
            d_pre -= 1
        elif tk_d == "PUNCT" and tv_d == "/":
            cur_div = True
        elif d_pre == 0 and tk_d == "PUNCT" and tv_d == ",":
            for k_d in range(cur_start, idx_d):
                item_has_div[k_d] = cur_div
            cur_start = idx_d + 1
            cur_div = False
    for k_d in range(cur_start, n):
        item_has_div[k_d] = cur_div


def _validate_sql_projection_tokens(
    proj: Sequence[tuple[str, str]],
    *,
    is_exists_subq: bool = False,
) -> tuple[bool, bool]:
    """H-1 + H-2 + H-4 + M-3 + Low 2 + Low 4: Validate a `SELECT` projection token slice.
    Blocks `QIDENT` numbers/forged aliases (`"1.27"`, `"Revenue $999.9M"`), `lag(rev, 1, 344)`, `unicode('d')`,
    named placeholders (`:fx`, `$fx`, `%(fx)s`, `@fx`), while allowing `SELECT *`, `EXISTS (SELECT 1 ...)`,
    `::decimal(10, 2)`, `filter (where yr = 2024)`, `quantile_cont(rev, 0.5)`, `rows between 2 preceding`."""
    if not proj:
        return False, False
    if is_exists_subq and (proj == [("NUM", "1")] or proj == [("PUNCT", "*")]):
        return True, False
    has_placeholder = False
    has_ident = False
    paren_fns: list[list[Any]] = []
    case_states: list[str] = []
    n = len(proj)
    item_has_div: list[bool] = [False] * n
    _mark_divided_items(proj, n, item_has_div)

    for i, (tk, tv) in enumerate(proj):
        tv_low = tv.lower() if tk == "IDENT" else ""
        if (
            (tk == "PUNCT" and tv == "?")
            or (tk == "PUNCT" and tv == "%" and i + 1 < n and proj[i + 1] == ("IDENT", "s"))
            or (
                tk == "PUNCT"
                and tv == "%"
                and i + 4 < n
                and proj[i + 1] == ("PUNCT", "(")
                and proj[i + 2][0] == "IDENT"
                and proj[i + 3] == ("PUNCT", ")")
                and proj[i + 4] == ("IDENT", "s")
            )
            or (
                tk == "PUNCT"
                and tv == ":"
                and (i == 0 or proj[i - 1] != ("PUNCT", ":"))
                and (i + 1 >= n or proj[i + 1] != ("PUNCT", ":"))
                and i + 1 < n
                and proj[i + 1][0] in ("IDENT", "NUM")
            )
            or (tk == "PUNCT" and tv == "$" and i + 1 < n and proj[i + 1][0] in ("IDENT", "NUM"))
            or (tk == "PUNCT" and tv == "@" and i + 1 < n and proj[i + 1][0] == "IDENT")
        ):
            if (
                tk == "PUNCT"
                and tv == ":"
                and (i == 0 or proj[i - 1] != ("PUNCT", ":"))
                and (i + 1 >= n or proj[i + 1] != ("PUNCT", ":"))
                and i > 0
                and proj[i - 1][0] in ("IDENT", "QIDENT", "STR")
            ):
                return False, has_placeholder
            has_placeholder = True
        if tk == "PUNCT" and tv == ",":
            if paren_fns:
                paren_fns[-1][2] += 1
            continue
        if tk == "PUNCT" and tv == "*":
            if (
                i == 0
                or proj[i - 1] in (("PUNCT", ","), ("PUNCT", "("), ("PUNCT", "."))
                or (proj[i - 1][0] == "IDENT" and proj[i - 1][1].lower() == "distinct")
            ):
                has_ident = True
            continue
        if tk == "STR":
            if any(fn in _SQL_STR_TO_INT_FUNCS for fn, _, _ in paren_fns):
                return False, has_placeholder
            if _str_is_forged_label(tv):
                return False, has_placeholder
            continue
        if tk == "IDENT":
            if tv_low in _SQL_ZERO_ARG_CONST_FUNCS and i + 1 < n and proj[i + 1] == ("PUNCT", "("):
                return False, has_placeholder
            if (
                tv_low in ("true", "false")
                and i + 2 < n
                and proj[i + 1] == ("PUNCT", ":")
                and proj[i + 2] == ("PUNCT", ":")
            ):
                return False, has_placeholder
            if tv_low == "case":
                case_states.append("case")
                continue
            if tv_low == "when" and case_states:
                case_states[-1] = "when"
                continue
            if tv_low == "then" and case_states:
                case_states[-1] = "then"
                continue
            if tv_low == "else" and case_states:
                case_states[-1] = "else"
                continue
            if tv_low == "end" and case_states:
                case_states.pop()
                continue
            if tv_low not in (
                "distinct",
                "all",
                "as",
                "and",
                "or",
                "not",
                "is",
                "null",
                "true",
                "false",
                "cast",
                "in",
                "between",
                "like",
                "ilike",
                "over",
                "partition",
                "by",
                "order",
                "asc",
                "desc",
                "filter",
                "within",
                "group",
                "where",
                "rows",
                "range",
                "preceding",
                "following",
                "current",
                "row",
                "unbounded",
            ):
                has_ident = True
            continue
        if tk == "QIDENT":
            tv_s = tv.strip()
            if _SQL_NUMERIC_QIDENT_RE.fullmatch(tv_s):
                prev_op = proj[i - 1] if i > 0 else ("", "")
                next_op = proj[i + 1] if i + 1 < n else ("", "")
                is_safe_year_col = (
                    bool(_SQL_YEAR_QIDENT_RE.fullmatch(tv_s))
                    and prev_op[1] not in ("*", "/", "+", "-")
                    and next_op[1] not in ("*", "/", "+", "-")
                )
                if not is_safe_year_col:
                    return False, has_placeholder
            elif _str_is_forged_label(tv):
                return False, has_placeholder
            has_ident = True
            continue
        if tk == "PUNCT" and tv == "(":
            prev_fn = proj[i - 1][1].lower() if (i > 0 and proj[i - 1][0] == "IDENT") else ""
            paren_fns.append([prev_fn, i, 0])
            continue
        if tk == "PUNCT" and tv == ")":
            if not paren_fns:
                return False, has_placeholder
            paren_fns.pop()
            continue
        if tk == "NUM":
            encl_fn, encl_open, arg_idx = (
                (paren_fns[-1][0], paren_fns[-1][1], paren_fns[-1][2]) if paren_fns else ("", -1, 0)
            )
            if (
                i > 0
                and proj[i - 1] in (("PUNCT", "$"), ("PUNCT", ":"))
                and tv.isdigit()
                and not (i >= 2 and proj[i - 2][0] in ("IDENT", "QIDENT", "STR"))
            ):
                continue
            if case_states and case_states[-1] == "when":
                continue
            if any(
                fn == "filter"
                and op_i + 1 < n
                and proj[op_i + 1][0] == "IDENT"
                and proj[op_i + 1][1].lower() == "where"
                for fn, op_i, _ in paren_fns
            ):
                continue
            if (
                encl_fn == "over"
                and i + 1 < n
                and proj[i + 1][0] == "IDENT"
                and proj[i + 1][1].lower() in ("preceding", "following")
                and tv.isdigit()
                and 0 <= int(tv) <= 1_000
            ):
                continue
            if case_states and case_states[-1] in ("then", "else") and tv in ("0", "0.0", "1", "1.0"):
                prev_is_kw = (
                    i > 0 and proj[i - 1][0] == "IDENT" and proj[i - 1][1].lower() in ("then", "else")
                )
                nxt_is_end = (
                    i + 1 < n
                    and proj[i + 1][0] == "IDENT"
                    and proj[i + 1][1].lower() in ("when", "else", "end")
                )
                if prev_is_kw and nxt_is_end:
                    continue
            if (
                encl_fn == "round"
                and tv in ("0", "1", "2", "3", "4", "5", "6")
                and i > 0
                and proj[i - 1] == ("PUNCT", ",")
                and i + 1 < n
                and proj[i + 1] == ("PUNCT", ")")
            ):
                continue
            if (
                encl_fn in ("coalesce", "ifnull", "nullif")
                and tv in ("0", "0.0")
                and i > 0
                and proj[i - 1] == ("PUNCT", ",")
                and i + 1 < n
                and proj[i + 1] == ("PUNCT", ")")
            ):
                continue
            if (
                encl_fn == "count"
                and tv in ("0", "1")
                and i > 0
                and proj[i - 1] == ("PUNCT", "(")
                and i + 1 < n
                and proj[i + 1] == ("PUNCT", ")")
            ):
                continue
            if (encl_fn in _SQL_QUANTILE_DATA_FUNCS and arg_idx >= 1) or (
                encl_fn in _SQL_PERCENTILE_ORDERED_FUNCS and arg_idx == 0
            ):
                try:
                    if 0.0 <= float(tv) <= 1.0:
                        continue
                except ValueError:
                    pass
            if encl_fn in _SQL_WINDOW_STR_INT_FUNCS and i > 0 and proj[i - 1] == ("PUNCT", ","):
                if encl_fn in ("lag", "lead") and arg_idx >= 2:
                    if tv in ("0", "0.0"):
                        continue
                    return False, has_placeholder
                if tv.isdigit() and 0 <= int(tv) <= 1_000:
                    continue
            if (
                encl_fn in _SQL_TYPE_PREC_NAMES
                and tv.isdigit()
                and 0 <= int(tv) <= 1_000
                and (
                    (
                        encl_open >= 2
                        and proj[encl_open - 2][0] == "IDENT"
                        and proj[encl_open - 2][1].lower() == "as"
                    )
                    or (
                        encl_open >= 3
                        and proj[encl_open - 2] == ("PUNCT", ":")
                        and proj[encl_open - 3] == ("PUNCT", ":")
                    )
                )
            ):
                continue
            if tv in ("1", "1.0") and item_has_div[i]:
                prev_t = proj[i - 1] if i > 0 else ("", "")
                next_t = proj[i + 1] if i + 1 < n else ("", "")
                if prev_t == ("PUNCT", "-") or next_t == ("PUNCT", "-"):
                    continue
            if tv.lower() in _SQL_SCALE_NUMS:
                prev_t = proj[i - 1] if i > 0 else ("", "")
                next_t = proj[i + 1] if i + 1 < n else ("", "")
                prev2_t = proj[i - 2] if i > 1 else ("", "")
                next2_t = proj[i + 2] if i + 2 < n else ("", "")
                ok_left_mul = prev_t[0] == "PUNCT" and prev_t[1] in ("*", "/") and prev2_t[0] != "NUM"
                ok_right_mul = next_t[0] == "PUNCT" and next_t[1] in ("*", "/") and next2_t[0] != "NUM"
                if (
                    (ok_left_mul or ok_right_mul)
                    and prev_t[1] not in ("+", "-")
                    and next_t[1] not in ("+", "-")
                ):
                    continue
            return False, has_placeholder
    if paren_fns or case_states or not has_ident:
        return False, has_placeholder
    return True, has_placeholder
