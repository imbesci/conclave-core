from __future__ import annotations

import ast
import re

_SAFE_PRINT_DATE_RE = re.compile(
    r"(?<![$€£¥%\d.])\b(?:"
    r"(?:FY|CY)\s*\d{2,4}(?:[-/]\d{2,4})?|Q[1-4](?:\s*(?:19|20)\d{2})?|H[12](?:\s*(?:19|20)\d{2})?|(?:19|20)\d{2}"
    r"|(?:12|twelve)\s*months?"
    r"|\d{1,2}\s+(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sept?(?:ember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\.?\s+(?:19|20)\d{2}"
    r"|(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sept?(?:ember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\.?\s+\d{1,2},?\s+(?:19|20)\d{2}"
    r"|(?:IFRS|IAS|ASC|FASB|ISO|SOC|Rule)\s+\d{1,4}"
    r"|(?:top|bottom|first|last|tier|phase|step|stage|level|rank|tranche|class|part|section|table|sheet|page)\s+\d{1,3}"
    r"|(?:past|last|next|trailing|rolling|prior)\s+\d{1,3}[\s-]+(?:days?|weeks?|months?|quarters?|years?)"
    r"|\d{1,3}[\s-]+(?:day|week|month|quarter|year)"
    r")\b(?![$€£¥%\d.]|\s*[kmb]\b)",
    re.IGNORECASE,
)


_SAFE_PRINT_LIST_NUM_RE = re.compile(
    r"^\s*[1-9]\d?[.)](?=\s+(?!(?:million|billion|thousand|trillion|percent|pct|bps|m|mm|mn|b|bn|k|x)\b)[A-Z][a-z])"
)


def _str_has_suspicious_digits(text: str) -> bool:
    """True if string literal contains digits other than standalone calendar/fiscal tags (`2024`, `FY2025`, `Q1`)
    or a leading section/list prefix (`1. Revenue`, `2) EBITDA`)."""
    if not re.search(r"\d", text):
        return False
    stripped = _SAFE_PRINT_LIST_NUM_RE.sub(" ", text)
    stripped = _SAFE_PRINT_DATE_RE.sub(" ", stripped)
    return bool(re.search(r"\d", stripped))


_SANDBOX_MAX_STEPS = 10_000


_SQL_COMMENT_RE = re.compile(r"--[^\n]*|/\*.*?\*/", re.DOTALL)


_FMT_SPEC_MOD_RE = re.compile(
    r"%(?:\([^)]{1,64}\))?[#0\- +]{0,5}(?:\d{1,4}|\*)?(?:\.\d{1,4}|\.\*)?[hlL]?[diouxXeEfFgGcrsa%]"
)


_FMT_SPEC_BRACE_RE = re.compile(r"\{[^{}]{0,64}\}")


_SAFE_FSTR_SPEC_RE = re.compile(
    r"^(?:[ \t0]?[<>=^])?[+\- ]?#?0?(?:[1-9]\d?)?(?:[_,])?(?:\.\d{1,2})?[deEfFgGns%]?$"
)


_SAFE_COL_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


_SANDBOX_COL_SELECTOR_METHODS = frozenset(
    {
        "sort_values",
        "groupby",
        "group_by",
        "set_index",
        "drop",
        "drop_duplicates",
        "duplicated",
        "xs",
        "select",
        "select_dtypes",
        "filter",
        "pivot",
        "pivot_table",
        "melt",
        "merge",
        "join",
        "nlargest",
        "nsmallest",
        "dropna",
        "get_sheet_by_name",
        "value_counts",
        "stack",
        "unstack",
        "explode",
    }
)


_SANDBOX_SCALE_FUNCS = frozenset({"mul", "multiply", "div", "divide", "truediv", "true_divide"})


def _str_is_forged_label(text: str) -> bool:
    """M-2 / M-3: Allow clean column identifiers (`rev_2024`, `level_1`) and calendar tags (`FY2025`, `Q1`),
    while rejecting forged numeric labels (`$344.2M`, `344.2`, `1,234`, `344`)."""
    s = text.strip()
    if not s or not re.search(r"\d", s):
        return False
    if _SAFE_COL_IDENT_RE.match(s):
        return False
    return _str_has_suspicious_digits(s)


def _fmt_str_has_bad_digits(text: str, *, adj_left: bool = False, adj_right: bool = False) -> bool:
    """Block string-assembly digit stitching (`f'${n}44.2M'`, `'$%d44.2M' % n`, `'${}44.2M'.format(n)`)."""
    if adj_left and re.match(r"^(?:\d|\.\d)", text):
        return True
    if adj_right and re.search(r"(?:\d|\d\.)$", text):
        return True
    return _str_has_suspicious_digits(text)


def _is_pure_non_numeric_bucket_cb(cb_node: ast.AST) -> bool:
    """True when a groupby lambda returns only digit-free string bucket labels (e.g. ``lambda x: 'High' if x > 0 else 'Low'``)."""
    if not isinstance(cb_node, ast.Lambda):
        return False

    def _leaves_ok(expr: ast.AST) -> bool:
        if isinstance(expr, ast.Constant):
            return isinstance(expr.value, str) and not _str_has_suspicious_digits(expr.value)
        if isinstance(expr, ast.IfExp):
            return _leaves_ok(expr.body) and _leaves_ok(expr.orelse)
        return False

    return _leaves_ok(cb_node.body)
