from __future__ import annotations

import ast
import re
from decimal import Decimal, InvalidOperation

_SANDBOX_WRITE_METHODS = frozenset({"write_text", "write_bytes"})


def _num_literal(node: ast.AST) -> Decimal | None:
    if (
        isinstance(node, ast.Constant)
        and not isinstance(node.value, bool)
        and isinstance(node.value, (int, float))
    ):
        try:
            return Decimal(str(node.value))
        except InvalidOperation:
            return None
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        v = _num_literal(node.operand)
        return (-v if isinstance(node.op, ast.USub) else v) if v is not None else None
    return None


def _is_plain_str_decoration(node: ast.AST) -> bool:
    """Plain string literal or digit-free separator decoration like ``'=' * 40``."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
        for a, b in ((node.left, node.right), (node.right, node.left)):
            if isinstance(a, ast.Constant) and isinstance(a.value, str) and not re.search(r"\d", a.value):
                n = _num_literal(b)
                if n is not None and n == int(n) and 0 <= int(n) <= 200:
                    return True
    return False


def _is_empty_container(node: ast.AST) -> bool:
    if isinstance(node, (ast.List, ast.Dict, ast.Set)):
        return not (node.elts if isinstance(node, (ast.List, ast.Set)) else node.keys)
    if isinstance(node, ast.Call):
        fn = (
            node.func.id
            if isinstance(node.func, ast.Name)
            else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
        )
        if (
            isinstance(node.func, ast.Name)
            and fn in ("list", "dict", "set")
            and not node.args
            and not node.keywords
        ):
            return True
        if fn == "Counter" and not node.args and not node.keywords:
            return True
        if fn == "defaultdict" and not node.keywords and len(node.args) <= 1:
            if not node.args:
                return True
            a0 = node.args[0]
            if isinstance(a0, ast.Name) and a0.id in ("int", "float", "list", "dict", "set", "Decimal"):
                return True
            if isinstance(a0, ast.Constant) and a0.value is None:
                return True
            if (
                isinstance(a0, ast.Lambda)
                and not a0.args.args
                and (_num_literal(a0.body) == 0 or _is_empty_container(a0.body))
            ):
                return True
    return False


def _is_open_write(node: ast.Call, *, path_open: bool = False) -> bool:
    name = (
        node.func.id
        if isinstance(node.func, ast.Name)
        else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
    )
    if name in _SANDBOX_WRITE_METHODS:
        return True
    if name != "open":
        return False
    is_path_call = path_open or (
        isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Call)
        and (
            (
                isinstance(node.func.value.func, ast.Name)
                and node.func.value.func.id in ("Path", "PosixPath", "PurePath")
            )
            or (
                isinstance(node.func.value.func, ast.Attribute)
                and node.func.value.func.attr in ("Path", "PosixPath", "PurePath")
            )
        )
    )
    if is_path_call:
        mode_node = (
            node.args[0] if node.args else next((kw.value for kw in node.keywords if kw.arg == "mode"), None)
        )
    else:
        mode_node = (
            node.args[1]
            if len(node.args) >= 2
            else next((kw.value for kw in node.keywords if kw.arg == "mode"), None)
        )
    if mode_node is None:
        return False
    if not (isinstance(mode_node, ast.Constant) and isinstance(mode_node.value, str)):
        return True
    return not (set(mode_node.value) <= {"r", "b", "t", "U"})


def _root_name(node: ast.AST) -> str | None:
    cur: ast.AST = node
    while True:
        if isinstance(cur, (ast.Subscript, ast.Attribute)):
            cur = cur.value
        elif isinstance(cur, ast.Call) and isinstance(cur.func, ast.Attribute):
            cur = cur.func.value
        elif isinstance(cur, ast.IfExp):
            return _root_name(cur.body) or _root_name(cur.orelse)
        else:
            break
    return cur.id if isinstance(cur, ast.Name) else None


_SAFE_ADJ_UNIT_FIELDS = frozenset(
    {
        "unit",
        "units",
        "currency",
        "ccy",
        "curr",
        "suffix",
        "symbol",
        "sym",
        "scale",
        "uom",
    }
)


def _flatten_add_chain(node: ast.BinOp) -> list[ast.AST]:
    parts: list[ast.AST] = []
    stack: list[ast.AST] = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, ast.BinOp) and isinstance(cur.op, ast.Add):
            stack.append(cur.right)
            stack.append(cur.left)
        else:
            parts.append(cur)
    return parts
