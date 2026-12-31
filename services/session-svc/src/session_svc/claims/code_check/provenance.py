from __future__ import annotations

import ast
from collections.abc import Sequence

from session_svc.claims.code_check.flow.sandbox_flow import _SandboxFlow
from session_svc.claims.code_check.python_rules.forbidden import _SANDBOX_FORBIDDEN, _SANDBOX_FORBIDDEN_ATTRS
from session_svc.claims.code_check.python_rules.loaders import _SANDBOX_LOADERS
from session_svc.claims.code_check.syntax import _is_open_write
from session_svc.claims.evidence.figures import Figure, figures_in, matching_figures


def _sandbox_code_provenance_ok(code: str, part: Figure | None, *, deadline: float | None = None) -> bool:
    """True only when sandbox code shows a clean data-flow path from loaded data to every printed figure."""
    if not code or not code.strip():
        return False
    if part is not None and matching_figures(part, figures_in(code)):
        return False
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    if not tree.body:
        return False
    direct_stmt_calls: set[int] = set()
    direct_out_func_ids: set[int] = set()

    def _collect_stmt_calls(stmts: Sequence[ast.stmt]) -> None:
        for st in stmts:
            if isinstance(st, ast.Expr) and isinstance(st.value, ast.Call):
                direct_stmt_calls.add(id(st.value))
                direct_out_func_ids.add(id(st.value.func))
            elif isinstance(st, ast.FunctionDef):
                _collect_stmt_calls(st.body)
            elif isinstance(st, (ast.If, ast.For)):
                _collect_stmt_calls(st.body)
                _collect_stmt_calls(st.orelse)
            elif isinstance(st, ast.With):
                _collect_stmt_calls(st.body)
            elif isinstance(st, ast.Try):
                _collect_stmt_calls(st.body)
                for h in st.handlers:
                    _collect_stmt_calls(h.body)
                _collect_stmt_calls(st.orelse)
                _collect_stmt_calls(st.finalbody)

    _collect_stmt_calls(tree.body)
    allowed_flush_std_ids: set[int] = set()
    allowed_direct_opt_func_ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if (
                node.func.attr == "flush"
                and not node.args
                and not node.keywords
                and isinstance(node.func.value, ast.Attribute)
                and node.func.value.attr in ("stdout", "stderr")
            ):
                allowed_flush_std_ids.add(id(node.func.value))
            elif node.func.attr in ("set_option", "option_context"):
                allowed_direct_opt_func_ids.add(id(node.func))
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Name)
            and node.id in ("print", "display")
            and id(node) not in direct_out_func_ids
        ):
            return False
        if isinstance(node, ast.Call):
            fn = (
                node.func.id
                if isinstance(node.func, ast.Name)
                else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
            )
            if fn in _SANDBOX_FORBIDDEN or _is_open_write(node):
                return False
            is_out_call = (isinstance(node.func, ast.Name) and node.func.id in ("print", "display")) or (
                isinstance(node.func, ast.Attribute) and node.func.attr in ("write", "display")
            )
            if is_out_call and id(node) not in direct_stmt_calls:
                return False
        elif isinstance(node, ast.Attribute):
            if (
                node.attr in _SANDBOX_FORBIDDEN_ATTRS
                and id(node) not in allowed_flush_std_ids
                and id(node) not in allowed_direct_opt_func_ids
            ) or (node.attr.startswith("__") and node.attr.endswith("__")):
                return False
            if isinstance(getattr(node, "ctx", None), (ast.Store, ast.Del)) and node.attr in _SANDBOX_LOADERS:
                return False
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            mod = getattr(node, "module", None) or ""
            blocked_mods = (
                "unittest",
                "types",
                "importlib",
                "builtins",
                "pprint",
                "logging",
                "subprocess",
                "rich",
                "click",
                "typer",
                "ctypes",
                "shutil",
                "timeit",
                "code",
                "runpy",
                "pdb",
                "bdb",
                "doctest",
                "inspect",
                "gc",
                "traceback",
                "faulthandler",
                "webbrowser",
                "http",
                "urllib",
                "socket",
                "ftplib",
                "smtplib",
                "telnetlib",
                "ssl",
                "multiprocessing",
                "threading",
                "concurrent",
                "asyncio",
                "signal",
                "marshal",
                "pty",
                "tty",
                "termios",
                "curses",
                "readline",
                "rlcompleter",
                "codeop",
                "compileall",
                "py_compile",
            )
            if any(mod == bm or mod.startswith(f"{bm}.") for bm in blocked_mods):
                return False
            for alias in node.names:
                aname = alias.name
                if (
                    aname
                    in (
                        "*",
                        "unittest",
                        "mock",
                        "SimpleNamespace",
                        "modules",
                        "builtins",
                        "pprint",
                        "pformat",
                        "stdout",
                        "stderr",
                        "logging",
                        "subprocess",
                        "rich",
                        "click",
                        "typer",
                        "ctypes",
                        "shutil",
                        "input",
                    )
                    or aname.startswith("unittest.")
                    or (
                        mod in ("os", "posix", "sys", "io", "_io")
                        and aname
                        in ("write", "writev", "pwrite", "fdopen", "system", "popen", "execv", "spawnv")
                    )
                ):
                    return False
        elif isinstance(node, (ast.Global, ast.Nonlocal, ast.ClassDef, ast.AsyncFunctionDef)):
            return False
    flow = _SandboxFlow()
    flow.budget = [0, deadline]
    try:
        for idx, stmt in enumerate(tree.body):
            flow._exec_stmt(stmt, is_last=(idx == len(tree.body) - 1))
            if flow.rejected:
                return False
    except (RecursionError, MemoryError):
        return False
    return flow.has_tainted_output
