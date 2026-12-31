from __future__ import annotations

import ast
import re
import time
from collections.abc import Sequence
from decimal import Decimal
from typing import Any

from session_svc.claims.code_check.export_paths import (
    _FORBIDDEN_EXPORT_SEGMENTS,
    _SANDBOX_EXPORT_METHODS,
    _SANDBOX_SAFE_INPLACE_METHODS,
    _SANDBOX_STR_OR_EXPORT_METHODS,
    _SQL_UNIT_ALIAS_RE,
    _is_safe_export_path_str,
)
from session_svc.claims.code_check.python_methods import (
    _SANDBOX_INPLACE_ARG0_FUNCS,
    _SANDBOX_SAFE_READ_METHODS,
    _SANDBOX_STRICT_MUTATOR_ATTRS,
)
from session_svc.claims.code_check.python_rules import (
    _PY_BUILTINS,
    _SAFE_PANDAS_DISPLAY_ATTRS,
    _SAFE_PANDAS_OPTION_KEYS,
    _SANDBOX_FILTER_PREDICATE_METHODS,
    _SANDBOX_FORBIDDEN,
    _SANDBOX_FORBIDDEN_ATTRS,
    _SANDBOX_LOADERS,
    _SANDBOX_MUTATING_METHODS,
    _SANDBOX_PLOT_MODULES,
    _SANDBOX_RATE_SCALES,
    _SANDBOX_SAFE_BUILTINS,
    _SANDBOX_SAFE_CALL_MODULES,
    _SANDBOX_SAFE_KWARGS,
    _SANDBOX_SAFE_MAP_BUILTINS,
    _SANDBOX_SAFE_OS_FUNCS,
    _SANDBOX_SAFE_OS_PATH_FUNCS,
    _SANDBOX_SAFE_PLOT_CALLS,
    _SANDBOX_SAFE_UNT_METHODS,
    _SANDBOX_SAFE_WARNINGS_FUNCS,
    _SANDBOX_SAFE_WITH_CALLS,
    _SANDBOX_SCALES,
    _SANDBOX_STRINGIO,
    _SANDBOX_VOID_PLOT_CALLS,
    _TRUSTED_LOADER_MODULES,
    _USABLE_TAINT,
    _Taint,
)
from session_svc.claims.code_check.sql_literals import _SQL_INLINE_FROM_FUNCS
from session_svc.claims.code_check.sql_projection import _validate_sql_projection_tokens
from session_svc.claims.code_check.sql_rules import (
    _SQL_CLAUSE_STOPS,
    _SQL_FILE_PATH_RE,
    _SQL_FORBIDDEN_KEYWORDS,
    _SQL_JOIN_MODIFIERS,
    _SQL_SAFE_FILE_FUNCS,
)
from session_svc.claims.code_check.sql_sources import _sql_matching_paren
from session_svc.claims.code_check.sql_tokens import _tokenize_sql
from session_svc.claims.code_check.strings import (
    _FMT_SPEC_BRACE_RE,
    _FMT_SPEC_MOD_RE,
    _SAFE_FSTR_SPEC_RE,
    _SANDBOX_COL_SELECTOR_METHODS,
    _SANDBOX_MAX_STEPS,
    _SANDBOX_SCALE_FUNCS,
    _fmt_str_has_bad_digits,
    _is_pure_non_numeric_bucket_cb,
    _str_has_suspicious_digits,
    _str_is_forged_label,
)
from session_svc.claims.code_check.syntax import (
    _SAFE_ADJ_UNIT_FIELDS,
    _flatten_add_chain,
    _is_empty_container,
    _is_open_write,
    _is_plain_str_decoration,
    _num_literal,
    _root_name,
)


def _extract_const_sql_str(node: ast.AST, flow: _SandboxFlow | None = None) -> str | None:
    """Resolve a SQL query from a string constant, literal `+` concat, or `flow.sql_str_vars` variable (M-2)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name) and flow is not None:
        return flow.sql_str_vars.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        ls = _extract_const_sql_str(node.left, flow)
        rs = _extract_const_sql_str(node.right, flow)
        if ls is not None and rs is not None and len(ls) + len(rs) <= 8_192:
            return ls + rs
    return None


def _validate_sql_from_tokens(
    toks: Sequence[tuple[str, str]],
    *,
    cte_names: frozenset[str],
    flow: _SandboxFlow | None,
    is_duckdb: bool,
    is_mod_duckdb: bool,
) -> bool:
    """H-1: Walk EVERY top-level table source in a `FROM` clause using balanced parenthesis tracking (never truncating
    at the first `)` and never eating comma-separated sources after `ON ...`)!"""
    n = len(toks)
    if n == 0:
        return False
    items: list[list[tuple[str, str]]] = []
    cur: list[tuple[str, str]] = []
    i = 0
    depth = 0
    while i < n:
        tk, tv = toks[i]
        tv_low = tv.lower() if tk == "IDENT" else ""
        if tk == "PUNCT" and tv == "(":
            depth += 1
            cur.append(toks[i])
            i += 1
            continue
        if tk == "PUNCT" and tv == ")":
            depth -= 1
            if depth < 0:
                return False
            cur.append(toks[i])
            i += 1
            continue
        if depth == 0 and tk == "PUNCT" and tv == ",":
            items.append(cur)
            cur = []
            i += 1
            continue
        if depth == 0 and tk == "IDENT" and tv_low == "join":
            items.append(cur)
            cur = []
            i += 1
            continue
        if depth == 0 and tk == "IDENT" and tv_low == "on":
            i += 1
            on_d = 0
            while i < n:
                ok, ov = toks[i]
                if ok == "PUNCT" and ov == "(":
                    on_d += 1
                elif ok == "PUNCT" and ov == ")":
                    on_d -= 1
                    if on_d < 0:
                        return False
                elif on_d == 0 and (
                    (ok == "PUNCT" and ov == ",") or (ok == "IDENT" and ov.lower() == "join")
                ):
                    break
                i += 1
            continue
        if depth == 0 and tk == "IDENT" and tv_low == "using" and i + 1 < n and toks[i + 1] == ("PUNCT", "("):
            close_u = _sql_matching_paren(toks, i + 1)
            if close_u < 0:
                return False
            i = close_u + 1
            continue
        cur.append(toks[i])
        i += 1
    if depth != 0:
        return False
    items.append(cur)

    saw_item = False
    for raw_item in items:
        item = list(raw_item)
        while item and item[0][0] == "IDENT" and item[0][1].lower() in _SQL_JOIN_MODIFIERS:
            item.pop(0)
        while item and item[-1][0] == "IDENT" and item[-1][1].lower() in _SQL_JOIN_MODIFIERS:
            item.pop()
        if not item:
            continue
        saw_item = True
        k0, v0 = item[0]
        if k0 == "PUNCT" and v0 == "(":
            close_p = _sql_matching_paren(item, 0)
            if close_p < 0 or close_p <= 1:
                return False
            inner_k, inner_v = item[1]
            if not (inner_k == "IDENT" and inner_v.lower() in ("select", "with")):
                return False
            tail = item[close_p + 1 :]
            if tail and tail[0][0] == "IDENT" and tail[0][1].lower() == "as":
                tail = tail[1:]
            if tail:
                if tail[0][0] not in ("IDENT", "QIDENT"):
                    return False
                tail = tail[1:]
                if tail and (tail[0] != ("PUNCT", "(") or _sql_matching_paren(tail, 0) != len(tail) - 1):
                    return False
            continue
        if k0 == "STR":
            fpath = v0.strip()
            if not fpath or fpath.startswith(("{", "[", "<")) or not _SQL_FILE_PATH_RE.search(fpath):
                return False
            if flow is not None and flow.has_exported_file:
                return False
            tail = item[1:]
            if tail and tail[0][0] == "IDENT" and tail[0][1].lower() == "as":
                tail = tail[1:]
            if len(tail) > 1 or (tail and tail[0][0] not in ("IDENT", "QIDENT")):
                return False
            continue
        if k0 in ("IDENT", "QIDENT") and len(item) >= 2 and item[1] == ("PUNCT", "("):
            close_f = _sql_matching_paren(item, 1)
            if close_f < 0:
                return False
            if v0.lower() not in _SQL_SAFE_FILE_FUNCS:
                return False
            fargs = item[2:close_f]
            if not fargs or fargs[0][0] != "STR":
                return False
            fpath = fargs[0][1].strip()
            if not fpath or fpath.startswith(("{", "[", "<")) or not _SQL_FILE_PATH_RE.search(fpath):
                return False
            fi = 1
            while fi < len(fargs):
                if (
                    fi + 3 >= len(fargs)
                    or fargs[fi] != ("PUNCT", ",")
                    or fargs[fi + 1][0] != "IDENT"
                    or fargs[fi + 2] != ("PUNCT", "=")
                ):
                    return False
                vk, vv = fargs[fi + 3]
                if vk == "STR":
                    if _str_has_suspicious_digits(vv):
                        return False
                elif not (vk == "IDENT" and vv.lower() in ("true", "false")):
                    return False
                fi += 4
            if flow is not None and flow.has_exported_file:
                return False
            tail = item[close_f + 1 :]
            if tail and tail[0][0] == "IDENT" and tail[0][1].lower() == "as":
                tail = tail[1:]
            if len(tail) > 1 or (tail and tail[0][0] not in ("IDENT", "QIDENT")):
                return False
            continue
        if k0 not in ("IDENT", "QIDENT"):
            return False
        tbl_parts = [v0]
        ti = 1
        while ti + 1 < len(item) and item[ti] == ("PUNCT", ".") and item[ti + 1][0] in ("IDENT", "QIDENT"):
            tbl_parts.append(item[ti + 1][1])
            ti += 2
        tail = item[ti:]
        if tail and tail[0][0] == "IDENT" and tail[0][1].lower() == "as":
            tail = tail[1:]
        if len(tail) > 1 or (tail and tail[0][0] not in ("IDENT", "QIDENT")):
            return False
        tbl_name = ".".join(tbl_parts)
        if len(tbl_parts) == 1 and tbl_name.lower() in cte_names:
            continue
        if is_mod_duckdb:
            if flow is None or "." in tbl_name or flow.taint.get(tbl_name) not in _USABLE_TAINT:
                return False
        elif is_duckdb and flow is not None:
            last_part = tbl_parts[-1]
            if (tbl_name in flow.assigned and flow.taint.get(tbl_name) not in _USABLE_TAINT) or (
                last_part in flow.assigned and flow.taint.get(last_part) not in _USABLE_TAINT
            ):
                return False
    return saw_item


def _is_safe_sql_literal(
    node: ast.AST,
    *,
    flow: _SandboxFlow | None = None,
    is_duckdb: bool = False,
    is_mod_duckdb: bool = False,
) -> tuple[bool, str, bool]:
    """H-1 + H-2 + H-3 + H-4 + M-3: Real quote-aware tokenized SQL validator with strict lexical CTE scoping,
    universal DuckDB `FROM`-first & `TABLE <name>` rejection (including after `UNION [ALL]`/`INTERSECT`/`EXCEPT`!),
    named placeholder detection (`:fx`/`$fx`/`%(fx)s`), and safe analyst SQL support."""
    raw_q = _extract_const_sql_str(node, flow)
    if raw_q is None or len(raw_q) > 8_192:
        return False, "", False
    toks = _tokenize_sql(raw_q)
    if not toks:
        return False, "", False
    while toks and toks[-1] == ("PUNCT", ";"):
        toks.pop()
    if not toks or any(t == ("PUNCT", ";") for t in toks):
        return False, "", False
    if toks[0][0] != "IDENT" or toks[0][1].lower() not in ("with", "select"):
        return False, "", False
    all_clause_from_indices: set[int] = set()
    scan_parens: list[str] = []
    for idx_t, (tk, tv) in enumerate(toks):
        if tk == "PUNCT" and tv == "(":
            pfn = toks[idx_t - 1][1].lower() if (idx_t > 0 and toks[idx_t - 1][0] == "IDENT") else ""
            scan_parens.append(pfn)
        elif tk == "PUNCT" and tv == ")":
            if scan_parens:
                scan_parens.pop()
        elif tk == "IDENT":
            tv_l = tv.lower()
            if tv_l in _SQL_FORBIDDEN_KEYWORDS or tv_l == "table":
                return False, "", False
            if tv_l == "from":
                if (
                    idx_t == 0
                    or toks[idx_t - 1] == ("PUNCT", "(")
                    or (
                        toks[idx_t - 1][0] == "IDENT"
                        and toks[idx_t - 1][1].lower() in ("union", "intersect", "except", "all", "distinct")
                    )
                ):
                    return False, "", False
                if not (scan_parens and scan_parens[-1] in _SQL_INLINE_FROM_FUNCS):
                    all_clause_from_indices.add(idx_t)

    cte_defs: list[tuple[str, int, int]] = []
    is_recursive_with = False
    if toks[0][0] == "IDENT" and toks[0][1].lower() == "with":
        ci = 1
        if ci < len(toks) and toks[ci][0] == "IDENT" and toks[ci][1].lower() == "recursive":
            is_recursive_with = True
            ci += 1
        while ci < len(toks):
            if toks[ci][0] not in ("IDENT", "QIDENT"):
                return False, "", False
            cname = toks[ci][1].lower()
            ci += 1
            if ci < len(toks) and toks[ci] == ("PUNCT", "("):
                end_cols = _sql_matching_paren(toks, ci)
                if end_cols < 0:
                    return False, "", False
                ci = end_cols + 1
            if ci >= len(toks) or not (toks[ci][0] == "IDENT" and toks[ci][1].lower() == "as"):
                return False, "", False
            ci += 1
            if ci < len(toks) and toks[ci][0] == "IDENT" and toks[ci][1].lower() in ("not", "materialized"):
                if toks[ci][1].lower() == "not":
                    ci += 1
                if ci < len(toks) and toks[ci][0] == "IDENT" and toks[ci][1].lower() == "materialized":
                    ci += 1
            if ci >= len(toks) or toks[ci] != ("PUNCT", "("):
                return False, "", False
            end_cte = _sql_matching_paren(toks, ci)
            if end_cte < 0:
                return False, "", False
            cte_defs.append((cname, ci, end_cte))
            ci = end_cte + 1
            if ci < len(toks) and toks[ci] == ("PUNCT", ","):
                ci += 1
                continue
            break

    sel_indices = [i for i, (tk, tv) in enumerate(toks) if tk == "IDENT" and tv.lower() == "select"]
    if not sel_indices:
        return False, "", False
    any_proj_ph = False
    matched_from_indices: set[int] = set()
    for s_idx in sel_indices:
        vis_ctes: set[str] = set()
        for cname, c_lo, c_hi in cte_defs:
            if c_hi < s_idx or (
                is_recursive_with
                and c_lo < s_idx < c_hi
                and any(
                    toks[u][0] == "IDENT" and toks[u][1].lower() == "union" for u in range(c_lo + 1, s_idx)
                )
                and not (
                    is_duckdb
                    and flow is not None
                    and any(
                        k.lower() == cname and flow.taint.get(k) not in _USABLE_TAINT for k in flow.assigned
                    )
                )
            ):
                vis_ctes.add(cname)
        depth = 0
        from_idx = -1
        from_end = len(toks)
        j = s_idx + 1
        while j < len(toks):
            tk, tv = toks[j]
            if tk == "PUNCT" and tv == "(":
                depth += 1
            elif tk == "PUNCT" and tv == ")":
                if depth == 0:
                    from_end = j
                    break
                depth -= 1
            elif depth == 0 and tk == "IDENT":
                tv_low = tv.lower()
                if from_idx < 0 and tv_low == "from":
                    from_idx = j
                elif (
                    tv_low == "group"
                    and j > s_idx + 1
                    and toks[j - 1][0] == "IDENT"
                    and toks[j - 1][1].lower() == "within"
                ):
                    pass
                elif from_idx >= 0 and tv_low in _SQL_CLAUSE_STOPS:
                    from_end = j
                    break
                elif from_idx < 0 and tv_low in _SQL_CLAUSE_STOPS:
                    return False, "", False
            j += 1
        if from_idx < 0:
            return False, "", False
        matched_from_indices.add(from_idx)
        proj_toks = toks[s_idx + 1 : from_idx]
        from_toks = toks[from_idx + 1 : from_end]
        if not _validate_sql_from_tokens(
            from_toks,
            cte_names=frozenset(vis_ctes),
            flow=flow,
            is_duckdb=is_duckdb,
            is_mod_duckdb=is_mod_duckdb,
        ):
            return False, "", False
        is_exists_subq = (
            s_idx >= 2
            and toks[s_idx - 1] == ("PUNCT", "(")
            and toks[s_idx - 2][0] == "IDENT"
            and toks[s_idx - 2][1].lower() == "exists"
        )
        proj_ok, proj_ph = _validate_sql_projection_tokens(proj_toks, is_exists_subq=is_exists_subq)
        if not proj_ok:
            return False, "", False
        any_proj_ph = any_proj_ph or proj_ph
    if not all_clause_from_indices.issubset(matched_from_indices):
        return False, "", False
    return True, raw_q, any_proj_ph


def _is_safe_file_path_arg(node: ast.AST, flow: _SandboxFlow) -> bool:
    if flow._is_path_expr(node):
        return True
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        s = node.value.lstrip()
        if not s or s.startswith(("{", "[", "<")) or "\n" in s:
            return False
        return bool(
            re.search(r"\.(?:json|jsonl|ndjson|html|htm|csv|tsv|txt|xml)$", s.rstrip(), re.IGNORECASE)
        )
    return False


def _extract_export_path_str(node: ast.AST, flow: _SandboxFlow) -> str | None:
    """Resolve a literal / Path / `/` / `os.path.join` export path expression into a single concrete path string."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return flow.safe_path_str_vars.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        lp = _extract_export_path_str(node.left, flow)
        rp = _extract_export_path_str(node.right, flow)
        if lp is None or rp is None:
            return None
        if rp.replace("\\", "/").startswith("/"):
            return rp
        return f"{lp.rstrip('/')}/{rp}"
    if isinstance(node, ast.Call):
        is_path_ctor = (isinstance(node.func, ast.Name) and node.func.id in flow.trusted_path_cls) or (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in flow.trusted_path_mods
            and node.func.attr in ("Path", "PosixPath", "PurePath")
        )
        is_os_join = (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "join"
            and isinstance(node.func.value, ast.Attribute)
            and node.func.value.attr == "path"
            and isinstance(node.func.value.value, ast.Name)
            and flow.imported_modules.get(node.func.value.value.id) == "os"
        )
        if (is_path_ctor or is_os_join) and node.args and not node.keywords:
            segs: list[str] = []
            for a in node.args:
                ap = _extract_export_path_str(a, flow)
                if ap is None:
                    return None
                if ap.replace("\\", "/").startswith("/"):
                    segs = [ap]
                else:
                    segs.append(ap)
            return "/".join(s.rstrip("/") if i < len(segs) - 1 else s for i, s in enumerate(segs))
    return None


def _is_safe_export_target(node: ast.AST, flow: _SandboxFlow) -> bool:
    """M-2 + M-4 + L-3: Validate an export destination (clean relative or `/workspace`/`/work`/`/tmp` path or safe `ExcelWriter`)."""
    if isinstance(node, ast.Name) and node.id in flow.excel_writer_vars:
        return True
    resolved = _extract_export_path_str(node, flow)
    return resolved is not None and _is_safe_export_path_str(resolved)


def _is_unit_field_fval(fv: ast.FormattedValue, flow: _SandboxFlow) -> bool:
    """M-3 + L-2: True ONLY for a direct unit/currency field lookup (`r['unit']`, `r.currency`) on a plain variable
    row from loaded data where neither that unit field was mutated anywhere (`df['unit'] = ...`, `{'unit': ...}`,
    `df[dyn] = ...`) nor the row/owner came from a constructed container, `Series`/`DataFrame`, or helper return!"""
    if fv.format_spec is not None or "*" in flow.mutated_unit_fields:
        return False
    val = fv.value
    if (
        isinstance(val, ast.Subscript)
        and isinstance(val.slice, ast.Constant)
        and isinstance(val.slice.value, str)
    ):
        fld = val.slice.value.strip().casefold()
        recv = val.value
    elif isinstance(val, ast.Attribute):
        fld = val.attr.strip().casefold()
        recv = val.value
    else:
        return False
    if fld not in _SAFE_ADJ_UNIT_FIELDS or fld in flow.mutated_unit_fields:
        return False
    if not isinstance(recv, ast.Name):
        return False
    if recv.id in flow.constructed_containers:
        return False
    return not (flow.container_owners.get(recv.id, set()) & flow.constructed_containers)


class _SandboxFlow:
    """Positive data-flow tracker for sandbox Python snippets.

    A figure printed by a sandbox step counts as ``calculated`` only when every computed value printed along the
    output path traces back to loaded files/tables (or prior-cell data variables) using valid arithmetic — never
    hardcoded numbers, ``sum([500, 499])``, in-memory ``StringIO``/``DataFrame`` literals, or control-flow laundering.
    """

    def __init__(self) -> None:
        self.taint: dict[str, _Taint] = {}
        self.assigned: set[str] = set()
        self.imported: set[str] = set()
        self.imported_modules: dict[str, str] = {}
        self.imported_from_mod: dict[str, tuple[str, str]] = {}
        self.zero_vars: set[str] = set()
        self.one_vars: set[str] = set()
        self.empty_containers: set[str] = set()
        self.stringio_vars: set[str] = set()
        self.stringio_cls: set[str] = set()
        self.aliases: dict[str, str] = {}
        self.container_owners: dict[str, set[str]] = {}
        self.helper_fns: dict[str, ast.FunctionDef] = {}
        self.lambda_fns: dict[str, ast.Lambda] = {}
        self.exc_vars: set[str] = set()
        self.trusted_mod_aliases: dict[str, str] = {}
        self.trusted_loader_fns: set[str] = set()
        self.trusted_path_cls: set[str] = set()
        self.trusted_path_mods: set[str] = set()
        self.path_vars: set[str] = set()
        self.safe_path_str_vars: dict[str, str] = {}
        self.sql_str_vars: dict[str, str] = {}
        self.safe_sqlite_conns: set[str] = set()
        self.inmem_duckdb_conns: set[str] = set()
        self.small_int_vars: dict[str, int] = {}
        self.excel_writer_vars: set[str] = set()
        self.plot_objs: set[str] = set()
        self.ever_untainted: set[str] = set()
        self.non_init_untainted: set[str] = set()
        self.walrus_vars: set[str] = set()
        self.str_vars: set[str] = set()
        self.index_vars: set[str] = set()
        self.display_opt_vars: set[str] = set()
        self.option_setter_fns: set[str] = set()
        self.constructed_containers: set[str] = set()
        self.mutated_unit_fields: set[str] = set()
        self._last_call_is_void: bool = False
        self._last_call_is_nonfinal_ok: bool = False
        self._last_helper_has_non_none_ret: bool = False
        self.call_depth = 0
        self.budget: list[Any] = [0, None]
        self.has_exported_file = False
        self.terminated = False
        self.rejected = False
        self.has_tainted_output = False

    def _tick(self) -> bool:
        """Enforce global AST work + wall-clock budget across all clones/loops/helpers (M5)."""
        self.budget[0] += 1
        if self.budget[0] > _SANDBOX_MAX_STEPS or (
            self.budget[1] is not None and time.monotonic() >= self.budget[1]
        ):
            self.rejected = True
            return False
        return True

    def _clone(self) -> _SandboxFlow:
        c = _SandboxFlow()
        c.taint = dict(self.taint)
        c.assigned = set(self.assigned)
        c.imported = set(self.imported)
        c.imported_modules = dict(self.imported_modules)
        c.imported_from_mod = dict(self.imported_from_mod)
        c.zero_vars = set(self.zero_vars)
        c.one_vars = set(self.one_vars)
        c.empty_containers = set(self.empty_containers)
        c.stringio_vars = set(self.stringio_vars)
        c.stringio_cls = set(self.stringio_cls)
        c.aliases = dict(self.aliases)
        c.container_owners = {k: set(v) for k, v in self.container_owners.items()}
        c.helper_fns = dict(self.helper_fns)
        c.lambda_fns = dict(self.lambda_fns)
        c.exc_vars = set(self.exc_vars)
        c.trusted_mod_aliases = dict(self.trusted_mod_aliases)
        c.trusted_loader_fns = set(self.trusted_loader_fns)
        c.trusted_path_cls = set(self.trusted_path_cls)
        c.trusted_path_mods = set(self.trusted_path_mods)
        c.path_vars = set(self.path_vars)
        c.safe_path_str_vars = dict(self.safe_path_str_vars)
        c.sql_str_vars = dict(self.sql_str_vars)
        c.safe_sqlite_conns = set(self.safe_sqlite_conns)
        c.inmem_duckdb_conns = set(self.inmem_duckdb_conns)
        c.small_int_vars = dict(self.small_int_vars)
        c.excel_writer_vars = set(self.excel_writer_vars)
        c.plot_objs = set(self.plot_objs)
        c.ever_untainted = set(self.ever_untainted)
        c.non_init_untainted = set(self.non_init_untainted)
        c.walrus_vars = set(self.walrus_vars)
        c.str_vars = set(self.str_vars)
        c.index_vars = set(self.index_vars)
        c.display_opt_vars = set(self.display_opt_vars)
        c.option_setter_fns = set(self.option_setter_fns)
        c.constructed_containers = set(self.constructed_containers)
        c.mutated_unit_fields = set(self.mutated_unit_fields)
        c.call_depth = self.call_depth
        c.budget = self.budget
        c.has_exported_file = self.has_exported_file
        return c

    def _clear_binding(self, name: str) -> None:
        self.taint.pop(name, None)
        self.imported_modules.pop(name, None)
        self.imported_from_mod.pop(name, None)
        self.zero_vars.discard(name)
        self.one_vars.discard(name)
        self.empty_containers.discard(name)
        self.stringio_vars.discard(name)
        self.stringio_cls.discard(name)
        self.trusted_mod_aliases.pop(name, None)
        self.trusted_loader_fns.discard(name)
        self.trusted_path_cls.discard(name)
        self.trusted_path_mods.discard(name)
        self.path_vars.discard(name)
        self.safe_path_str_vars.pop(name, None)
        self.sql_str_vars.pop(name, None)
        self.safe_sqlite_conns.discard(name)
        self.inmem_duckdb_conns.discard(name)
        self.small_int_vars.pop(name, None)
        self.excel_writer_vars.discard(name)
        self.plot_objs.discard(name)
        self.helper_fns.pop(name, None)
        self.lambda_fns.pop(name, None)
        self.exc_vars.discard(name)
        self.aliases.pop(name, None)
        self.container_owners.pop(name, None)
        self.str_vars.discard(name)
        self.index_vars.discard(name)
        self.display_opt_vars.discard(name)
        self.option_setter_fns.discard(name)
        self.constructed_containers.discard(name)

    def _merge_branches(self, branches: list[_SandboxFlow]) -> None:
        """Conservatively merge control-flow branches: intersect trusted bindings, union untrusted/StringIO flags."""
        if not branches:
            return
        if any(b.rejected for b in branches):
            self.rejected = True
            return
        live = [b for b in branches if not b.terminated]
        if not live:
            self.terminated = True
            return
        branches = live
        all_assigned = set().union(*(b.assigned for b in branches))
        merged_non_init_untainted = set.union(*(b.non_init_untainted for b in branches))
        for name in all_assigned:
            self.assigned.add(name)
            taints = [b.taint.get(name, "none") for b in branches if name in b.assigned]
            if taints and all(t in _USABLE_TAINT for t in taints):
                self.taint[name] = "data"
            elif (
                name not in merged_non_init_untainted
                and any(b.taint.get(name) in _USABLE_TAINT for b in branches)
                and all(
                    (b.taint.get(name) in _USABLE_TAINT)
                    or (name in (b.zero_vars | b.one_vars | b.empty_containers))
                    for b in branches
                )
            ):
                self.taint[name] = "data"
            else:
                self.taint[name] = "none"
                if not all(name in b.zero_vars for b in branches):
                    self.zero_vars.discard(name)
                if not all(name in b.one_vars for b in branches):
                    self.one_vars.discard(name)
        self.imported = set.union(*(b.imported for b in branches))
        self.imported_modules = {
            k: v
            for k, v in branches[0].imported_modules.items()
            if all(b.imported_modules.get(k) == v for b in branches[1:])
        }
        self.imported_from_mod = {
            k: v
            for k, v in branches[0].imported_from_mod.items()
            if all(b.imported_from_mod.get(k) == v for b in branches[1:])
        }
        self.trusted_mod_aliases = {
            k: v
            for k, v in branches[0].trusted_mod_aliases.items()
            if all(b.trusted_mod_aliases.get(k) == v for b in branches[1:])
        }
        self.trusted_loader_fns = set.intersection(*(b.trusted_loader_fns for b in branches))
        self.trusted_path_cls = set.intersection(*(b.trusted_path_cls for b in branches))
        self.trusted_path_mods = set.intersection(*(b.trusted_path_mods for b in branches))
        self.path_vars = set.intersection(*(b.path_vars for b in branches))
        self.safe_path_str_vars = {
            k: v
            for k, v in branches[0].safe_path_str_vars.items()
            if all(b.safe_path_str_vars.get(k) == v for b in branches[1:])
        }
        self.sql_str_vars = {
            k: v
            for k, v in branches[0].sql_str_vars.items()
            if all(b.sql_str_vars.get(k) == v for b in branches[1:])
        }
        self.safe_sqlite_conns = set.intersection(*(b.safe_sqlite_conns for b in branches))
        self.inmem_duckdb_conns = set.union(*(b.inmem_duckdb_conns for b in branches))
        self.small_int_vars = {
            k: v
            for k, v in branches[0].small_int_vars.items()
            if all(b.small_int_vars.get(k) == v for b in branches[1:])
        }
        self.excel_writer_vars = set.intersection(*(b.excel_writer_vars for b in branches))
        self.plot_objs = set.intersection(*(b.plot_objs for b in branches))
        self.empty_containers = set.intersection(*(b.empty_containers for b in branches))
        self.helper_fns = {
            k: v
            for k, v in branches[0].helper_fns.items()
            if all(b.helper_fns.get(k) is v for b in branches[1:])
        }
        self.lambda_fns = {
            k: v
            for k, v in branches[0].lambda_fns.items()
            if all(b.lambda_fns.get(k) is v for b in branches[1:])
        }
        for b in branches:
            for k, owners in b.container_owners.items():
                self.container_owners.setdefault(k, set()).update(owners)
        self.stringio_vars = set.union(*(b.stringio_vars for b in branches))
        self.stringio_cls = set.union(*(b.stringio_cls for b in branches))
        self.ever_untainted = set.union(*(b.ever_untainted for b in branches))
        self.non_init_untainted = merged_non_init_untainted
        self.str_vars = set.union(*(b.str_vars for b in branches))
        self.index_vars = set.intersection(*(b.index_vars for b in branches))
        self.display_opt_vars = set.union(*(b.display_opt_vars for b in branches))
        self.option_setter_fns = set.union(*(b.option_setter_fns for b in branches))
        self.constructed_containers = set.union(*(b.constructed_containers for b in branches))
        self.mutated_unit_fields = set.union(*(b.mutated_unit_fields for b in branches))
        self.has_exported_file = self.has_exported_file or any(b.has_exported_file for b in branches)
        self.has_tainted_output = self.has_tainted_output or any(b.has_tainted_output for b in branches)

    def _is_plot_expr(self, node: ast.AST) -> bool:
        """M-5 + L-3: True for matplotlib/seaborn figure/axes handles (including `axes[0]`, `axes[0, 1]`,
        `plt.figure()`, `plt.subplots()`, `fig.add_subplot()`)."""
        if isinstance(node, ast.Name):
            return node.id in self.plot_objs
        if isinstance(node, ast.Subscript):
            return self._is_plot_expr(node.value)
        if isinstance(node, ast.Attribute) and _root_name(node.value) in self.plot_objs:
            return True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                mod = self.imported_modules.get(node.func.value.id, "")
                if mod in _SANDBOX_PLOT_MODULES or node.func.value.id in self.plot_objs:
                    return True
            elif self._is_plot_expr(node.func.value):
                return True
        return False

    def _record_unit_fields_in_ast(self, node: ast.AST) -> None:
        """L-2: Record any unit/currency field name created via dict/rename/agg/to_frame/reset_index/SQL."""
        for sub in ast.walk(node):
            if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                low = sub.value.strip().casefold()
                if low in _SAFE_ADJ_UNIT_FIELDS:
                    self.mutated_unit_fields.add(low)

    def _record_dict_unit_keys(self, node: ast.AST) -> None:
        if isinstance(node, ast.Dict):
            for k in node.keys:
                if (
                    isinstance(k, ast.Constant)
                    and isinstance(k.value, str)
                    and k.value.strip().casefold() in _SAFE_ADJ_UNIT_FIELDS
                ):
                    self.mutated_unit_fields.add(k.value.strip().casefold())
        elif isinstance(node, ast.DictComp):
            self.mutated_unit_fields.add("*")

    def _is_path_expr(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return node.id in self.path_vars
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in self.trusted_path_cls:
                return True
            if (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in self.trusted_path_mods
                and node.func.attr in ("Path", "PosixPath", "PurePath")
            ):
                return True
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            return self._is_path_expr(node.left)
        return False

    def _canon_key(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            cur = node.id
            seen: set[str] = set()
            while cur in self.aliases and cur not in seen:
                seen.add(cur)
                cur = self.aliases[cur]
            return f"Name({cur})"
        return ast.dump(node)

    def _is_stringio_cls_ref(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return node.id in _SANDBOX_STRINGIO or node.id in self.stringio_cls
        if isinstance(node, ast.Attribute):
            return node.attr in _SANDBOX_STRINGIO
        return False

    def _is_stringio_expr(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return node.id in self.stringio_vars
        if isinstance(node, ast.Call):
            fn = (
                node.func.id
                if isinstance(node.func, ast.Name)
                else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
            )
            return fn in _SANDBOX_STRINGIO or (isinstance(node.func, ast.Name) and fn in self.stringio_cls)
        return False

    def _collect_all_roots(self, node: ast.AST) -> set[str]:
        """M-1: Recursively gather ALL variable roots referenced anywhere inside an expression (`[[df]]`,
        `[x for x in [df]]`, `dict(a=rows[0])`, `np.asarray(df)`, `helper(df)`), expanded through `container_owners`."""
        found: set[str] = set()
        for sub_n in ast.walk(node):
            if isinstance(sub_n, ast.Name) and isinstance(sub_n.ctx, ast.Load):
                nm = sub_n.id
                if (
                    nm not in self.imported
                    and nm not in _PY_BUILTINS
                    and nm not in self.helper_fns
                    and nm not in self.lambda_fns
                ):
                    found.add(nm)
        expanded = set(found)
        for r in found:
            expanded |= self.container_owners.get(r, set())
            if r in self.aliases:
                expanded.add(self.aliases[r])
        return expanded

    def _is_index_expr(self, node: ast.AST) -> bool:
        """True for a ``range(...)`` / ``enumerate(...)`` loop index variable or simple integer offset (``i + 1``)."""
        if isinstance(node, ast.Name):
            return node.id in self.index_vars
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub)):
            ln, rn = _num_literal(node.left), _num_literal(node.right)
            if (
                self._is_index_expr(node.left)
                and rn is not None
                and rn == int(rn)
                and -1000 <= int(rn) <= 1000
            ):
                return True
            if (
                isinstance(node.op, ast.Add)
                and self._is_index_expr(node.right)
                and ln is not None
                and ln == int(ln)
                and -1000 <= int(ln) <= 1000
            ):
                return True
        return False

    def _is_str_expr(self, node: ast.AST) -> bool:
        """M-2: True when an expression produces a formatted/stringified value (blocks `str(a) + str(b)` stitching)."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return True
        if isinstance(node, ast.JoinedStr):
            return True
        if isinstance(node, ast.Name) and node.id in self.str_vars:
            return True
        if isinstance(node, ast.BinOp):
            if (
                isinstance(node.op, ast.Mod)
                and isinstance(node.left, ast.Constant)
                and isinstance(node.left.value, str)
            ):
                return True
            if isinstance(node.op, ast.Add) and (
                self._is_str_expr(node.left) or self._is_str_expr(node.right)
            ):
                return True
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in ("str", "repr", "format", "chr", "ascii"):
                return True
            if isinstance(node.func, ast.Attribute) and node.func.attr in (
                "format",
                "join",
                "to_string",
                "to_markdown",
                "strip",
                "lstrip",
                "rstrip",
                "lower",
                "upper",
                "title",
            ):
                return True
        return False

    def _set_var(self, name: str, t: _Taint, rhs: ast.AST | None = None) -> None:
        self._clear_binding(name)
        self.assigned.add(name)
        self.taint[name] = t
        is_empty_init = False
        if rhs is not None:
            if isinstance(rhs, ast.Name) and rhs.id in ("print", "display", "open"):
                self.rejected = True
                return
            if isinstance(rhs, ast.Attribute):
                r_root = _root_name(rhs.value)
                if rhs.attr in ("display", "options") and (
                    r_root in self.imported or r_root in self.display_opt_vars
                ):
                    self.display_opt_vars.add(name)
                elif rhs.attr in ("set_option", "option_context") and r_root in self.imported:
                    self.option_setter_fns.add(name)
            elif isinstance(rhs, ast.Name):
                if rhs.id in self.display_opt_vars:
                    self.display_opt_vars.add(name)
                if rhs.id in self.option_setter_fns:
                    self.option_setter_fns.add(name)
            if isinstance(rhs, (ast.Dict, ast.DictComp, ast.List, ast.Tuple, ast.Set)) or (
                isinstance(rhs, ast.Call)
                and (
                    (
                        isinstance(rhs.func, ast.Name)
                        and (
                            rhs.func.id in ("dict", "list", "tuple", "set")
                            or rhs.func.id in self.helper_fns
                            or rhs.func.id in self.lambda_fns
                        )
                    )
                    or (isinstance(rhs.func, ast.Attribute) and rhs.func.attr in ("Series", "DataFrame"))
                )
            ):
                self.constructed_containers.add(name)
            if isinstance(rhs, ast.Name) and rhs.id in self.constructed_containers:
                self.constructed_containers.add(name)
            if isinstance(rhs, ast.Subscript) and (_root_name(rhs) in self.constructed_containers):
                self.constructed_containers.add(name)
            p_str = _extract_export_path_str(rhs, self)
            if p_str is not None and not any(
                seg in _FORBIDDEN_EXPORT_SEGMENTS
                for seg in p_str.replace("\\", "/").lower().split("/")
                if seg and seg != "."
            ):
                self.safe_path_str_vars[name] = p_str
            sql_s = _extract_const_sql_str(rhs, self)
            if sql_s is not None:
                self.sql_str_vars[name] = sql_s
            if self._is_safe_sqlite_conn_expr(rhs):
                self.safe_sqlite_conns.add(name)
            if self._is_inmem_duckdb_expr(rhs):
                self.inmem_duckdb_conns.add(name)
            if (
                isinstance(rhs, ast.Constant)
                and not isinstance(rhs.value, bool)
                and isinstance(rhs.value, int)
                and 0 <= rhs.value <= 1_000
            ):
                self.small_int_vars[name] = rhs.value
            if self._is_plot_expr(rhs):
                self.plot_objs.add(name)
            if self._is_str_expr(rhs):
                self.str_vars.add(name)
            if isinstance(rhs, ast.Lambda):
                self.lambda_fns[name] = rhs
            if self._is_stringio_cls_ref(rhs):
                self.stringio_cls.add(name)
            num = _num_literal(rhs)
            if num == 0:
                self.zero_vars.add(name)
                is_empty_init = True
            elif num == 1:
                self.one_vars.add(name)
                is_empty_init = True
            if _is_empty_container(rhs):
                self.empty_containers.add(name)
                is_empty_init = True
            if self._is_stringio_expr(rhs):
                self.stringio_vars.add(name)
            if self._is_path_expr(rhs):
                self.path_vars.add(name)
            if isinstance(rhs, ast.Name):
                self.aliases[name] = self.aliases.get(rhs.id, rhs.id)
                self.container_owners[name] = set(self.container_owners.get(rhs.id, {rhs.id})) | {rhs.id}
                if rhs.id in self.helper_fns:
                    self.helper_fns[name] = self.helper_fns[rhs.id]
                if rhs.id in self.lambda_fns:
                    self.lambda_fns[name] = self.lambda_fns[rhs.id]
            else:
                expanded = self._collect_all_roots(rhs)
                if expanded:
                    self.container_owners[name] = expanded
        if t == "none":
            self.ever_untainted.add(name)
            if not is_empty_init:
                self.non_init_untainted.add(name)

    def _untaint_with_aliases(self, vname: str) -> None:
        affected: set[str] = {vname}
        affected |= self.container_owners.get(vname, set())
        for alias_k, alias_vs in list(self.container_owners.items()):
            if alias_k in affected or (alias_vs & affected):
                affected.add(alias_k)
                affected |= alias_vs
        for sym in affected:
            self.assigned.add(sym)
            self.taint[sym] = "none"
            self.empty_containers.discard(sym)
            self.zero_vars.discard(sym)
            self.one_vars.discard(sym)
            self.ever_untainted.add(sym)
            self.non_init_untainted.add(sym)

    def _is_safe_float_format_expr(self, node: ast.AST) -> bool:
        """M3 + L-1: Allow benign numeric display formatters (`None`, `'{:,.1f}'.format`, `'%.1f'`,
        `lambda x: f'{x:,.1f}'`) while blocking forged display formatters (`lambda x: '$344.2M'`, `'$344.2M'.format`,
        `'{$344.2M}%.0f'`)."""
        if isinstance(node, ast.Constant) and node.value is None:
            return True
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            s = node.value
            if len(s) > 64:
                return False
            real_specs = [m for m in _FMT_SPEC_MOD_RE.finditer(s) if m.group(0) != "%%"]
            if not real_specs:
                return False
            return not _str_has_suspicious_digits(_FMT_SPEC_MOD_RE.sub("", s))
        if (
            isinstance(node, ast.Attribute)
            and node.attr == "format"
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            s = node.value.value
            if len(s) > 64:
                return False
            fields = list(_FMT_SPEC_BRACE_RE.finditer(s))
            if not fields:
                return False
            for mf in fields:
                inner = mf.group(0)[1:-1]
                fld_name = inner.split(":", 1)[0].split("!", 1)[0]
                if fld_name not in ("", "0"):
                    return False
                if ":" in inner:
                    spec_s = inner.split(":", 1)[1]
                    if spec_s and not _SAFE_FSTR_SPEC_RE.fullmatch(spec_s):
                        return False
            return not _str_has_suspicious_digits(_FMT_SPEC_BRACE_RE.sub("", s))
        if isinstance(node, ast.Lambda) or (
            isinstance(node, ast.Name) and (node.id in self.helper_fns or node.id in self.lambda_fns)
        ):
            return self._inspect_callback(node) in _USABLE_TAINT
        return False

    def _is_safe_subscript_key(self, key: ast.AST) -> bool:
        """M1: Allow clean column names, tainted keys, loop indices, slices, and boolean row masks on subscript
        assignment, while blocking forged dict keys (`d['Revenue: $344.2M'] = n`, `d[3442/10] = n`)."""
        if isinstance(key, ast.Constant):
            if isinstance(key.value, str):
                return not _str_is_forged_label(key.value)
            if key.value is None or isinstance(key.value, bool):
                return True
            return isinstance(key.value, int) and key.value == 0
        if isinstance(key, ast.Slice):
            return all(
                bound is None
                or (isinstance(bound, ast.Constant) and isinstance(bound.value, int))
                or self._is_index_expr(bound)
                or self.eval_expr(bound) in _USABLE_TAINT
                for bound in (key.lower, key.upper, key.step)
            )
        if isinstance(key, ast.Tuple):
            return all(self._is_safe_subscript_key(e) for e in key.elts)
        if isinstance(key, ast.Compare):
            return self.eval_expr(key.left) in _USABLE_TAINT and not any(
                isinstance(c, ast.Constant) and isinstance(c.value, str) and _str_is_forged_label(c.value)
                for c in key.comparators
            )
        if self._is_index_expr(key):
            return True
        return self.eval_expr(key) in _USABLE_TAINT

    def _assign_target(self, target: ast.AST, t: _Taint, rhs: ast.AST | None = None) -> None:
        if isinstance(target, ast.Name):
            self._set_var(target.id, t, rhs)
        elif isinstance(target, (ast.Tuple, ast.List)):
            if isinstance(rhs, (ast.Tuple, ast.List)) and len(rhs.elts) == len(target.elts):
                evaluated = [(elt_r, self.eval_expr(elt_r)) for elt_r in rhs.elts]
                for elt_t, (elt_r, elt_val_t) in zip(target.elts, evaluated, strict=True):
                    self._assign_target(elt_t, elt_val_t, elt_r)
            else:
                rhs_roots = self._collect_all_roots(rhs) if rhs is not None else set()
                is_plot_unpack = rhs is not None and self._is_plot_expr(rhs)
                for elt in target.elts:
                    self._assign_target(elt, t)
                    if rhs_roots:
                        for n in ast.walk(elt):
                            if isinstance(n, ast.Name):
                                self.container_owners.setdefault(n.id, set()).update(rhs_roots)
                    if is_plot_unpack:
                        for n in ast.walk(elt):
                            if isinstance(n, ast.Name):
                                self.plot_objs.add(n.id)
        elif isinstance(target, ast.Starred):
            self._assign_target(target.value, t, rhs)
        elif isinstance(target, (ast.Subscript, ast.Attribute)):
            vname = _root_name(target)
            if isinstance(target, ast.Attribute):
                is_direct_pd_display = (
                    isinstance(target.value, ast.Attribute)
                    and target.value.attr == "display"
                    and isinstance(target.value.value, ast.Attribute)
                    and target.value.value.attr == "options"
                    and isinstance(target.value.value.value, ast.Name)
                    and target.value.value.value.id in self.imported
                )
                if is_direct_pd_display:
                    is_safe_display_opt = (
                        target.attr in _SAFE_PANDAS_DISPLAY_ATTRS
                        and rhs is not None
                        and (
                            (
                                isinstance(rhs, ast.Constant)
                                and (rhs.value is None or isinstance(rhs.value, (int, bool)))
                            )
                            or _num_literal(rhs) is not None
                        )
                    ) or (
                        target.attr == "float_format"
                        and rhs is not None
                        and self._is_safe_float_format_expr(rhs)
                    )
                    if not is_safe_display_opt:
                        self.rejected = True
                    return
                if not (
                    isinstance(target.value, ast.Name) and self.taint.get(target.value.id) in _USABLE_TAINT
                ):
                    self.rejected = True
                    return
            elif vname is not None and (
                vname in self.imported or vname in _PY_BUILTINS or vname in self.display_opt_vars
            ):
                self.rejected = True
                return
            if vname is not None:
                if isinstance(target, ast.Subscript):
                    sl = target.slice
                    if isinstance(sl, ast.Constant) and isinstance(sl.value, str):
                        fld = sl.value.strip().casefold()
                        if fld in _SAFE_ADJ_UNIT_FIELDS:
                            self.mutated_unit_fields.add(fld)
                    elif (
                        not isinstance(sl, (ast.Slice, ast.Compare))
                        and not (isinstance(sl, ast.Constant) and isinstance(sl.value, int))
                        and not self._is_index_expr(sl)
                    ):
                        self.mutated_unit_fields.add("*")
                    if not self._is_safe_subscript_key(target.slice):
                        self._untaint_with_aliases(vname)
                        return
                if t in _USABLE_TAINT and (
                    vname in self.empty_containers or self.taint.get(vname) in _USABLE_TAINT
                ):
                    self.taint[vname] = "data"
                    self.empty_containers.discard(vname)
                    if rhs is not None:
                        self.container_owners.setdefault(vname, set()).update(self._collect_all_roots(rhs))
                else:
                    self._untaint_with_aliases(vname)

    def eval_expr(self, node: ast.AST) -> _Taint:
        if self.rejected or not self._tick():
            return "none"
        if isinstance(node, ast.Constant):
            return "none"
        if isinstance(node, ast.Name):
            if node.id in self.assigned:
                return self.taint.get(node.id, "none")
            if node.id in self.imported or node.id in _PY_BUILTINS or node.id in self.helper_fns:
                return "none"
            return "data"
        if isinstance(node, ast.UnaryOp):
            if isinstance(node.op, (ast.UAdd, ast.USub, ast.Invert)):
                t = self.eval_expr(node.operand)
                if t == "expr":
                    return "expr"
                if isinstance(node.op, (ast.UAdd, ast.USub)) and t in _USABLE_TAINT:
                    return t
            return "none"
        if isinstance(node, ast.Attribute):
            if node.attr in _SANDBOX_FORBIDDEN_ATTRS:
                self.rejected = True
                return "none"
            if node.attr in _SANDBOX_STRICT_MUTATOR_ATTRS:
                r = _root_name(node.value)
                if r in self.imported or r in _PY_BUILTINS:
                    self.rejected = True
                else:
                    for sym in self._collect_all_roots(node.value):
                        self._untaint_with_aliases(sym)
                return "none"
            return "data" if self.eval_expr(node.value) in _USABLE_TAINT else "none"
        if isinstance(node, ast.Subscript):
            self.eval_expr(node.slice)
            return "data" if self.eval_expr(node.value) in _USABLE_TAINT else "none"
        if isinstance(node, ast.IfExp):
            self.eval_expr(node.test)
            bt, ot = self.eval_expr(node.body), self.eval_expr(node.orelse)
            return "data" if (bt in _USABLE_TAINT and ot in _USABLE_TAINT) else "none"
        if isinstance(node, ast.BoolOp):
            vals = [self.eval_expr(v) for v in node.values]
            return "data" if vals and all(v in _USABLE_TAINT for v in vals) else "none"
        if isinstance(node, ast.Compare):
            lt_c = self.eval_expr(node.left)
            comp_ts = [self.eval_expr(comp) for comp in node.comparators]
            if lt_c == "expr" or any(ct == "expr" for ct in comp_ts):
                all_ok_c = True
                for nd, nt in ((node.left, lt_c), *zip(node.comparators, comp_ts, strict=True)):
                    if nt in ("expr", *_USABLE_TAINT):
                        continue
                    if isinstance(nd, ast.Constant) and (
                        nd.value is None or isinstance(nd.value, (bool, str, int, float))
                    ):
                        continue
                    all_ok_c = False
                    break
                if all_ok_c:
                    return "expr"
            return "none"
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            if not node.elts:
                return "none"
            vals = [self.eval_expr(e) for e in node.elts]
            return "data" if all(v in _USABLE_TAINT for v in vals) else "none"
        if isinstance(node, ast.Dict):
            self._record_dict_unit_keys(node)
            if not node.values:
                return "none"
            for k in node.keys:
                if k is not None and self._ast_has_forged_literal(k, allow_ident_str=True):
                    return "none"
            vals = [self.eval_expr(v) for v in node.values]
            return "data" if all(v in _USABLE_TAINT for v in vals) else "none"
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            return self._eval_comp(node.elt, node.generators)
        if isinstance(node, ast.DictComp):
            return self._eval_comp(node.value, node.generators, key=node.key)
        if isinstance(node, ast.NamedExpr):
            t = self.eval_expr(node.value)
            self._set_var(node.target.id, t, node.value)
            self.walrus_vars.add(node.target.id)
            return t
        if isinstance(node, ast.JoinedStr):
            fvals = [v for v in node.values if isinstance(v, ast.FormattedValue)]
            if not fvals:
                return "none"
            for idx_v, v in enumerate(node.values):
                if isinstance(v, ast.Constant) and isinstance(v.value, str):
                    adj_l = idx_v > 0 and isinstance(node.values[idx_v - 1], ast.FormattedValue)
                    adj_r = idx_v + 1 < len(node.values) and isinstance(
                        node.values[idx_v + 1], ast.FormattedValue
                    )
                    if adj_l and adj_r and v.value in ("", ".", ","):
                        return "none"
                    if _fmt_str_has_bad_digits(v.value, adj_left=adj_l, adj_right=adj_r):
                        return "none"
                elif (
                    isinstance(v, ast.FormattedValue)
                    and idx_v > 0
                    and isinstance(node.values[idx_v - 1], ast.FormattedValue)
                ):
                    prev_fv = node.values[idx_v - 1]

                    def _is_tabular_col_pad(fv_node: ast.FormattedValue, want_align: str) -> bool:
                        if fv_node.format_spec is None or not (
                            isinstance(fv_node.format_spec, ast.JoinedStr)
                            and all(
                                isinstance(x, ast.Constant) and isinstance(x.value, str)
                                for x in fv_node.format_spec.values
                            )
                        ):
                            return False
                        sp_s = "".join(
                            str(x.value) for x in fv_node.format_spec.values if isinstance(x, ast.Constant)
                        )
                        m_al = re.match(r"^[ \t]?([<>^])([1-9]\d?)", sp_s)
                        return bool(m_al and m_al.group(1) in (want_align, "^") and int(m_al.group(2)) >= 4)

                    if _is_unit_field_fval(prev_fv, self) == _is_unit_field_fval(v, self) and not (
                        _is_tabular_col_pad(prev_fv, "<") or _is_tabular_col_pad(v, ">")
                    ):
                        return "none"
            for fv in fvals:
                if fv.format_spec is not None:
                    if not (
                        isinstance(fv.format_spec, ast.JoinedStr)
                        and all(
                            isinstance(x, ast.Constant) and isinstance(x.value, str)
                            for x in fv.format_spec.values
                        )
                    ):
                        return "none"
                    spec_str = "".join(
                        str(x.value) for x in fv.format_spec.values if isinstance(x, ast.Constant)
                    )
                    if spec_str and not _SAFE_FSTR_SPEC_RE.fullmatch(spec_str):
                        return "none"
                if self.eval_expr(fv.value) not in _USABLE_TAINT:
                    return "none"
            return "data"
        if isinstance(node, ast.BinOp):
            return self._eval_binop(node)
        if isinstance(node, ast.Call):
            return self._eval_call(node)
        return "none"

    def _eval_comp(
        self, elt: ast.AST, generators: list[ast.comprehension], *, key: ast.AST | None = None
    ) -> _Taint:
        sub = self._clone()
        sub.ever_untainted = set()
        sub.walrus_vars = set()
        any_iter_tainted = False
        for gen in generators:
            it = sub.eval_expr(gen.iter)
            if it in _USABLE_TAINT:
                any_iter_tainted = True
            iter_roots = sub._collect_all_roots(gen.iter)
            sub._assign_target(gen.target, "data" if it in _USABLE_TAINT else "none")
            if iter_roots:
                for tn in ast.walk(gen.target):
                    if isinstance(tn, ast.Name):
                        sub.container_owners.setdefault(tn.id, set()).update(iter_roots)
            for cond in gen.ifs:
                sub.eval_expr(cond)
        key_ok = True
        if key is not None:
            key_ok = sub._is_safe_subscript_key(key)
        elt_t = sub.eval_expr(elt)
        if sub.rejected:
            self.rejected = True
        if sub.has_exported_file:
            self.has_exported_file = True
        self.mutated_unit_fields |= sub.mutated_unit_fields
        for bad_v in sub.ever_untainted:
            self._untaint_with_aliases(bad_v)
        for wv in sub.walrus_vars:
            self._set_var(wv, sub.taint.get(wv, "none"))
        if not key_ok:
            return "none"
        if elt_t in _USABLE_TAINT:
            return "data"
        if any_iter_tainted and _num_literal(elt) == 1:
            return "data"
        return "none"

    def _eval_binop(self, node: ast.BinOp) -> _Taint:
        if isinstance(node.op, (ast.Sub, ast.Div, ast.FloorDiv)) and self._canon_key(
            node.left
        ) == self._canon_key(node.right):
            return "none"
        if isinstance(node.op, ast.Add) and (self._is_str_expr(node.left) or self._is_str_expr(node.right)):
            parts = _flatten_add_chain(node)
            has_tainted_part = False
            for idx_p, part in enumerate(parts):
                is_lit = _is_plain_str_decoration(part)
                if is_lit:
                    adj_l = idx_p > 0 and not _is_plain_str_decoration(parts[idx_p - 1])
                    adj_r = idx_p + 1 < len(parts) and not _is_plain_str_decoration(parts[idx_p + 1])
                    if isinstance(part, ast.Constant) and isinstance(part.value, str):
                        if adj_l and adj_r and part.value in ("", ".", ","):
                            return "none"
                        if _fmt_str_has_bad_digits(part.value, adj_left=adj_l, adj_right=adj_r):
                            return "none"
                else:
                    if idx_p > 0 and not _is_plain_str_decoration(parts[idx_p - 1]):
                        return "none"
                    if self.eval_expr(part) not in _USABLE_TAINT:
                        return "none"
                    has_tainted_part = True
            return "data" if has_tainted_part else "none"
        lt, rt = self.eval_expr(node.left), self.eval_expr(node.right)
        ln, rn = _num_literal(node.left), _num_literal(node.right)

        if (
            isinstance(node.op, ast.Mod)
            and isinstance(node.left, ast.Constant)
            and isinstance(node.left.value, str)
        ):
            fmt_s = node.left.value
            if len(fmt_s) > 8_192:
                return "none"
            real_specs = [m for m in _FMT_SPEC_MOD_RE.finditer(fmt_s) if m.group(0) != "%%"]
            if not real_specs:
                return "none"
            cur_p = 0
            for idx_s, m_s in enumerate(real_specs):
                seg = fmt_s[cur_p : m_s.start()].replace("%%", "%")
                if idx_s > 0 and seg in ("", ".", ","):
                    return "none"
                if _fmt_str_has_bad_digits(seg, adj_left=idx_s > 0, adj_right=True):
                    return "none"
                cur_p = m_s.end()
            tail_seg = fmt_s[cur_p:].replace("%%", "%")
            if _fmt_str_has_bad_digits(tail_seg, adj_left=True, adj_right=False):
                return "none"
            return "data" if rt in _USABLE_TAINT else "none"

        if isinstance(node.op, (ast.Add, ast.Sub)):
            if lt == "expr" or rt == "expr":
                if (lt in ("expr", *_USABLE_TAINT) and rt in ("expr", *_USABLE_TAINT)) or (
                    (lt == "expr" and rn in (0, 1)) or (rt == "expr" and ln in (0, 1))
                ):
                    return "expr"
                return "none"
            if (lt == "zero" and rt in _USABLE_TAINT) or (rt == "zero" and lt in _USABLE_TAINT):
                return "data"
            if lt in _USABLE_TAINT and rt in _USABLE_TAINT:
                return "data"
            if isinstance(node.op, ast.Sub):
                if lt in ("ratio", "factor_pow") and rn == 1:
                    return "rate"
                if ln == 1 and rt in ("ratio", "factor_pow"):
                    return "rate"
                if ln == 1 and rt in _USABLE_TAINT:
                    return "factor"
                return "none"
            if (lt in _USABLE_TAINT and rn == 1) or (rt in _USABLE_TAINT and ln == 1):
                return "factor"
            return "none"

        if isinstance(node.op, (ast.Mult, ast.Div, ast.FloorDiv, ast.Mod)):
            if isinstance(node.op, ast.Mult) and (
                self._is_str_expr(node.left) or self._is_str_expr(node.right)
            ):
                return "none"
            if ln == 0 or rn == 0:
                return "none"
            if lt == "expr" or rt == "expr":
                other_t, other_n = (rt, rn) if lt == "expr" else (lt, ln)
                if other_t in ("expr", *_USABLE_TAINT) or (
                    other_n is not None and abs(other_n) in _SANDBOX_SCALES
                ):
                    return "expr"
                return "none"
            if lt != "none" and rt != "none":
                if isinstance(node.op, ast.Mult):
                    return "data"
                return "ratio" if (lt in _USABLE_TAINT and rt in _USABLE_TAINT) else "data"
            tainted, num = (lt, rn) if lt != "none" else (rt, ln)
            if tainted in ("none", "factor", "factor_pow", "zero") or num is None:
                return "none"
            if tainted == "rate":
                return "rate" if abs(num) in _SANDBOX_RATE_SCALES else "none"
            return "data" if abs(num) in _SANDBOX_SCALES else "none"

        if isinstance(node.op, (ast.BitAnd, ast.BitOr, ast.BitXor)):
            if (
                (lt == "expr" or rt == "expr")
                and lt in ("expr", *_USABLE_TAINT)
                and rt in ("expr", *_USABLE_TAINT)
            ):
                return "expr"
            return "none"

        if isinstance(node.op, ast.Pow):
            if lt == "none" or rn == 0:
                return "none"
            if lt == "factor":
                return "factor_pow"
            if lt == "ratio":
                return "factor_pow"
            return "data" if lt in _USABLE_TAINT else "none"

        return "none"

    @staticmethod
    def _ast_has_mutation(node: ast.AST) -> bool:
        """M-2a: True if a callback body performs any in-place mutation (`update`, `append`, `pop`, `clear`,
        `sort`, `reverse`, subscript/attr assignment, `del`, or walrus)."""
        for sub in ast.walk(node):
            if isinstance(sub, (ast.Delete, ast.NamedExpr)):
                return True
            if isinstance(sub, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
                tgts = sub.targets if isinstance(sub, ast.Assign) else [sub.target]
                if any(isinstance(t, (ast.Subscript, ast.Attribute)) for t in tgts):
                    return True
            if isinstance(sub, ast.Call):
                fn = (
                    sub.func.attr
                    if isinstance(sub.func, ast.Attribute)
                    else (sub.func.id if isinstance(sub.func, ast.Name) else "")
                )
                if (
                    fn in _SANDBOX_STRICT_MUTATOR_ATTRS
                    or fn in _SANDBOX_INPLACE_ARG0_FUNCS
                    or fn in ("pop", "clear", "sort", "reverse", "remove", "discard")
                ):
                    return True
        return False

    def _eval_lambda_on_tainted(
        self,
        lam: ast.Lambda,
        *,
        receiver_root: str | None = None,
        forbid_mutation: bool = False,
    ) -> _Taint:
        if self.call_depth >= 8 or not self._tick():
            self.rejected = True
            return "none"
        if forbid_mutation and self._ast_has_mutation(lam.body):
            self.rejected = True
            return "none"
        sub = self._clone()
        sub.call_depth = self.call_depth + 1
        sub.ever_untainted = set()
        sub.non_init_untainted = set()
        pos_params = [a.arg for a in (*lam.args.posonlyargs, *lam.args.args)]
        param_names: set[str] = set()
        for idx_p, a in enumerate([*lam.args.posonlyargs, *lam.args.args, *lam.args.kwonlyargs]):
            sub._set_var(a.arg, "data")
            param_names.add(a.arg)
            if idx_p == 0 and receiver_root is not None and a.arg in pos_params[:1]:
                sub.container_owners[a.arg] = set(
                    self.container_owners.get(receiver_root, {receiver_root})
                ) | {receiver_root}
        if lam.args.vararg:
            sub._set_var(lam.args.vararg.arg, "data")
            param_names.add(lam.args.vararg.arg)
        if lam.args.kwarg:
            sub._set_var(lam.args.kwarg.arg, "data")
            param_names.add(lam.args.kwarg.arg)
        res = sub.eval_expr(lam.body)
        if sub.rejected or (forbid_mutation and sub.ever_untainted):
            self.rejected = True
        if sub.has_exported_file:
            self.has_exported_file = True
        self.mutated_unit_fields |= sub.mutated_unit_fields
        if (
            receiver_root is not None
            and pos_params
            and (pos_params[0] in sub.ever_untainted or sub.taint.get(pos_params[0]) == "none")
        ):
            self._untaint_with_aliases(receiver_root)
        for bad_v in sub.ever_untainted:
            if bad_v not in param_names:
                self._untaint_with_aliases(bad_v)
        return res

    def _inspect_callback(
        self,
        cb_node: ast.AST,
        *,
        receiver_root: str | None = None,
        forbid_mutation: bool = False,
    ) -> _Taint:
        """Evaluate any callback (`lambda`, lambda var, or helper `def`) on tainted input and propagate mutations (M-1, M-2a, M5)."""
        if isinstance(cb_node, ast.Lambda):
            return self._eval_lambda_on_tainted(
                cb_node, receiver_root=receiver_root, forbid_mutation=forbid_mutation
            )
        if isinstance(cb_node, ast.Name) and cb_node.id in self.lambda_fns:
            return self._eval_lambda_on_tainted(
                self.lambda_fns[cb_node.id], receiver_root=receiver_root, forbid_mutation=forbid_mutation
            )
        if isinstance(cb_node, ast.Name) and cb_node.id in self.helper_fns:
            fn_def = self.helper_fns[cb_node.id]
            if self.call_depth >= 8 or not self._tick():
                self.rejected = True
                return "none"
            if forbid_mutation and any(self._ast_has_mutation(st) for st in fn_def.body):
                self.rejected = True
                return "none"
            sub = self._clone()
            sub.call_depth = self.call_depth + 1
            sub.ever_untainted = set()
            sub.non_init_untainted = set()
            pos_params = [a.arg for a in (*fn_def.args.posonlyargs, *fn_def.args.args)]
            param_names: set[str] = set()
            for idx_p, a in enumerate([*fn_def.args.posonlyargs, *fn_def.args.args, *fn_def.args.kwonlyargs]):
                sub._set_var(a.arg, "data")
                param_names.add(a.arg)
                if idx_p == 0 and receiver_root is not None and a.arg in pos_params[:1]:
                    sub.container_owners[a.arg] = set(
                        self.container_owners.get(receiver_root, {receiver_root})
                    ) | {receiver_root}
            if fn_def.args.vararg:
                sub._set_var(fn_def.args.vararg.arg, "data")
                param_names.add(fn_def.args.vararg.arg)
            if fn_def.args.kwarg:
                sub._set_var(fn_def.args.kwarg.arg, "data")
                param_names.add(fn_def.args.kwarg.arg)
            helper_returns: list[tuple[_Taint, bool]] = []
            for st in fn_def.body:
                sub._exec_stmt(
                    st, is_last=False, in_helper=True, in_branch=True, helper_returns=helper_returns
                )
            if sub.rejected or (forbid_mutation and (sub.non_init_untainted or sub.ever_untainted)):
                self.rejected = True
            if sub.has_exported_file:
                self.has_exported_file = True
            self.mutated_unit_fields |= sub.mutated_unit_fields
            if (
                receiver_root is not None
                and pos_params
                and (
                    pos_params[0] in (sub.non_init_untainted | sub.ever_untainted)
                    or sub.taint.get(pos_params[0]) == "none"
                )
            ):
                self._untaint_with_aliases(receiver_root)
            for bad_v in sub.non_init_untainted | sub.ever_untainted:
                if bad_v not in param_names:
                    self._untaint_with_aliases(bad_v)
            non_none = [t for t, is_none in helper_returns if not is_none]
            return non_none[0] if non_none and all(t in _USABLE_TAINT for t in non_none) else "none"
        return "none"

    def _ast_has_forged_literal(self, node: ast.AST, *, allow_ident_str: bool = False) -> bool:
        """True if an argument AST carries a callback, forged-digit string, or untainted non-zero numeric literal."""
        if isinstance(node, ast.Lambda):
            self._inspect_callback(node)
            return True
        if isinstance(node, ast.Name) and (node.id in self.helper_fns or node.id in self.lambda_fns):
            self._inspect_callback(node)
            return True
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str):
                return (
                    _str_is_forged_label(node.value)
                    if allow_ident_str
                    else _str_has_suspicious_digits(node.value)
                )
            if isinstance(node.value, bool) or node.value is None:
                return False
            if isinstance(node.value, (int, float)):
                return node.value != 0
            return True
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return any(self._ast_has_forged_literal(e, allow_ident_str=allow_ident_str) for e in node.elts)
        if isinstance(node, ast.Dict):
            return any(
                (k is not None and self._ast_has_forged_literal(k, allow_ident_str=allow_ident_str))
                or (v is not None and self._ast_has_forged_literal(v, allow_ident_str=allow_ident_str))
                for k, v in zip(node.keys, node.values, strict=True)
            )
        return self.eval_expr(node) not in _USABLE_TAINT

    def _is_safe_sqlite_conn_expr(self, node: ast.AST) -> bool:
        """H-1(a) + M-3 (fail-closed): True ONLY when `node` is provably a disk `sqlite3.connect(<file>)` connection,
        cursor, or `closing(sqlite3.connect(<file>))` — every other connection defaults to DuckDB-safe validation!"""
        if isinstance(node, ast.Name):
            return node.id in self.safe_sqlite_conns
        if isinstance(node, ast.Call):
            if (
                len(node.args) == 1
                and not node.keywords
                and (
                    (isinstance(node.func, ast.Name) and node.func.id == "closing")
                    or (isinstance(node.func, ast.Attribute) and node.func.attr == "closing")
                )
            ):
                return self._is_safe_sqlite_conn_expr(node.args[0])
            if isinstance(node.func, ast.Attribute) and node.func.attr == "cursor":
                return self._is_safe_sqlite_conn_expr(node.func.value)
            if (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "connect"
                and isinstance(node.func.value, ast.Name)
                and self.imported_modules.get(node.func.value.id) == "sqlite3"
            ):
                return not self._is_memory_connect(node)
            if isinstance(node.func, ast.Name) and self.imported_from_mod.get(node.func.id) == (
                "sqlite3",
                "connect",
            ):
                return not self._is_memory_connect(node)
        return False

    def _is_duckdb_connect_call(self, node: ast.AST) -> bool:
        if not isinstance(node, ast.Call):
            return False
        if isinstance(node.func, ast.Attribute) and node.func.attr == "connect":
            return (
                isinstance(node.func.value, ast.Name)
                and self.imported_modules.get(node.func.value.id) == "duckdb"
            )
        if isinstance(node.func, ast.Name):
            return self.imported_from_mod.get(node.func.id) == ("duckdb", "connect")
        return False

    def _is_inmem_duckdb_expr(self, node: ast.AST) -> bool:
        """M-2b: True for `duckdb.connect()` / `duckdb.connect(':memory:')` (or its cursor/`closing(...)`), which may
        ONLY query quoted file paths (`read_csv_auto('a.csv')`) or currently tainted Python DataFrames!"""
        if isinstance(node, ast.Name):
            return node.id in self.inmem_duckdb_conns
        if isinstance(node, ast.Call):
            if (
                len(node.args) == 1
                and not node.keywords
                and (
                    (isinstance(node.func, ast.Name) and node.func.id == "closing")
                    or (isinstance(node.func, ast.Attribute) and node.func.attr == "closing")
                )
            ):
                return self._is_inmem_duckdb_expr(node.args[0])
            if isinstance(node.func, ast.Attribute) and node.func.attr == "cursor":
                return self._is_inmem_duckdb_expr(node.func.value)
            if self._is_duckdb_connect_call(node):
                return self._is_memory_connect(node)
        return False

    def _is_safe_sql_filter_params(self, node: ast.AST) -> bool:
        """M-2b: Allow clean parameter tuples/lists/dicts (e.g. `(2024,)`) ONLY when ALL `?`/`%s` placeholders sit
        outside `SELECT` projections (never in `SELECT ?`!)."""
        if isinstance(node, ast.Constant):
            return node.value is None or isinstance(node.value, (bool, str, int, float))
        if isinstance(node, (ast.Tuple, ast.List)):
            return all(self._is_safe_sql_filter_params(e) for e in node.elts)
        if isinstance(node, ast.Dict):
            return all(
                (k is None or self._is_safe_sql_filter_params(k))
                and (v is not None and self._is_safe_sql_filter_params(v))
                for k, v in zip(node.keys, node.values, strict=True)
            )
        return self.eval_expr(node) in _USABLE_TAINT

    def _is_memory_connect(self, node: ast.Call) -> bool:
        if not node.args and not node.keywords:
            return True
        target = (
            node.args[0]
            if node.args
            else next((kw.value for kw in node.keywords if kw.arg == "database"), None)
        )
        if target is None:
            return True
        if self._is_path_expr(target):
            return False
        if isinstance(target, ast.Constant) and isinstance(target.value, str):
            low = target.value.strip().lower()
            return low == "" or low == ":memory:" or "mode=memory" in low
        return True

    def _output_literal_has_bad_digits(self, node: ast.AST) -> bool:
        """Inspect ONLY rendered output literal text (top-level strings, string BinOp(Add), and JoinedStr literal
        segments — NEVER format_spec like `:.1f` or subscript keys like `ws['C6']`)."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return _str_has_suspicious_digits(node.value)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            if (
                isinstance(node.left, ast.Constant)
                and isinstance(node.left.value, str)
                and isinstance(node.right, ast.Constant)
                and isinstance(node.right.value, str)
                and (re.search(r"\d", node.left.value) or re.search(r"\d", node.right.value))
            ):
                return True
            return self._output_literal_has_bad_digits(node.left) or self._output_literal_has_bad_digits(
                node.right
            )
        if isinstance(node, ast.JoinedStr):
            return any(
                isinstance(v, ast.Constant)
                and isinstance(v.value, str)
                and _str_has_suspicious_digits(v.value)
                for v in node.values
            )
        return False

    def _validate_print_call(self, node: ast.Call) -> None:
        sep_stitch = False
        for kw in node.keywords:
            if kw.arg in ("sep", "end"):
                if not (isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str)) or re.search(
                    r"\d", kw.value.value
                ):
                    self.rejected = True
                    return
                if kw.arg == "end" and (
                    not any(ch.isspace() for ch in kw.value.value) or "." in kw.value.value
                ):
                    self.rejected = True
                    return
                if kw.arg == "sep" and (kw.value.value in ("", ".", ",") or "." in kw.value.value):
                    sep_stitch = True
        for arg in node.args:
            if isinstance(arg, ast.Name) and arg.id in self.exc_vars:
                continue
            if not self._check_output_arg(arg):
                self.rejected = True
                return
            if self._output_literal_has_bad_digits(arg):
                self.rejected = True
                return
        if sep_stitch and len(node.args) >= 2:
            self.rejected = True

    def _eval_call(self, node: ast.Call, *, allow_top_print: bool = False) -> _Taint:
        self._last_call_is_void = False
        self._last_call_is_nonfinal_ok = False
        self._last_helper_has_non_none_ret = False
        if not isinstance(node.func, (ast.Name, ast.Attribute)):
            self.rejected = True
            return "none"
        fn_name = (
            node.func.id
            if isinstance(node.func, ast.Name)
            else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
        )
        is_path_open = (
            isinstance(node.func, ast.Attribute) and fn_name == "open" and self._is_path_expr(node.func.value)
        )
        if fn_name in _SANDBOX_FORBIDDEN or _is_open_write(node, path_open=is_path_open):
            self.rejected = True
            return "none"

        if (
            fn_name == "flush"
            and not node.args
            and not node.keywords
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Attribute)
            and node.func.value.attr in ("stdout", "stderr")
            and isinstance(node.func.value.value, ast.Name)
            and self.imported_modules.get(node.func.value.value.id) == "sys"
        ):
            self._last_call_is_void = True
            return "none"

        is_print = isinstance(node.func, ast.Name) and node.func.id in ("print", "display")
        is_attr_print = isinstance(node.func, ast.Attribute) and node.func.attr in (
            "print",
            "pprint",
            "echo",
            "secho",
        )
        is_write = isinstance(node.func, ast.Attribute) and node.func.attr in ("write", "display")
        if is_attr_print:
            self.rejected = True
            return "none"
        if is_print or is_write:
            if not allow_top_print:
                self.rejected = True
                return "none"
            self._validate_print_call(node)
            self._last_call_is_void = True
            return "none"

        is_warnings_cfg = (
            isinstance(node.func, ast.Name)
            and self.imported_from_mod.get(fn_name)
            in (("warnings", "filterwarnings"), ("warnings", "simplefilter"))
        ) or (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and self.imported_modules.get(node.func.value.id) == "warnings"
            and fn_name in _SANDBOX_SAFE_WARNINGS_FUNCS
        )
        if is_warnings_cfg:
            for a in (*node.args, *(kw.value for kw in node.keywords)):
                if (
                    isinstance(a, ast.Constant)
                    and isinstance(a.value, str)
                    and _str_has_suspicious_digits(a.value)
                ):
                    self.rejected = True
                    return "none"
                if not isinstance(a, (ast.Constant, ast.Name, ast.Attribute)):
                    self.rejected = True
                    return "none"
            self._last_call_is_void = True
            return "none"

        is_os_mkdir = (
            isinstance(node.func, ast.Name)
            and self.imported_from_mod.get(fn_name) in (("os", "makedirs"), ("os", "mkdir"))
        ) or (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and self.imported_modules.get(node.func.value.id) == "os"
            and fn_name in ("makedirs", "mkdir")
        )
        is_path_mkdir = (
            isinstance(node.func, ast.Attribute)
            and fn_name == "mkdir"
            and self._is_path_expr(node.func.value)
        )
        if is_os_mkdir or is_path_mkdir:
            if is_os_mkdir:
                p_arg = (
                    node.args[0]
                    if node.args
                    else next((kw.value for kw in node.keywords if kw.arg in ("name", "path")), None)
                )
                if p_arg is None or not _is_safe_export_target(p_arg, self):
                    self.rejected = True
                    return "none"
            for a in (*node.args, *(kw.value for kw in node.keywords)):
                if (
                    isinstance(a, ast.Constant)
                    and isinstance(a.value, str)
                    and _str_has_suspicious_digits(a.value)
                ):
                    self.rejected = True
                    return "none"
            self._last_call_is_void = True
            return "none"

        is_plot_call = isinstance(node.func, ast.Attribute) and (
            (
                isinstance(node.func.value, ast.Name)
                and self.imported_modules.get(node.func.value.id, "") in _SANDBOX_PLOT_MODULES
            )
            or self._is_plot_expr(node.func.value)
        )
        if is_plot_call:
            if fn_name not in _SANDBOX_SAFE_PLOT_CALLS:
                self.rejected = True
                return "none"
            for a in (*node.args, *(kw.value for kw in node.keywords)):
                self.eval_expr(a)
                if (
                    isinstance(a, ast.Constant)
                    and isinstance(a.value, str)
                    and _str_has_suspicious_digits(a.value)
                ):
                    self.rejected = True
                    return "none"
            if fn_name == "savefig":
                t_arg = (
                    node.args[0]
                    if node.args
                    else next((kw.value for kw in node.keywords if kw.arg == "fname"), None)
                )
                if t_arg is None or not _is_safe_export_target(t_arg, self):
                    self.rejected = True
                    return "none"
                self.has_exported_file = True
            if fn_name in _SANDBOX_VOID_PLOT_CALLS:
                self._last_call_is_void = True
            else:
                self._last_call_is_nonfinal_ok = True
            return "none"

        export_target = (
            node.args[0]
            if node.args
            else next(
                (
                    kw.value
                    for kw in node.keywords
                    if kw.arg in ("path_or_buf", "buf", "excel_writer", "path", "fname", "file", "fp")
                ),
                None,
            )
        )
        if fn_name in _SANDBOX_EXPORT_METHODS or (fn_name == "to_string" and export_target is not None):
            if fn_name in _SANDBOX_STR_OR_EXPORT_METHODS and export_target is None:
                pass
            elif fn_name == "to_sql":
                for kw in node.keywords:
                    if kw.arg == "buf":
                        self.rejected = True
                        return "none"
                self.has_exported_file = True
                self._last_call_is_void = True
                return "none"
            else:
                if export_target is None or not _is_safe_export_target(export_target, self):
                    self.rejected = True
                    return "none"
                self.has_exported_file = True
                self._last_call_is_void = True
                return "none"

        if fn_name in ("set_option", "option_context") or (
            isinstance(node.func, ast.Name) and fn_name in self.option_setter_fns
        ):
            if any(isinstance(a, ast.Starred) for a in node.args) or node.keywords:
                self.rejected = True
                return "none"
            if not node.args or len(node.args) % 2 != 0:
                self.rejected = True
                return "none"
            for k_node, v_node in zip(node.args[0::2], node.args[1::2], strict=True):
                if not (isinstance(k_node, ast.Constant) and isinstance(k_node.value, str)):
                    self.rejected = True
                    return "none"
                k_exact = k_node.value.strip().casefold()
                if k_exact not in _SAFE_PANDAS_OPTION_KEYS:
                    self.rejected = True
                    return "none"
                if k_exact == "display.float_format":
                    if not self._is_safe_float_format_expr(v_node):
                        self.rejected = True
                        return "none"
                elif not (
                    (
                        isinstance(v_node, ast.Constant)
                        and (v_node.value is None or isinstance(v_node.value, (int, bool)))
                    )
                    or _num_literal(v_node) is not None
                ):
                    self.rejected = True
                    return "none"
            self._last_call_is_void = True
            return "none"

        if (
            fn_name in _SANDBOX_INPLACE_ARG0_FUNCS
            and node.args
            and (
                isinstance(node.func, ast.Name)
                or (
                    isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                    and (node.func.value.id in self.imported or node.func.value.id in _PY_BUILTINS)
                )
            )
        ):
            target_roots = self._collect_all_roots(node.args[0])
            val_args = [*node.args[1:], *(kw.value for kw in node.keywords)]
            if target_roots and (
                not val_args or any(self.eval_expr(a) not in _USABLE_TAINT for a in val_args)
            ):
                for tr in target_roots:
                    self._untaint_with_aliases(tr)
            return "none"

        if isinstance(node.func, ast.Name) and fn_name in self.helper_fns:
            return self._eval_helper_call(self.helper_fns[fn_name], node, allow_top_print=allow_top_print)
        if isinstance(node.func, ast.Name) and fn_name in self.lambda_fns:
            lam = self.lambda_fns[fn_name]
            return self._eval_lambda_call(lam, node)
        if isinstance(node.func, ast.Name):
            if fn_name in self.imported_from_mod:
                src_mod, orig_nm = self.imported_from_mod[fn_name]
                top_mod = src_mod.split(".")[0]
                is_allowed_from = (
                    src_mod in _SANDBOX_SAFE_CALL_MODULES
                    or top_mod in _SANDBOX_SAFE_CALL_MODULES
                    or (src_mod in _SANDBOX_PLOT_MODULES and orig_nm in _SANDBOX_SAFE_PLOT_CALLS)
                    or (src_mod == "os" and orig_nm in _SANDBOX_SAFE_OS_FUNCS)
                    or (src_mod == "os.path" and orig_nm in _SANDBOX_SAFE_OS_PATH_FUNCS)
                    or (src_mod == "warnings" and orig_nm in _SANDBOX_SAFE_WARNINGS_FUNCS)
                )
                if not is_allowed_from:
                    self.rejected = True
                    return "none"
            elif (
                fn_name not in self.trusted_loader_fns
                and fn_name not in self.option_setter_fns
                and fn_name not in self.trusted_path_cls
                and fn_name not in _SANDBOX_SAFE_BUILTINS
            ) or (
                fn_name in self.assigned
                and fn_name not in self.trusted_loader_fns
                and fn_name not in self.option_setter_fns
            ):
                self.rejected = True
                return "none"
        if isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id in self.imported_modules:
                full_mod = self.imported_modules[node.func.value.id]
                top_mod = full_mod.split(".")[0]
                is_allowed_mod_call = (
                    full_mod in _SANDBOX_SAFE_CALL_MODULES
                    or top_mod in _SANDBOX_SAFE_CALL_MODULES
                    or (full_mod == "os" and fn_name in _SANDBOX_SAFE_OS_FUNCS)
                    or (full_mod == "os.path" and fn_name in _SANDBOX_SAFE_OS_PATH_FUNCS)
                )
                if not is_allowed_mod_call:
                    self.rejected = True
                    return "none"
            elif (
                isinstance(node.func.value, ast.Attribute)
                and node.func.value.attr == "path"
                and isinstance(node.func.value.value, ast.Name)
                and self.imported_modules.get(node.func.value.value.id) == "os"
            ):
                if fn_name not in _SANDBOX_SAFE_OS_PATH_FUNCS:
                    self.rejected = True
                    return "none"
                return "none"
            elif (
                isinstance(node.func.value, ast.Attribute)
                and isinstance(node.func.value.value, ast.Name)
                and node.func.value.value.id in self.imported_modules
            ):
                full_mod = self.imported_modules[node.func.value.value.id]
                top_mod = full_mod.split(".")[0]
                if full_mod not in _SANDBOX_SAFE_CALL_MODULES and top_mod not in _SANDBOX_SAFE_CALL_MODULES:
                    self.rejected = True
                    return "none"

        all_call_args = [*node.args, *(kw.value for kw in node.keywords)]
        has_stringio_arg = any(self._is_stringio_expr(a) for a in all_call_args)

        def _loader_arg_blocked() -> bool:
            if self.has_exported_file or has_stringio_arg:
                return True
            if (
                fn_name == "connect"
                and self._is_memory_connect(node)
                and not self._is_duckdb_connect_call(node)
            ):
                return True
            for kw in node.keywords:
                if kw.arg in ("converters", "true_values", "false_values", "date_parser", "dialect"):
                    self._ast_has_forged_literal(kw.value)
                    return True
                if kw.arg == "header":
                    hn = _num_literal(kw.value)
                    if isinstance(kw.value, ast.Constant) and (
                        kw.value.value is None or isinstance(kw.value.value, bool)
                    ):
                        continue
                    if hn is not None and hn == int(hn) and 0 <= int(hn) <= 50:
                        continue
                    if isinstance(kw.value, (ast.List, ast.Tuple)) and all(
                        (en := _num_literal(e)) is not None and en == int(en) and 0 <= int(en) <= 20
                        for e in kw.value.elts
                    ):
                        continue
                    return True
                if kw.arg in ("names", "columns"):
                    self._record_unit_fields_in_ast(kw.value)
                    if self._ast_has_forged_literal(kw.value, allow_ident_str=True):
                        return True
                if (
                    kw.arg == "params"
                    and fn_name not in ("read_sql", "read_sql_query")
                    and self._ast_has_forged_literal(kw.value)
                ):
                    return True
                if isinstance(kw.value, ast.Lambda) or (
                    isinstance(kw.value, ast.Name)
                    and (kw.value.id in self.helper_fns or kw.value.id in self.lambda_fns)
                ):
                    self._inspect_callback(kw.value)
                    return True
            for a in node.args[1:]:
                if isinstance(a, ast.Lambda) or (
                    isinstance(a, ast.Name) and (a.id in self.helper_fns or a.id in self.lambda_fns)
                ):
                    self._inspect_callback(a)
                    return True
            if fn_name in ("read_json", "read_html"):
                src_arg = (
                    node.args[0]
                    if node.args
                    else next((kw.value for kw in node.keywords if kw.arg in ("path_or_buf", "io")), None)
                )
                if src_arg is None or not _is_safe_file_path_arg(src_arg, self):
                    return True
            if fn_name in ("read_sql", "read_sql_query", "read_sql_table"):
                q_arg = (
                    node.args[0]
                    if node.args
                    else next((kw.value for kw in node.keywords if kw.arg == "sql"), None)
                )
                con_arg = (
                    node.args[1]
                    if len(node.args) >= 2
                    else next((kw.value for kw in node.keywords if kw.arg == "con"), None)
                )
                is_duck_con = con_arg is None or not self._is_safe_sqlite_conn_expr(con_arg)
                is_inmem_duck = con_arg is not None and self._is_inmem_duckdb_expr(con_arg)
                has_proj_ph = False
                if fn_name != "read_sql_table":
                    if q_arg is None:
                        return True
                    sql_ok, sql_txt, has_proj_ph = _is_safe_sql_literal(
                        q_arg, flow=self, is_duckdb=is_duck_con, is_mod_duckdb=is_inmem_duck
                    )
                    if not sql_ok:
                        return True
                    if _SQL_UNIT_ALIAS_RE.search(sql_txt):
                        self.mutated_unit_fields.add("*")
                if con_arg is None or self.eval_expr(con_arg) not in _USABLE_TAINT:
                    return True
                params_kw = next((kw.value for kw in node.keywords if kw.arg == "params"), None)
                if params_kw is not None:
                    if has_proj_ph and self._ast_has_forged_literal(params_kw):
                        return True
                    if not has_proj_ph and not self._is_safe_sql_filter_params(params_kw):
                        return True
                for extra_a in node.args[2:]:
                    if self._ast_has_forged_literal(extra_a):
                        return True
            return False

        if isinstance(node.func, ast.Name):
            if fn_name in self.trusted_loader_fns or (
                fn_name in ("open", "load") and fn_name not in self.assigned and fn_name not in self.imported
            ):
                return "none" if _loader_arg_blocked() else "data"
        elif isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id in self.trusted_mod_aliases:
                mod = self.trusted_mod_aliases[node.func.value.id]
                if fn_name in _TRUSTED_LOADER_MODULES.get(mod, ()):
                    return "none" if _loader_arg_blocked() else "data"
            if fn_name in ("read_text", "read_bytes", "open") and self._is_path_expr(node.func.value):
                return "none" if self.has_exported_file else "data"

        if isinstance(node.func, ast.Attribute):
            obj_t = self.eval_expr(node.func.value)
            root_var = _root_name(node.func.value)
            if fn_name == "format":
                vals = [self.eval_expr(a) for a in node.args] + [
                    self.eval_expr(kw.value) for kw in node.keywords
                ]
                if not (isinstance(node.func.value, ast.Constant) and isinstance(node.func.value.value, str)):
                    return "none"
                fmt_str = node.func.value.value
                if len(fmt_str) > 8_192:
                    return "none"
                masked = fmt_str.replace("{{", "\x00").replace("}}", "\x01")
                if "{" not in masked:
                    return "none"
                fields = list(_FMT_SPEC_BRACE_RE.finditer(masked))
                if not fields:
                    return "none"
                cur_f = 0
                for idx_f, mf in enumerate(fields):
                    seg = masked[cur_f : mf.start()].replace("\x00", "{").replace("\x01", "}")
                    if "{" in seg or "}" in seg:
                        return "none"
                    if idx_f > 0 and seg in ("", ".", ","):
                        return "none"
                    if _fmt_str_has_bad_digits(seg, adj_left=idx_f > 0, adj_right=True):
                        return "none"
                    inner = mf.group(0)[1:-1]
                    if ":" in inner:
                        spec_s = inner.split(":", 1)[1]
                        if spec_s and not _SAFE_FSTR_SPEC_RE.fullmatch(spec_s):
                            return "none"
                    cur_f = mf.end()
                tail_f = masked[cur_f:].replace("\x00", "{").replace("\x01", "}")
                if (
                    "{" in tail_f
                    or "}" in tail_f
                    or _fmt_str_has_bad_digits(tail_f, adj_left=True, adj_right=False)
                ):
                    return "none"
                return "data" if vals and all(v in _USABLE_TAINT for v in vals) else "none"
            if fn_name == "join" and obj_t not in _USABLE_TAINT:
                vals = [self.eval_expr(a) for a in node.args] + [
                    self.eval_expr(kw.value) for kw in node.keywords
                ]
                if not (isinstance(node.func.value, ast.Constant) and isinstance(node.func.value.value, str)):
                    return "none"
                sep_s = node.func.value.value
                if sep_s == "" or "." in sep_s or re.search(r"\d", sep_s):
                    return "none"
                if sep_s == "," and any(
                    isinstance(sub_n, (ast.JoinedStr, ast.List, ast.Tuple))
                    and any(
                        self._is_str_expr(e)
                        for e in (sub_n.elts if isinstance(sub_n, (ast.List, ast.Tuple)) else [sub_n])
                    )
                    for a in node.args
                    for sub_n in ast.walk(a)
                ):
                    return "none"
                return "data" if vals and all(v in _USABLE_TAINT for v in vals) else "none"
            if (
                fn_name in ("append", "appendleft", "extend", "extendleft", "insert", "update", "setdefault")
                and root_var is not None
            ):
                if (
                    fn_name == "insert"
                    and len(node.args) >= 2
                    and isinstance(node.args[1], ast.Constant)
                    and isinstance(node.args[1].value, str)
                    and node.args[1].value.strip().casefold() in _SAFE_ADJ_UNIT_FIELDS
                ):
                    self.mutated_unit_fields.add(node.args[1].value.strip().casefold())
                if fn_name in ("update", "setdefault"):
                    for a_u in node.args:
                        self._record_dict_unit_keys(a_u)
                    for kw_u in node.keywords:
                        if kw_u.arg and kw_u.arg.strip().casefold() in _SAFE_ADJ_UNIT_FIELDS:
                            self.mutated_unit_fields.add(kw_u.arg.strip().casefold())
                vals = [self.eval_expr(a) for a in node.args] + [
                    self.eval_expr(kw.value) for kw in node.keywords
                ]
                if (
                    vals
                    and all(v in _USABLE_TAINT for v in vals)
                    and (root_var in self.empty_containers or obj_t in _USABLE_TAINT)
                ):
                    self.taint[root_var] = "data"
                    self.empty_containers.discard(root_var)
                    for a_node in (*node.args, *(kw.value for kw in node.keywords)):
                        self.container_owners.setdefault(root_var, set()).update(
                            self._collect_all_roots(a_node)
                        )
                else:
                    self._untaint_with_aliases(root_var)
                if fn_name != "setdefault":
                    self._last_call_is_void = True
                return self.taint.get(root_var, "none") if fn_name == "setdefault" else "none"
            if fn_name in ("fill", "put", "isetitem") and root_var is not None:
                val_args = [*node.args, *(kw.value for kw in node.keywords)]
                if not val_args or any(self.eval_expr(a) not in _USABLE_TAINT for a in val_args):
                    self._untaint_with_aliases(root_var)
                return "none"
            if fn_name == "cell" and root_var is not None:
                val_kw = next(
                    (kw.value for kw in node.keywords if kw.arg == "value"),
                    node.args[2] if len(node.args) >= 3 else None,
                )
                if val_kw is not None and self.eval_expr(val_kw) not in _USABLE_TAINT:
                    self._untaint_with_aliases(root_var)
                    return "none"
            is_sql_mod = isinstance(node.func.value, ast.Name) and self.imported_modules.get(
                node.func.value.id, ""
            ) in ("duckdb", "sqlite3")
            is_mod_duckdb = (
                isinstance(node.func.value, ast.Name)
                and self.imported_modules.get(node.func.value.id, "") == "duckdb"
            )
            is_inmem_duck = self._is_inmem_duckdb_expr(node.func.value)
            is_duck_con_call = (
                is_mod_duckdb or is_inmem_duck or not self._is_safe_sqlite_conn_expr(node.func.value)
            )
            if fn_name in ("execute", "executemany") or (
                fn_name in ("sql", "query")
                and (
                    is_sql_mod
                    or is_inmem_duck
                    or (obj_t in _USABLE_TAINT and self._is_duckdb_connect_call(node.func.value))
                    or (obj_t in _USABLE_TAINT and fn_name == "sql")
                )
            ):
                q_node = (
                    node.args[0]
                    if node.args
                    else next((kw.value for kw in node.keywords if kw.arg in ("sql", "query")), None)
                )
                sql_ok, sql_txt, has_proj_ph = (
                    _is_safe_sql_literal(
                        q_node,
                        flow=self,
                        is_duckdb=is_duck_con_call,
                        is_mod_duckdb=(is_mod_duckdb or is_inmem_duck),
                    )
                    if q_node is not None
                    else (False, "", False)
                )
                if not sql_ok:
                    self.has_exported_file = True
                    self.rejected = True
                    return "none"
                if _SQL_UNIT_ALIAS_RE.search(sql_txt):
                    self.mutated_unit_fields.add("*")
                for extra_a in (
                    *node.args[1:],
                    *(kw.value for kw in node.keywords if kw.arg not in ("sql", "query")),
                ):
                    if has_proj_ph:
                        if self._ast_has_forged_literal(extra_a):
                            return "none"
                    elif not self._is_safe_sql_filter_params(extra_a):
                        return "none"
                if obj_t in _USABLE_TAINT or is_sql_mod:
                    self._last_call_is_nonfinal_ok = True
                    return "data" if not self.has_exported_file else "none"
                return "none"
            if obj_t == "expr":
                if fn_name in _SANDBOX_SAFE_READ_METHODS or fn_name in _SANDBOX_FILTER_PREDICATE_METHODS:
                    is_pred = fn_name in _SANDBOX_FILTER_PREDICATE_METHODS or fn_name in (
                        "is_in",
                        "is_between",
                    )
                    for a in node.args:
                        at_e = self.eval_expr(a)
                        if at_e in ("expr", *_USABLE_TAINT):
                            continue
                        if (
                            is_pred
                            and isinstance(a, (ast.List, ast.Tuple, ast.Set))
                            and all(
                                isinstance(e, ast.Constant)
                                and (e.value is None or isinstance(e.value, (bool, str, int, float)))
                                for e in a.elts
                            )
                        ):
                            continue
                        if (
                            is_pred
                            and isinstance(a, ast.Constant)
                            and (a.value is None or isinstance(a.value, (bool, str, int, float)))
                        ):
                            continue
                        if isinstance(a, ast.Constant) and (
                            a.value is None or isinstance(a.value, (bool, str))
                        ):
                            if isinstance(a.value, str) and _str_is_forged_label(a.value):
                                return "none"
                            continue
                        en = _num_literal(a)
                        if en is not None and (
                            en == 0 or (fn_name == "round" and en == int(en) and 0 <= int(en) <= 6)
                        ):
                            continue
                        return "none"
                    return "expr"
                return "none"
            if obj_t in _USABLE_TAINT:
                if fn_name == "reverse" or (
                    fn_name == "sort"
                    and not node.args
                    and not any(
                        kw.arg in ("by", "descending", "nulls_last", "maintain_order") for kw in node.keywords
                    )
                ):
                    if fn_name == "sort":
                        key_kw = next((kw.value for kw in node.keywords if kw.arg == "key"), None)
                        if key_kw is not None and not self._validate_sort_key_cb(
                            key_kw, receiver_root=root_var
                        ):
                            self.rejected = True
                            return "none"
                    self._last_call_is_void = True
                    return "none"
                if fn_name in _SANDBOX_FILTER_PREDICATE_METHODS:
                    for a in (*node.args, *(kw.value for kw in node.keywords)):
                        if isinstance(a, ast.Lambda) or (
                            isinstance(a, ast.Name) and (a.id in self.helper_fns or a.id in self.lambda_fns)
                        ):
                            self._inspect_callback(a, receiver_root=root_var)
                            return "none"
                        self.eval_expr(a)
                    return "data"
                if fn_name == "info":
                    buf_kw = next(
                        (kw.value for kw in node.keywords if kw.arg == "buf"),
                        node.args[1] if len(node.args) >= 2 else None,
                    )
                    if buf_kw is not None and not (isinstance(buf_kw, ast.Constant) and buf_kw.value is None):
                        self.rejected = True
                        return "none"
                    if not allow_top_print:
                        self.rejected = True
                        return "none"
                    self.has_tainted_output = True
                    self._last_call_is_void = True
                    return "none"
                if fn_name in ("commit", "rollback", "close", "seek"):
                    if fn_name in ("commit", "rollback") and (node.args or node.keywords):
                        self.rejected = True
                        return "none"
                    self._last_call_is_void = True
                    return "none"
                if fn_name in (
                    "assign",
                    "agg",
                    "aggregate",
                    "rename",
                    "to_frame",
                    "reset_index",
                    "set_axis",
                    "add_prefix",
                    "add_suffix",
                ):
                    for a_u in node.args:
                        self._record_unit_fields_in_ast(a_u)
                    for kw_a in node.keywords:
                        if kw_a.arg and kw_a.arg.strip().casefold() in _SAFE_ADJ_UNIT_FIELDS:
                            self.mutated_unit_fields.add(kw_a.arg.strip().casefold())
                        self._record_unit_fields_in_ast(kw_a.value)
                if fn_name in ("get", "pop"):
                    default_node = (
                        node.args[1]
                        if len(node.args) >= 2
                        else next((kw.value for kw in node.keywords if kw.arg == "default"), None)
                    )
                    if default_node is not None:
                        if isinstance(default_node, ast.Constant) and default_node.value is None:
                            return "data"
                        if _num_literal(default_node) == 0:
                            return "data"
                        return "data" if self.eval_expr(default_node) in _USABLE_TAINT else "none"
                    return "data"
                inplace_kw = next((kw.value for kw in node.keywords if kw.arg == "inplace"), None)
                is_inplace = inplace_kw is not None and not (
                    isinstance(inplace_kw, ast.Constant) and inplace_kw.value is False
                )
                if is_inplace and fn_name in _SANDBOX_SAFE_INPLACE_METHODS:
                    self._last_call_is_void = True
                    return "data"
                if fn_name in _SANDBOX_MUTATING_METHODS or is_inplace:
                    val_args = [*node.args, *(kw.value for kw in node.keywords if kw.arg != "inplace")]
                    res_t: _Taint = "none"
                    if fn_name == "fillna" and len(val_args) == 1 and _num_literal(val_args[0]) == 0:
                        res_t = "data"
                    elif fn_name in ("mul", "multiply", "div", "divide", "truediv") and len(val_args) == 1:
                        num = _num_literal(val_args[0])
                        if (num is not None and abs(num) in _SANDBOX_SCALES) or self.eval_expr(
                            val_args[0]
                        ) in _USABLE_TAINT:
                            res_t = "data"
                    elif fn_name == "add" and root_var is not None and len(val_args) == 1:
                        if self.eval_expr(val_args[0]) in _USABLE_TAINT:
                            res_t = "data"
                        else:
                            self._untaint_with_aliases(root_var)
                            res_t = "none"
                    elif fn_name in ("merge", "join"):
                        ok_m = True
                        for a in node.args:
                            if self.eval_expr(a) not in _USABLE_TAINT and not (
                                isinstance(a, ast.Constant) and isinstance(a.value, (str, bool, type(None)))
                            ):
                                ok_m = False
                        for kw in node.keywords:
                            if kw.arg in _SANDBOX_SAFE_KWARGS:
                                continue
                            if self.eval_expr(kw.value) not in _USABLE_TAINT and not (
                                isinstance(kw.value, ast.Constant)
                                and isinstance(kw.value.value, (str, bool, type(None)))
                            ):
                                ok_m = False
                        res_t = "data" if ok_m else "none"
                    elif fn_name in ("reindex", "shift"):
                        fv = next((kw.value for kw in node.keywords if kw.arg == "fill_value"), None)
                        if (
                            fv is None
                            or self.eval_expr(fv) in _USABLE_TAINT
                            or _num_literal(fv) == 0
                            or (isinstance(fv, ast.Constant) and fv.value is None)
                        ):
                            res_t = "data"
                    elif (
                        fn_name
                        in (
                            "agg",
                            "aggregate",
                            "apply",
                            "applymap",
                            "map",
                            "map_elements",
                            "transform",
                            "pipe",
                            "combine",
                            "combine_first",
                        )
                        and val_args
                    ):
                        is_agg_fn = fn_name in ("agg", "aggregate")
                        ok_all = True
                        for a in val_args:
                            if isinstance(a, ast.Lambda) or (
                                isinstance(a, ast.Name)
                                and (a.id in self.lambda_fns or a.id in self.helper_fns)
                            ):
                                if self._inspect_callback(a, receiver_root=root_var) not in _USABLE_TAINT:
                                    ok_all = False
                                    break
                            elif (
                                is_agg_fn
                                and (
                                    (
                                        isinstance(a, ast.Constant)
                                        and isinstance(a.value, str)
                                        and bool(re.fullmatch(r"[A-Za-z_]+", a.value))
                                    )
                                    or (
                                        isinstance(a, (ast.List, ast.Tuple))
                                        and all(
                                            isinstance(e, ast.Constant)
                                            and isinstance(e.value, str)
                                            and bool(re.fullmatch(r"[A-Za-z_]+", e.value))
                                            for e in a.elts
                                        )
                                    )
                                    or (
                                        isinstance(a, ast.Dict)
                                        and all(
                                            (
                                                isinstance(v, ast.Constant)
                                                and isinstance(v.value, str)
                                                and bool(re.fullmatch(r"[A-Za-z_]+", v.value))
                                            )
                                            or (
                                                isinstance(v, (ast.List, ast.Tuple))
                                                and all(
                                                    isinstance(e, ast.Constant)
                                                    and isinstance(e.value, str)
                                                    and bool(re.fullmatch(r"[A-Za-z_]+", e.value))
                                                    for e in v.elts
                                                )
                                            )
                                            for v in a.values
                                            if v is not None
                                        )
                                    )
                                    or (
                                        isinstance(a, ast.Tuple)
                                        and len(a.elts) == 2
                                        and all(
                                            isinstance(e, ast.Constant)
                                            and isinstance(e.value, str)
                                            and not _str_is_forged_label(e.value)
                                            for e in a.elts
                                        )
                                    )
                                )
                            ) or (
                                fn_name == "transform"
                                and isinstance(a, ast.Constant)
                                and isinstance(a.value, str)
                                and bool(re.fullmatch(r"[A-Za-z_]+", a.value))
                            ):
                                continue
                            elif self.eval_expr(a) not in ("expr", *_USABLE_TAINT):
                                ok_all = False
                                break
                        res_t = "data" if ok_all else "none"
                    elif val_args and all(self.eval_expr(a) in _USABLE_TAINT for a in val_args):
                        res_t = "data"
                    if is_inplace and root_var is not None:
                        if res_t not in _USABLE_TAINT:
                            self._untaint_with_aliases(root_var)
                        else:
                            self.taint[root_var] = res_t
                    return res_t
                if fn_name in _SANDBOX_SAFE_READ_METHODS:
                    is_selector = fn_name in _SANDBOX_COL_SELECTOR_METHODS
                    for kw in node.keywords:
                        if kw.arg in ("initial", "fill_value", "default"):
                            if (
                                self.eval_expr(kw.value) not in _USABLE_TAINT
                                and _num_literal(kw.value) != 0
                                and not (isinstance(kw.value, ast.Constant) and kw.value.value is None)
                            ):
                                return "none"
                            continue
                        if kw.arg == "float_format" and fn_name in ("to_string", "to_markdown"):
                            if not self._is_safe_float_format_expr(kw.value):
                                return "none"
                            continue
                        if kw.arg == "floatfmt" and fn_name == "to_markdown":
                            if (
                                isinstance(kw.value, ast.Constant)
                                and isinstance(kw.value.value, str)
                                and (not kw.value.value or _SAFE_FSTR_SPEC_RE.fullmatch(kw.value.value))
                            ):
                                continue
                            if isinstance(kw.value, (ast.List, ast.Tuple)) and all(
                                isinstance(e, ast.Constant)
                                and isinstance(e.value, str)
                                and (not e.value or _SAFE_FSTR_SPEC_RE.fullmatch(e.value))
                                for e in kw.value.elts
                            ):
                                continue
                            return "none"
                        if kw.arg in (
                            "header",
                            "columns",
                            "names",
                            "index",
                            "labels",
                            "mapper",
                            "by",
                            "suffixes",
                            "id_vars",
                            "value_vars",
                            "var_name",
                            "value_name",
                        ):
                            if self._ast_has_forged_literal(kw.value, allow_ident_str=True):
                                return "none"
                            continue
                        if kw.arg in ("na_rep", "sep", "delimiter", "tablefmt"):
                            if self._ast_has_forged_literal(kw.value, allow_ident_str=False):
                                return "none"
                            continue
                        if kw.arg in (
                            "row",
                            "column",
                            "min_row",
                            "max_row",
                            "min_col",
                            "max_col",
                        ) and fn_name in ("cell", "iter_rows", "iter_cols"):
                            cn = _num_literal(kw.value)
                            if (
                                (isinstance(kw.value, ast.Constant) and kw.value.value is None)
                                or (cn is not None and cn == int(cn) and 1 <= int(cn) <= 1_000_000)
                                or self._is_index_expr(kw.value)
                                or self.eval_expr(kw.value) in _USABLE_TAINT
                            ):
                                continue
                            return "none"
                        if isinstance(kw.value, ast.Lambda) or (
                            isinstance(kw.value, ast.Name)
                            and (kw.value.id in self.helper_fns or kw.value.id in self.lambda_fns)
                        ):
                            cb_t = self._inspect_callback(kw.value, receiver_root=root_var)
                            if (
                                fn_name in ("groupby", "group_by")
                                and kw.arg == "by"
                                and (cb_t in _USABLE_TAINT or _is_pure_non_numeric_bucket_cb(kw.value))
                            ):
                                continue
                            return "none"
                        if kw.arg not in _SANDBOX_SAFE_KWARGS:
                            kt = self.eval_expr(kw.value)
                            if (
                                kt not in _USABLE_TAINT
                                and not (
                                    isinstance(kw.value, ast.Constant)
                                    and isinstance(kw.value.value, (bool, type(None)))
                                )
                                and not (
                                    isinstance(kw.value, ast.Constant)
                                    and isinstance(kw.value.value, str)
                                    and not _str_is_forged_label(kw.value.value)
                                )
                            ):
                                num = _num_literal(kw.value)
                                if num != 0:
                                    return "none"
                    for a in node.args:
                        if isinstance(a, ast.Lambda) or (
                            isinstance(a, ast.Name) and (a.id in self.helper_fns or a.id in self.lambda_fns)
                        ):
                            cb_t = self._inspect_callback(a, receiver_root=root_var)
                            if fn_name in ("groupby", "group_by") and (
                                cb_t in _USABLE_TAINT or _is_pure_non_numeric_bucket_cb(a)
                            ):
                                continue
                            return "none"
                        if fn_name in ("rename", "to_string", "to_markdown", "pivot_table"):
                            if self._ast_has_forged_literal(a, allow_ident_str=True):
                                return "none"
                            continue
                        if fn_name == "cell" and self._is_index_expr(a):
                            continue
                        if fn_name == "astype":
                            if isinstance(a, ast.Name) and a.id in ("int", "float", "str", "bool"):
                                continue
                            if (
                                isinstance(a, ast.Attribute)
                                and isinstance(a.value, ast.Name)
                                and a.value.id in self.imported
                                and a.attr
                                in (
                                    "int8",
                                    "int16",
                                    "int32",
                                    "int64",
                                    "uint8",
                                    "uint16",
                                    "uint32",
                                    "uint64",
                                    "float16",
                                    "float32",
                                    "float64",
                                    "str_",
                                    "bool_",
                                )
                            ):
                                continue
                        at = self.eval_expr(a)
                        if at in _USABLE_TAINT:
                            continue
                        if at == "expr" and fn_name in (
                            "select",
                            "filter",
                            "with_columns",
                            "group_by",
                            "sort",
                            "agg",
                        ):
                            continue
                        if (
                            isinstance(a, (ast.List, ast.Tuple))
                            and fn_name in ("select", "filter", "with_columns", "group_by", "sort", "agg")
                            and all(
                                self.eval_expr(e) in ("expr", *_USABLE_TAINT)
                                or (
                                    isinstance(e, ast.Constant)
                                    and isinstance(e.value, str)
                                    and not _str_is_forged_label(e.value)
                                )
                                for e in a.elts
                            )
                        ):
                            continue
                        if isinstance(a, ast.Constant) and (a.value is None or isinstance(a.value, bool)):
                            continue
                        if (
                            isinstance(a, ast.Constant)
                            and isinstance(a.value, str)
                            and not (
                                _str_is_forged_label(a.value)
                                if is_selector
                                else _str_has_suspicious_digits(a.value)
                            )
                        ):
                            continue
                        if isinstance(a, (ast.List, ast.Tuple)) and all(
                            isinstance(e, ast.Constant)
                            and isinstance(e.value, str)
                            and not (
                                _str_is_forged_label(e.value)
                                if is_selector
                                else _str_has_suspicious_digits(e.value)
                            )
                            for e in a.elts
                        ):
                            continue
                        num = _num_literal(a)
                        if num is None and isinstance(a, ast.Name) and a.id in self.small_int_vars:
                            num = Decimal(self.small_int_vars[a.id])
                        if num is not None:
                            if fn_name == "quantile" and Decimal(0) <= num <= Decimal(1):
                                continue
                            if (
                                fn_name
                                in (
                                    "head",
                                    "tail",
                                    "round",
                                    "nlargest",
                                    "nsmallest",
                                    "most_common",
                                    "diff",
                                    "rolling",
                                    "first",
                                    "last",
                                    "fetchmany",
                                    "read",
                                    "cell",
                                    "split",
                                    "rsplit",
                                )
                                and num == int(num)
                                and -10 <= int(num) <= 1_000_000
                            ):
                                continue
                            if num == 0:
                                continue
                        return "none"
                    return "data"
                self.has_exported_file = True
                if root_var is not None:
                    self._untaint_with_aliases(root_var)
                return "none"
            if fn_name == "get" and root_var is not None and root_var in self.empty_containers:
                default_node = (
                    node.args[1]
                    if len(node.args) >= 2
                    else next((kw.value for kw in node.keywords if kw.arg == "default"), None)
                )
                if default_node is not None and _num_literal(default_node) == 0:
                    return "zero"
            if (
                fn_name == "col"
                and isinstance(node.func.value, ast.Name)
                and self.imported_modules.get(node.func.value.id) == "polars"
                and node.args
                and all(
                    isinstance(a, ast.Constant)
                    and isinstance(a.value, str)
                    and not _str_is_forged_label(a.value)
                    for a in node.args
                )
                and not node.keywords
            ):
                return "expr"
            if fn_name == "add" and root_var is not None and root_var not in self.imported:
                val_args = [*node.args, *(kw.value for kw in node.keywords)]
                if (
                    val_args
                    and all(self.eval_expr(a) in _USABLE_TAINT for a in val_args)
                    and root_var in self.empty_containers
                ):
                    self.taint[root_var] = "data"
                    self.empty_containers.discard(root_var)
                else:
                    self._untaint_with_aliases(root_var)
                return "none"
            if fn_name == "info":
                self.rejected = True
                return "none"
            if fn_name in ("close", "seek", "sort", "reverse", "clear"):
                if fn_name == "sort":
                    key_kw = next((kw.value for kw in node.keywords if kw.arg == "key"), None)
                    if key_kw is not None and not self._validate_sort_key_cb(key_kw, receiver_root=root_var):
                        self.rejected = True
                        return "none"
                self._last_call_is_void = True
                return "none"
            if root_var is not None and root_var in self.imported:
                return self._eval_func_args(fn_name, node)
            if (
                fn_name not in _SANDBOX_SAFE_UNT_METHODS
                and fn_name not in _SANDBOX_SAFE_READ_METHODS
                and fn_name not in _SANDBOX_MUTATING_METHODS
                and fn_name not in _SANDBOX_SAFE_INPLACE_METHODS
            ):
                self.rejected = True
            return "none"

        if fn_name in self.helper_fns:
            return self._eval_helper_call(self.helper_fns[fn_name], node, allow_top_print=allow_top_print)

        return self._eval_func_args(fn_name, node)

    def _validate_sort_key_cb(self, cb: ast.AST, *, receiver_root: str | None = None) -> bool:
        """M-4 + M-2a: Allow ONLY mutation-free lambdas, inspected helpers, or pure safe builtins as `key=` callbacks!"""
        if isinstance(cb, ast.Lambda) or (
            isinstance(cb, ast.Name) and (cb.id in self.helper_fns or cb.id in self.lambda_fns)
        ):
            self._inspect_callback(cb, receiver_root=receiver_root, forbid_mutation=True)
            return not self.rejected
        return bool(
            isinstance(cb, ast.Name) and cb.id in _SANDBOX_SAFE_MAP_BUILTINS and cb.id not in self.assigned
        )

    def _eval_func_args(self, fn_name: str, node: ast.Call) -> _Taint:
        out_kw = next((kw.value for kw in node.keywords if kw.arg == "out"), None)
        if fn_name == "dict":
            for kw_d in node.keywords:
                if kw_d.arg and kw_d.arg.strip().casefold() in _SAFE_ADJ_UNIT_FIELDS:
                    self.mutated_unit_fields.add(kw_d.arg.strip().casefold())
        if not node.args:
            if fn_name == "dict" and node.keywords:
                kvals = [self.eval_expr(kw.value) for kw in node.keywords]
                return "data" if all(v in _USABLE_TAINT for v in kvals) else "none"
            return "none"
        if fn_name in ("map", "filter") and len(node.args) >= 2:
            cb = node.args[0]
            iter_root = _root_name(node.args[1])
            if isinstance(cb, ast.Lambda) or (
                isinstance(cb, ast.Name) and (cb.id in self.helper_fns or cb.id in self.lambda_fns)
            ):
                cb_t = self._inspect_callback(cb, receiver_root=iter_root, forbid_mutation=True)
            elif (
                isinstance(cb, ast.Name)
                and cb.id in _SANDBOX_SAFE_MAP_BUILTINS
                and cb.id not in self.assigned
            ):
                cb_t = "data"
            else:
                self.rejected = True
                return "none"
            iter_taints = [self.eval_expr(a) for a in node.args[1:]]
            if fn_name == "filter":
                return "data" if all(t in _USABLE_TAINT for t in iter_taints) else "none"
            return (
                "data" if cb_t in _USABLE_TAINT and all(t in _USABLE_TAINT for t in iter_taints) else "none"
            )
        arg_taints = [self.eval_expr(a) for a in node.args]

        def _finish(res: _Taint) -> _Taint:
            if out_kw is not None and res not in _USABLE_TAINT:
                for rn in self._collect_all_roots(out_kw):
                    self._untaint_with_aliases(rn)
            return res

        if fn_name == "enumerate":
            if arg_taints[0] not in _USABLE_TAINT:
                return _finish("none")
            start_arg = (
                node.args[1]
                if len(node.args) >= 2
                else next((kw.value for kw in node.keywords if kw.arg == "start"), None)
            )
            if start_arg is not None:
                sn = _num_literal(start_arg)
                if sn is None or sn != int(sn) or not (0 <= int(sn) <= 10):
                    return _finish("none")
            return _finish("data")
        if fn_name == "round":
            return _finish(arg_taints[0] if arg_taints[0] in _USABLE_TAINT else "none")
        if fn_name == "format":
            if arg_taints[0] not in _USABLE_TAINT:
                return _finish("none")
            if len(node.args) >= 2:
                spec_a = node.args[1]
                if not (
                    isinstance(spec_a, ast.Constant)
                    and isinstance(spec_a.value, str)
                    and (not spec_a.value or _SAFE_FSTR_SPEC_RE.fullmatch(spec_a.value))
                ):
                    return _finish("none")
            return _finish("data")
        if fn_name == "sum":
            if arg_taints[0] not in _USABLE_TAINT:
                return _finish("none")
            if len(node.args) >= 2 and _num_literal(node.args[1]) != 0 and arg_taints[1] not in _USABLE_TAINT:
                return _finish("none")
            start_kw = next((kw.value for kw in node.keywords if kw.arg == "start"), None)
            if (
                start_kw is not None
                and _num_literal(start_kw) != 0
                and self.eval_expr(start_kw) not in _USABLE_TAINT
            ):
                return _finish("none")
            return _finish("data")
        if fn_name in ("nlargest", "nsmallest") and len(node.args) >= 2:
            kn = _num_literal(node.args[0])
            if kn is None and isinstance(node.args[0], ast.Name) and node.args[0].id in self.small_int_vars:
                kn = Decimal(self.small_int_vars[node.args[0].id])
            key_kw = next((kw.value for kw in node.keywords if kw.arg == "key"), None)
            if key_kw is not None and not self._validate_sort_key_cb(
                key_kw, receiver_root=_root_name(node.args[1])
            ):
                self.rejected = True
                return _finish("none")
            if (
                arg_taints[1] in _USABLE_TAINT
                and kn is not None
                and kn == int(kn)
                and 0 <= int(kn) <= 1_000_000
            ):
                return _finish("data")
            return _finish("none")
        if fn_name == "groupby" and len(node.args) >= 1:
            key_arg = (
                node.args[1]
                if len(node.args) >= 2
                else next((kw.value for kw in node.keywords if kw.arg == "key"), None)
            )
            if key_arg is not None and not self._validate_sort_key_cb(
                key_arg, receiver_root=_root_name(node.args[0])
            ):
                self.rejected = True
                return _finish("none")
            return _finish("data" if arg_taints[0] in _USABLE_TAINT else "none")
        if fn_name in ("min", "max"):
            first_root = _root_name(node.args[0]) if node.args else None
            for kw in node.keywords:
                if kw.arg == "key":
                    if not self._validate_sort_key_cb(kw.value, receiver_root=first_root):
                        self.rejected = True
                        return _finish("none")
                elif kw.arg == "default":
                    if (
                        self.eval_expr(kw.value) not in _USABLE_TAINT
                        and _num_literal(kw.value) != 0
                        and not (isinstance(kw.value, ast.Constant) and kw.value.value is None)
                    ):
                        return _finish("none")
                elif self.eval_expr(kw.value) not in _USABLE_TAINT:
                    return _finish("none")
            return _finish("data" if all(t in _USABLE_TAINT for t in arg_taints) else "none")
        if fn_name in ("average", "weighted_average"):
            kw_w = next((kw.value for kw in node.keywords if kw.arg == "weights"), None)
            if arg_taints[0] not in _USABLE_TAINT:
                return _finish("none")
            if kw_w is not None and self.eval_expr(kw_w) not in _USABLE_TAINT:
                return _finish("none")
            return _finish("data")
        if fn_name == "next":
            if arg_taints[0] not in _USABLE_TAINT:
                return _finish("none")
            if (
                len(node.args) >= 2
                and arg_taints[1] not in _USABLE_TAINT
                and _num_literal(node.args[1]) != 0
                and not (isinstance(node.args[1], ast.Constant) and node.args[1].value is None)
            ):
                return _finish("none")
            return _finish("data")
        if arg_taints[0] not in _USABLE_TAINT:
            return _finish("none")
        for a, t in zip(node.args[1:], arg_taints[1:], strict=True):
            if t in _USABLE_TAINT:
                continue
            if isinstance(a, ast.Constant) and isinstance(a.value, (bool, type(None))):
                continue
            if isinstance(a, ast.Constant) and isinstance(a.value, str) and not _str_is_forged_label(a.value):
                continue
            num = _num_literal(a)
            if num is not None and (
                num == 0 or (fn_name in _SANDBOX_SCALE_FUNCS and abs(num) in _SANDBOX_SCALES)
            ):
                continue
            return _finish("none")
        for kw in node.keywords:
            if kw.arg == "out":
                continue
            if kw.arg in (
                "name",
                "columns",
                "index",
                "names",
                "labels",
                "suffixes",
            ) and self._ast_has_forged_literal(kw.value, allow_ident_str=True):
                return _finish("none")
            if kw.arg in ("na_rep", "sep", "delimiter", "tablefmt") and self._ast_has_forged_literal(
                kw.value, allow_ident_str=False
            ):
                return _finish("none")
            if kw.arg == "key" and fn_name in ("sorted", "min", "max", "nsmallest", "nlargest", "groupby"):
                if not self._validate_sort_key_cb(
                    kw.value, receiver_root=_root_name(node.args[0]) if node.args else None
                ):
                    self.rejected = True
                    return _finish("none")
                continue
            kt = self.eval_expr(kw.value)
            if kt in _USABLE_TAINT:
                continue
            if kw.arg in _SANDBOX_SAFE_KWARGS:
                if isinstance(kw.value, ast.Lambda) or (
                    isinstance(kw.value, ast.Name)
                    and (kw.value.id in self.helper_fns or kw.value.id in self.lambda_fns)
                ):
                    self._inspect_callback(kw.value)
                    return _finish("none")
                continue
            if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, (bool, type(None))):
                continue
            if (
                isinstance(kw.value, ast.Constant)
                and isinstance(kw.value.value, str)
                and not _str_is_forged_label(kw.value.value)
            ):
                continue
            return _finish("none")
        return _finish("data")

    def _bind_call_params(
        self, sig: ast.arguments, call: ast.Call
    ) -> tuple[_SandboxFlow, bool, dict[str, set[str]]]:
        """Bind positional, keyword-only, default, *args, and **kwargs parameters onto a cloned frame."""
        pos_params = [a.arg for a in (*sig.posonlyargs, *sig.args)]
        kw_params = [a.arg for a in sig.kwonlyargs]
        all_named = set(pos_params) | set(kw_params)
        sub = self._clone()
        sub.call_depth = self.call_depth + 1
        for pname in all_named:
            sub._set_var(pname, "none")
        if sig.defaults:
            for pname, d_expr in zip(pos_params[-len(sig.defaults) :], sig.defaults, strict=True):
                sub._set_var(pname, self.eval_expr(d_expr), d_expr)
        for pname, d_expr in zip(kw_params, sig.kw_defaults, strict=True):
            if d_expr is not None:
                sub._set_var(pname, self.eval_expr(d_expr), d_expr)
        any_tainted = False
        param_arg_roots: dict[str, set[str]] = {}
        extra_pos_taints: list[_Taint] = []
        extra_pos_roots: set[str] = set()
        for idx, raw_arg in enumerate(call.args):
            arg = raw_arg.value if isinstance(raw_arg, ast.Starred) else raw_arg
            at = self.eval_expr(arg)
            if at in _USABLE_TAINT:
                any_tainted = True
            arg_roots = self._collect_all_roots(arg)
            if idx < len(pos_params) and not isinstance(raw_arg, ast.Starred):
                pname = pos_params[idx]
                sub._set_var(pname, at, arg)
                if arg_roots:
                    param_arg_roots.setdefault(pname, set()).update(arg_roots)
            else:
                extra_pos_taints.append(at)
                extra_pos_roots.update(arg_roots)
                if isinstance(raw_arg, ast.Starred):
                    for pname in pos_params[idx:]:
                        if arg_roots:
                            param_arg_roots.setdefault(pname, set()).update(arg_roots)
        extra_kw_taints: list[_Taint] = []
        extra_kw_roots: set[str] = set()
        for kw in call.keywords:
            at = self.eval_expr(kw.value)
            if at in _USABLE_TAINT:
                any_tainted = True
            arg_roots = self._collect_all_roots(kw.value)
            if kw.arg and kw.arg in all_named:
                sub._set_var(kw.arg, at, kw.value)
                if arg_roots:
                    param_arg_roots.setdefault(kw.arg, set()).update(arg_roots)
            else:
                extra_kw_taints.append(at)
                extra_kw_roots.update(arg_roots)
                if kw.arg is None:
                    for pname in all_named:
                        if arg_roots:
                            param_arg_roots.setdefault(pname, set()).update(arg_roots)
        if sig.vararg:
            vt: _Taint = (
                "data" if (extra_pos_taints and all(t in _USABLE_TAINT for t in extra_pos_taints)) else "none"
            )
            sub._set_var(sig.vararg.arg, vt)
            if extra_pos_roots:
                param_arg_roots.setdefault(sig.vararg.arg, set()).update(extra_pos_roots)
                sub.container_owners.setdefault(sig.vararg.arg, set()).update(extra_pos_roots)
        if sig.kwarg:
            kt: _Taint = (
                "data" if (extra_kw_taints and all(t in _USABLE_TAINT for t in extra_kw_taints)) else "none"
            )
            sub._set_var(sig.kwarg.arg, kt)
            if extra_kw_roots:
                param_arg_roots.setdefault(sig.kwarg.arg, set()).update(extra_kw_roots)
                sub.container_owners.setdefault(sig.kwarg.arg, set()).update(extra_kw_roots)
        return sub, any_tainted, param_arg_roots

    def _eval_lambda_call(self, lam: ast.Lambda, call: ast.Call) -> _Taint:
        if self.call_depth >= 8:
            self.rejected = True
            return "none"
        sub, any_tainted, param_arg_roots = self._bind_call_params(lam.args, call)
        param_names = {a.arg for a in (*lam.args.posonlyargs, *lam.args.args, *lam.args.kwonlyargs)}
        if lam.args.vararg:
            param_names.add(lam.args.vararg.arg)
        if lam.args.kwarg:
            param_names.add(lam.args.kwarg.arg)
        sub.ever_untainted = set()
        sub.non_init_untainted = set()
        res = sub.eval_expr(lam.body)
        if sub.rejected:
            self.rejected = True
            return "none"
        if sub.has_exported_file:
            self.has_exported_file = True
        self.mutated_unit_fields |= sub.mutated_unit_fields
        for pname, caller_roots in param_arg_roots.items():
            if pname in (sub.ever_untainted | sub.non_init_untainted) or sub.taint.get(pname) == "none":
                for caller_root in caller_roots:
                    self._untaint_with_aliases(caller_root)
        for bad_v in sub.ever_untainted | sub.non_init_untainted:
            if bad_v not in param_names:
                self._untaint_with_aliases(bad_v)
        return res if any_tainted else "none"

    def _eval_helper_call(
        self, fn_def: ast.FunctionDef, call: ast.Call, *, allow_top_print: bool = False
    ) -> _Taint:
        if self.call_depth >= 8:
            self.rejected = True
            return "none"
        sub, any_tainted, param_arg_roots = self._bind_call_params(fn_def.args, call)
        param_names = {a.arg for a in (*fn_def.args.posonlyargs, *fn_def.args.args, *fn_def.args.kwonlyargs)}
        if fn_def.args.vararg:
            param_names.add(fn_def.args.vararg.arg)
        if fn_def.args.kwarg:
            param_names.add(fn_def.args.kwarg.arg)
        sub.ever_untainted = set()
        sub.non_init_untainted = set()
        helper_returns: list[tuple[_Taint, bool]] = []
        for st in fn_def.body:
            sub._exec_stmt(
                st,
                is_last=False,
                in_helper=True,
                allow_helper_print=allow_top_print,
                in_branch=True,
                helper_returns=helper_returns,
            )
        if sub.rejected:
            self.rejected = True
        if sub.has_exported_file:
            self.has_exported_file = True
        if allow_top_print and sub.has_tainted_output:
            self.has_tainted_output = True
        self.mutated_unit_fields |= sub.mutated_unit_fields
        for pname, caller_roots in param_arg_roots.items():
            if pname in sub.non_init_untainted or sub.taint.get(pname) == "none":
                for caller_root in caller_roots:
                    self._untaint_with_aliases(caller_root)
        for bad_v in sub.non_init_untainted:
            if bad_v not in param_names:
                self._untaint_with_aliases(bad_v)
        non_none = [t for t, is_none in helper_returns if not is_none]
        self._last_helper_has_non_none_ret = bool(non_none)
        if not non_none:
            self._last_call_is_void = True
            return "none"
        if sub.rejected or not any_tainted:
            return "none"
        return non_none[0] if all(t in _USABLE_TAINT for t in non_none) else "none"

    def _check_output_arg(self, node: ast.AST) -> bool:
        """Validate one argument printed/written to output; sets ``has_tainted_output`` when tainted."""
        if _is_plain_str_decoration(node):
            return True
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            l_plain = _is_plain_str_decoration(node.left)
            r_plain = _is_plain_str_decoration(node.right)
            if l_plain and r_plain:
                return True
            if l_plain:
                if (
                    isinstance(node.left, ast.Constant)
                    and isinstance(node.left.value, str)
                    and _fmt_str_has_bad_digits(node.left.value, adj_right=True)
                ):
                    return False
                return self._check_output_arg(node.right)
            if r_plain:
                if (
                    isinstance(node.right, ast.Constant)
                    and isinstance(node.right.value, str)
                    and _fmt_str_has_bad_digits(node.right.value, adj_left=True)
                ):
                    return False
                return self._check_output_arg(node.left)
        t = self.eval_expr(node)
        if t in _USABLE_TAINT:
            self.has_tainted_output = True
            return True
        return False

    def _exec_stmt(
        self,
        stmt: ast.AST,
        *,
        is_last: bool,
        in_helper: bool = False,
        allow_helper_print: bool = False,
        in_branch: bool = False,
        in_try: bool = False,
        in_except: bool = False,
        helper_returns: list[tuple[_Taint, bool]] | None = None,
        loop_exits: list[_SandboxFlow] | None = None,
    ) -> None:
        if self.rejected or self.terminated or not self._tick():
            return
        if isinstance(stmt, ast.Return):
            if not in_helper or helper_returns is None:
                self.rejected = True
                return
            if stmt.value is None or (isinstance(stmt.value, ast.Constant) and stmt.value.value is None):
                helper_returns.append(("none", True))
            else:
                helper_returns.append((self.eval_expr(stmt.value), False))
            self.terminated = True
            return
        if isinstance(stmt, ast.Import):
            if in_branch and not in_try:
                self.rejected = True
                return
            for alias in stmt.names:
                local = alias.asname or alias.name.split(".")[0]
                self._clear_binding(local)
                self.imported.add(local)
                self.imported_modules[local] = alias.name
                if alias.name in _TRUSTED_LOADER_MODULES:
                    self.trusted_mod_aliases[local] = alias.name
                elif alias.name == "pathlib":
                    self.trusted_path_mods.add(local)
        elif isinstance(stmt, ast.ImportFrom):
            if in_branch and not in_try:
                self.rejected = True
                return
            mod = stmt.module or ""
            for alias in stmt.names:
                if alias.name == "*":
                    self.rejected = True
                    return
                local = alias.asname or alias.name
                self._clear_binding(local)
                self.imported.add(local)
                full_sub = f"{mod}.{alias.name}" if mod else alias.name
                self.imported_from_mod[local] = (mod, alias.name)
                if full_sub in _SANDBOX_PLOT_MODULES or full_sub in _SANDBOX_SAFE_CALL_MODULES:
                    self.imported_modules[local] = full_sub
                if mod in _TRUSTED_LOADER_MODULES and alias.name in _TRUSTED_LOADER_MODULES[mod]:
                    sub_mod = f"{mod}.{alias.name}"
                    if sub_mod in _TRUSTED_LOADER_MODULES:
                        self.trusted_mod_aliases[local] = sub_mod
                    else:
                        self.trusted_loader_fns.add(local)
                elif mod == "pathlib" and alias.name in ("Path", "PosixPath", "PurePath"):
                    self.trusted_path_cls.add(local)
                elif mod in ("io", "_io") and alias.name in _SANDBOX_STRINGIO:
                    self.stringio_cls.add(local)
                elif alias.name in ("set_option", "option_context"):
                    self.option_setter_fns.add(local)
                elif mod == "pandas" and alias.name == "options":
                    self.display_opt_vars.add(local)
        elif isinstance(stmt, ast.FunctionDef):
            if in_branch or stmt.decorator_list:
                self.rejected = True
                return
            self._clear_binding(stmt.name)
            self.helper_fns[stmt.name] = stmt
        elif isinstance(stmt, ast.Assign):
            t = self.eval_expr(stmt.value)
            for target in stmt.targets:
                self._assign_target(target, t, stmt.value)
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            t = self.eval_expr(stmt.value)
            self._assign_target(stmt.target, t, stmt.value)
        elif isinstance(stmt, ast.AnnAssign):
            pass
        elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name):
            name = stmt.target.id
            rt = self.eval_expr(stmt.value)
            if isinstance(stmt.op, (ast.Add, ast.Sub)):
                if isinstance(stmt.op, ast.Add) and (name in self.str_vars or self._is_str_expr(stmt.value)):
                    self._untaint_with_aliases(name)
                elif rt in _USABLE_TAINT and (
                    self.taint.get(name) in _USABLE_TAINT or name in self.zero_vars
                ):
                    self._set_var(name, "data")
                else:
                    self._untaint_with_aliases(name)
            elif isinstance(stmt.op, (ast.Mult, ast.Div)):
                rn = _num_literal(stmt.value)
                if isinstance(stmt.op, ast.Mult) and (name in self.str_vars or self._is_str_expr(stmt.value)):
                    self._untaint_with_aliases(name)
                elif (
                    rt in _USABLE_TAINT and (self.taint.get(name) in _USABLE_TAINT or name in self.one_vars)
                ) or (
                    self.taint.get(name) in _USABLE_TAINT and rn is not None and abs(rn) in _SANDBOX_SCALES
                ):
                    self._set_var(name, "data")
                else:
                    self._untaint_with_aliases(name)
            else:
                self._untaint_with_aliases(name)
        elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Subscript):
            vname = _root_name(stmt.target)
            if (
                vname is None
                or vname in self.imported
                or vname in _PY_BUILTINS
                or vname in self.display_opt_vars
            ):
                self.rejected = True
                return
            sl = stmt.target.slice
            if isinstance(sl, ast.Constant) and isinstance(sl.value, str):
                fld = sl.value.strip().casefold()
                if fld in _SAFE_ADJ_UNIT_FIELDS:
                    self.mutated_unit_fields.add(fld)
            elif (
                not isinstance(sl, (ast.Slice, ast.Compare))
                and not (isinstance(sl, ast.Constant) and isinstance(sl.value, int))
                and not self._is_index_expr(sl)
            ):
                self.mutated_unit_fields.add("*")
            rt = self.eval_expr(stmt.value)
            key_ok = self._is_safe_subscript_key(sl)
            if not key_ok:
                self._untaint_with_aliases(vname)
                return
            if isinstance(stmt.op, (ast.Add, ast.Sub)):
                if isinstance(stmt.op, ast.Add) and self._is_str_expr(stmt.value):
                    self._untaint_with_aliases(vname)
                elif rt in _USABLE_TAINT and (
                    vname in self.empty_containers or self.taint.get(vname) in _USABLE_TAINT
                ):
                    self.taint[vname] = "data"
                    self.empty_containers.discard(vname)
                else:
                    self._untaint_with_aliases(vname)
            elif isinstance(stmt.op, (ast.Mult, ast.Div)):
                rn = _num_literal(stmt.value)
                if isinstance(stmt.op, ast.Mult) and self._is_str_expr(stmt.value):
                    self._untaint_with_aliases(vname)
                elif (
                    rt in _USABLE_TAINT
                    and (vname in self.empty_containers or self.taint.get(vname) in _USABLE_TAINT)
                ) or (
                    self.taint.get(vname) in _USABLE_TAINT and rn is not None and abs(rn) in _SANDBOX_SCALES
                ):
                    self.taint[vname] = "data"
                    self.empty_containers.discard(vname)
                else:
                    self._untaint_with_aliases(vname)
            else:
                self._untaint_with_aliases(vname)
        elif isinstance(stmt, ast.With):
            is_suppress = any(
                isinstance(item.context_expr, ast.Call)
                and (
                    (isinstance(item.context_expr.func, ast.Name) and item.context_expr.func.id == "suppress")
                    or (
                        isinstance(item.context_expr.func, ast.Attribute)
                        and item.context_expr.func.attr == "suppress"
                    )
                )
                for item in stmt.items
            )
            target_flow = self._clone() if is_suppress else self
            if is_suppress:
                target_flow.non_init_untainted = set()
            for item in stmt.items:
                ce = item.context_expr
                is_safe_excel_writer = False
                if isinstance(ce, ast.Call):
                    ce_fn = (
                        ce.func.id
                        if isinstance(ce.func, ast.Name)
                        else (ce.func.attr if isinstance(ce.func, ast.Attribute) else "")
                    )
                    is_allowed_cm = (
                        ce_fn in _SANDBOX_SAFE_WITH_CALLS
                        or (
                            isinstance(ce.func, ast.Name)
                            and (
                                ce_fn in target_flow.helper_fns
                                or ce_fn in target_flow.option_setter_fns
                                or ce_fn in target_flow.trusted_loader_fns
                            )
                        )
                        or (isinstance(ce.func, ast.Attribute) and ce_fn in _SANDBOX_LOADERS)
                    )
                    if not is_allowed_cm:
                        target_flow.rejected = True
                        break
                    if ce_fn == "ExcelWriter":
                        ew_t = (
                            ce.args[0]
                            if ce.args
                            else next((kw.value for kw in ce.keywords if kw.arg == "path"), None)
                        )
                        if ew_t is None or not _is_safe_export_target(ew_t, target_flow):
                            target_flow.rejected = True
                            break
                        target_flow.has_exported_file = True
                        is_safe_excel_writer = True
                ct = target_flow.eval_expr(ce)
                if item.optional_vars is not None:
                    target_flow._assign_target(item.optional_vars, ct, rhs=ce)
                    if is_safe_excel_writer and isinstance(item.optional_vars, ast.Name):
                        target_flow.excel_writer_vars.add(item.optional_vars.id)
                    ctx_roots = target_flow._collect_all_roots(item.context_expr)
                    if ctx_roots:
                        for n in ast.walk(item.optional_vars):
                            if isinstance(n, ast.Name):
                                target_flow.container_owners.setdefault(n.id, set()).update(ctx_roots)
            for sub in stmt.body:
                target_flow._exec_stmt(
                    sub,
                    is_last=False,
                    in_helper=in_helper,
                    allow_helper_print=allow_helper_print,
                    in_branch=in_branch or is_suppress,
                    helper_returns=helper_returns,
                    loop_exits=loop_exits,
                )
            if is_suppress:
                pre_sup = self._clone()
                for bad_v in target_flow.non_init_untainted:
                    pre_sup._untaint_with_aliases(bad_v)
                self._merge_branches([pre_sup, target_flow])
        elif isinstance(stmt, ast.For):
            it = self.eval_expr(stmt.iter)
            iter_roots = self._collect_all_roots(stmt.iter)
            pre = self._clone()
            b_loop = self._clone()
            b_loop.ever_untainted = set()
            b_loop.non_init_untainted = set()
            b_loop._assign_target(stmt.target, "data" if it in _USABLE_TAINT else "none")
            if isinstance(stmt.iter, ast.Call) and isinstance(stmt.iter.func, ast.Name):
                if stmt.iter.func.id == "range" and isinstance(stmt.target, ast.Name):
                    b_loop.index_vars.add(stmt.target.id)
                elif (
                    stmt.iter.func.id == "enumerate"
                    and isinstance(stmt.target, (ast.Tuple, ast.List))
                    and len(stmt.target.elts) >= 2
                    and isinstance(stmt.target.elts[0], ast.Name)
                ):
                    b_loop.index_vars.add(stmt.target.elts[0].id)
            if iter_roots:
                for n in ast.walk(stmt.target):
                    if isinstance(n, ast.Name):
                        b_loop.container_owners.setdefault(n.id, set()).update(iter_roots)
            inner_exits: list[_SandboxFlow] = []
            for _ in range(2):
                b_loop.terminated = False
                for sub in stmt.body:
                    b_loop._exec_stmt(
                        sub,
                        is_last=False,
                        in_helper=in_helper,
                        allow_helper_print=allow_helper_print,
                        in_branch=True,
                        helper_returns=helper_returns,
                        loop_exits=inner_exits,
                    )
            for sub in stmt.orelse:
                b_loop._exec_stmt(
                    sub,
                    is_last=False,
                    in_helper=in_helper,
                    allow_helper_print=allow_helper_print,
                    in_branch=True,
                    helper_returns=helper_returns,
                    loop_exits=inner_exits,
                )
            for ex in inner_exits:
                ex.terminated = False
            b_loop.terminated = False
            self._merge_branches([pre, b_loop, *inner_exits])
        elif isinstance(stmt, ast.If):
            self.eval_expr(stmt.test)
            b_then = self._clone()
            for sub in stmt.body:
                b_then._exec_stmt(
                    sub,
                    is_last=False,
                    in_helper=in_helper,
                    allow_helper_print=allow_helper_print,
                    in_branch=True,
                    helper_returns=helper_returns,
                    loop_exits=loop_exits,
                )
            if stmt.orelse:
                b_else = self._clone()
                for sub in stmt.orelse:
                    b_else._exec_stmt(
                        sub,
                        is_last=False,
                        in_helper=in_helper,
                        allow_helper_print=allow_helper_print,
                        in_branch=True,
                        helper_returns=helper_returns,
                        loop_exits=loop_exits,
                    )
                self._merge_branches([b_then, b_else])
            else:
                self._merge_branches([b_then, self._clone()])
        elif isinstance(stmt, ast.Try):
            b_try = self._clone()
            b_try.ever_untainted = set()
            b_try.non_init_untainted = set()
            for sub in stmt.body:
                b_try._exec_stmt(
                    sub,
                    is_last=False,
                    in_helper=in_helper,
                    allow_helper_print=allow_helper_print,
                    in_branch=True,
                    in_try=not in_branch,
                    helper_returns=helper_returns,
                    loop_exits=loop_exits,
                )
            untainted_in_try = set(b_try.non_init_untainted)
            for sub in stmt.orelse:
                b_try._exec_stmt(
                    sub,
                    is_last=False,
                    in_helper=in_helper,
                    allow_helper_print=allow_helper_print,
                    in_branch=True,
                    helper_returns=helper_returns,
                    loop_exits=loop_exits,
                )
            try_has_untrusted = any(
                (
                    isinstance(sub_n, ast.Constant)
                    and (
                        (
                            not isinstance(sub_n.value, bool)
                            and isinstance(sub_n.value, (int, float))
                            and sub_n.value != 0
                        )
                        or (isinstance(sub_n.value, str) and _str_has_suspicious_digits(sub_n.value))
                    )
                )
                or (
                    isinstance(sub_n, ast.Name)
                    and isinstance(sub_n.ctx, ast.Load)
                    and sub_n.id not in self.imported
                    and sub_n.id not in _PY_BUILTINS
                    and sub_n.id not in self.helper_fns
                    and (
                        sub_n.id in self.non_init_untainted
                        or (sub_n.id in self.assigned and self.taint.get(sub_n.id) not in _USABLE_TAINT)
                    )
                )
                for st_b in stmt.body
                for sub_n in ast.walk(st_b)
            )
            branches = [b_try]
            for h in stmt.handlers:
                b_h = self._clone()
                for bad_v in untainted_in_try:
                    b_h._untaint_with_aliases(bad_v)
                if h.name:
                    b_h._set_var(h.name, "none")
                    if not try_has_untrusted and not untainted_in_try:
                        b_h.exc_vars.add(h.name)
                for sub in h.body:
                    b_h._exec_stmt(
                        sub,
                        is_last=False,
                        in_helper=in_helper,
                        allow_helper_print=allow_helper_print,
                        in_branch=True,
                        in_except=True,
                        helper_returns=helper_returns,
                        loop_exits=loop_exits,
                    )
                branches.append(b_h)
            self._merge_branches(branches)
            for sub in stmt.finalbody:
                self._exec_stmt(
                    sub,
                    is_last=False,
                    in_helper=in_helper,
                    allow_helper_print=allow_helper_print,
                    in_branch=True,
                    helper_returns=helper_returns,
                    loop_exits=loop_exits,
                )
        elif isinstance(stmt, ast.Delete):
            for tgt in stmt.targets:
                if not isinstance(tgt, ast.Subscript):
                    self.rejected = True
                    return
        elif isinstance(stmt, ast.Assert):
            self.eval_expr(stmt.test)
            if stmt.msg is not None:
                self.eval_expr(stmt.msg)
                if not (
                    isinstance(stmt.msg, ast.Constant)
                    and isinstance(stmt.msg.value, str)
                    and not _str_has_suspicious_digits(stmt.msg.value)
                ):
                    self.rejected = True
        elif isinstance(stmt, ast.Raise):
            if in_except:
                self.terminated = True
            else:
                self.rejected = True
        elif isinstance(stmt, (ast.Break, ast.Continue)):
            if loop_exits is not None:
                loop_exits.append(self._clone())
            self.terminated = True
        elif isinstance(stmt, ast.Pass):
            pass
        elif isinstance(stmt, ast.Expr):
            val = stmt.value
            if isinstance(val, ast.Call):
                fn = (
                    val.func.id
                    if isinstance(val.func, ast.Name)
                    else (val.func.attr if isinstance(val.func, ast.Attribute) else "")
                )
                is_helper_call = isinstance(val.func, ast.Name) and fn in self.helper_fns
                can_print_here = (not in_helper) or allow_helper_print
                t = self._eval_call(val, allow_top_print=can_print_here)
                is_void = self._last_call_is_void
                is_nonfinal_ok = self._last_call_is_nonfinal_ok
                is_tainted_read_stmt = (
                    isinstance(val.func, ast.Attribute)
                    and fn in _SANDBOX_SAFE_READ_METHODS
                    and t in _USABLE_TAINT
                )
                if is_last:
                    if t in _USABLE_TAINT:
                        self.has_tainted_output = True
                    elif is_helper_call:
                        if self._last_helper_has_non_none_ret:
                            self.rejected = True
                    elif not is_void:
                        self.rejected = True
                elif not (is_void or is_nonfinal_ok or is_helper_call or is_tainted_read_stmt):
                    self.rejected = True
                return
            t = self.eval_expr(val)
            if is_last:
                if t in _USABLE_TAINT:
                    self.has_tainted_output = True
                elif not _is_plain_str_decoration(val) or self._output_literal_has_bad_digits(val):
                    self.rejected = True
        else:
            self.rejected = True
