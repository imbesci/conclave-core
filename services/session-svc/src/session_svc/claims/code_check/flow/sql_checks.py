from __future__ import annotations

import ast
from collections.abc import Sequence
from typing import TYPE_CHECKING

from session_svc.claims.code_check.python_rules.taint import _USABLE_TAINT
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
from session_svc.claims.code_check.strings import _str_has_suspicious_digits

if TYPE_CHECKING:
    from session_svc.claims.code_check.flow.sandbox_flow import _SandboxFlow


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


def _validate_from_items(
    cte_names: frozenset[str],
    flow: _SandboxFlow | None,
    is_duckdb: bool,
    is_mod_duckdb: bool,
    items: list[list[tuple[str, str]]],
) -> bool:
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

    return _validate_from_items(cte_names, flow, is_duckdb, is_mod_duckdb, items)


def _check_every_select(
    flow: _SandboxFlow | None,
    is_duckdb: bool,
    is_mod_duckdb: bool,
    raw_q,
    toks,
    all_clause_from_indices: set[int],
    cte_defs: list[tuple[str, int, int]],
    is_recursive_with,
) -> tuple[bool, str, bool]:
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

    return _check_every_select(
        flow, is_duckdb, is_mod_duckdb, raw_q, toks, all_clause_from_indices, cte_defs, is_recursive_with
    )
