from __future__ import annotations

import re

_SQL_SAFE_FILE_FUNCS = frozenset(
    {
        "read_csv",
        "read_csv_auto",
        "read_parquet",
        "read_json",
        "read_json_auto",
        "read_ndjson",
        "read_ndjson_auto",
        "read_xlsx",
    }
)


_SQL_FILE_PATH_RE = re.compile(
    r"\.(?:csv|tsv|parquet|pq|json|jsonl|ndjson|xlsx|xls|db|sqlite|duckdb)$", re.IGNORECASE
)


_SQL_FORBIDDEN_KEYWORDS = frozenset(
    {
        "values",
        "insert",
        "update",
        "delete",
        "create",
        "drop",
        "alter",
        "attach",
        "detach",
        "copy",
        "pragma",
        "load",
        "install",
        "call",
        "set",
        "export",
        "import",
        "prepare",
        "execute",
        "pivot",
        "unpivot",
        "generate_series",
        "range",
        "unnest",
        "json_each",
        "json_tree",
    }
)


_SQL_CLAUSE_STOPS = frozenset(
    {
        "where",
        "group",
        "having",
        "order",
        "limit",
        "offset",
        "window",
        "qualify",
        "fetch",
        "union",
        "intersect",
        "except",
    }
)


_SQL_JOIN_MODIFIERS = frozenset(
    {
        "inner",
        "left",
        "right",
        "full",
        "outer",
        "cross",
        "natural",
        "anti",
        "semi",
        "positional",
        "lateral",
        "as",
    }
)


_SQL_SCALE_NUMS = frozenset(
    {
        "1",
        "1.0",
        "100",
        "100.0",
        "1000",
        "1000.0",
        "10000",
        "10000.0",
        "1000000",
        "1000000.0",
        "1000000000",
        "1000000000.0",
        "1e3",
        "1e6",
        "1e9",
        "1e-2",
        "1e-3",
        "1e-6",
        "0.01",
        "0.001",
    }
)


_SQL_TYPE_PREC_NAMES = frozenset(
    {
        "decimal",
        "numeric",
        "dec",
        "fixed",
        "varchar",
        "char",
        "character",
        "nvarchar",
        "nchar",
        "varbinary",
    }
)


_SQL_WINDOW_STR_INT_FUNCS = frozenset(
    {
        "lag",
        "lead",
        "substr",
        "substring",
        "left",
        "right",
        "nth_value",
        "ntile",
        "split_part",
        "trunc",
    }
)
