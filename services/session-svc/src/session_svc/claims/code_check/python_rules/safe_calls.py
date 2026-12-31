from __future__ import annotations

_SANDBOX_SAFE_CALL_MODULES = frozenset(
    {
        "pandas",
        "numpy",
        "polars",
        "pyarrow",
        "math",
        "cmath",
        "statistics",
        "decimal",
        "fractions",
        "datetime",
        "calendar",
        "collections",
        "itertools",
        "functools",
        "re",
        "json",
        "csv",
        "sqlite3",
        "duckdb",
        "psycopg",
        "psycopg2",
        "openpyxl",
        "xlsxwriter",
        "scipy",
        "statsmodels",
        "sklearn",
        "tabulate",
        "pathlib",
        "contextlib",
        "io",
        "conclave_helpers",
        "pypdf",
        "pypdf2",
        "pdfplumber",
        "fitz",
        "docx",
        "pptx",
        "tabula",
        "camelot",
        "bisect",
        "heapq",
        "copy",
        "string",
        "textwrap",
        "unicodedata",
        "glob",
        "fnmatch",
    }
)


_SANDBOX_SAFE_OS_FUNCS = frozenset({"makedirs", "mkdir", "listdir", "scandir", "getcwd", "fspath"})


_SANDBOX_SAFE_OS_PATH_FUNCS = frozenset(
    {
        "join",
        "exists",
        "isfile",
        "isdir",
        "basename",
        "dirname",
        "splitext",
        "split",
        "abspath",
        "normpath",
        "relpath",
        "getsize",
    }
)


_SANDBOX_SAFE_WARNINGS_FUNCS = frozenset({"filterwarnings", "simplefilter"})


_SANDBOX_SAFE_BUILTINS = frozenset(
    {
        "int",
        "float",
        "str",
        "bool",
        "bytes",
        "list",
        "dict",
        "set",
        "frozenset",
        "tuple",
        "len",
        "sum",
        "min",
        "max",
        "abs",
        "round",
        "sorted",
        "reversed",
        "enumerate",
        "zip",
        "range",
        "map",
        "filter",
        "any",
        "all",
        "iter",
        "next",
        "slice",
        "format",
        "repr",
        "chr",
        "ord",
        "divmod",
        "pow",
        "isinstance",
        "issubclass",
        "type",
        "hasattr",
        "id",
        "hash",
        "bin",
        "hex",
        "oct",
        "complex",
        "object",
        "open",
        "load",
    }
)


_SANDBOX_SAFE_MAP_BUILTINS = frozenset({"int", "float", "str", "abs", "round", "bool", "len"})


_SANDBOX_SAFE_WITH_CALLS = frozenset(
    {"open", "suppress", "nullcontext", "closing", "ExcelFile", "ExcelWriter", "connect", "option_context"}
)
