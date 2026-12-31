from __future__ import annotations

import re

_SANDBOX_SAFE_INPLACE_METHODS = frozenset(
    {
        "sort_values",
        "sort_index",
        "dropna",
        "drop",
        "drop_duplicates",
        "rename",
        "reset_index",
        "set_index",
    }
)


_SANDBOX_EXPORT_METHODS = frozenset(
    {
        "to_csv",
        "to_excel",
        "to_parquet",
        "to_json",
        "to_feather",
        "to_html",
        "to_sql",
        "to_pickle",
        "to_xml",
        "to_latex",
        "to_stata",
        "to_hdf",
        "to_orc",
        "to_clipboard",
        "write_csv",
        "write_parquet",
        "write_json",
        "write_ndjson",
        "write_excel",
        "write_ipc",
        "savetxt",
        "save",
        "savez",
        "savez_compressed",
        "dump",
        "tofile",
        "tobytes",
        "savefig",
    }
)


_SANDBOX_STR_OR_EXPORT_METHODS = frozenset(
    {"to_csv", "to_json", "to_html", "to_string", "to_markdown", "to_xml", "to_latex"}
)


_SANDBOX_SAFE_STANDALONE_METHODS = (
    frozenset(
        {
            "close",
            "seek",
            "commit",
            "rollback",
            "sort",
            "reverse",
            "append",
            "appendleft",
            "extend",
            "extendleft",
            "insert",
            "update",
            "setdefault",
            "mkdir",
            "info",
        }
    )
    | _SANDBOX_EXPORT_METHODS
    | _SANDBOX_SAFE_INPLACE_METHODS
)


_SQL_UNIT_ALIAS_RE = re.compile(
    r"\bas\s+[\"`\[]?(?:unit|units|currency|ccy|curr|suffix|symbol|sym|scale|uom)[\"`\]]?\b",
    re.IGNORECASE,
)


_FORBIDDEN_EXPORT_SEGMENTS = frozenset({"", "..", "dev", "proc", "sys", "fd", "stdout", "stderr", "stdin"})


_ALLOWED_ABS_EXPORT_ROOTS = frozenset({"work", "workspace", "tmp"})


def _is_safe_export_path_str(path: str) -> bool:
    """M-2 + M-4: Allow clean relative workspace paths AND clean absolute paths strictly inside `/work/...`,
    `/workspace/...`, or `/tmp/...` — rejecting `~`, `..`, `-`, `/dev/stdout`, `/proc/self/fd/1`, and special device segments."""
    s = path.strip()
    if not s or "\x00" in s or "\n" in s or s == "-":
        return False
    norm = s.replace("\\", "/")
    if norm.startswith("~") or (len(norm) >= 2 and norm[1] == ":"):
        return False
    low = norm.lower()
    if low.startswith(("file:", "fd:")):
        return False
    if norm.startswith("/"):
        parts = [p for p in low.split("/") if p and p != "."]
        if len(parts) < 2 or parts[0] not in _ALLOWED_ABS_EXPORT_ROOTS:
            return False
        return not any(p in _FORBIDDEN_EXPORT_SEGMENTS for p in parts)
    parts = [p for p in low.split("/") if p != "."]
    return bool(parts) and not any(p in _FORBIDDEN_EXPORT_SEGMENTS for p in parts)
