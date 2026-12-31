from __future__ import annotations

_SAFE_PANDAS_DISPLAY_ATTRS = frozenset(
    {
        "max_rows",
        "max_columns",
        "width",
        "max_colwidth",
        "precision",
        "min_rows",
        "max_seq_items",
        "expand_frame_repr",
    }
)


_SAFE_PANDAS_OPTION_KEYS = frozenset(
    {f"display.{a}" for a in _SAFE_PANDAS_DISPLAY_ATTRS} | {"display.float_format"}
)
