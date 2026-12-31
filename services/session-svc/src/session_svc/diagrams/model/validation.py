from __future__ import annotations

import math
from typing import Any

from fastapi import HTTPException

from session_svc.diagrams.model.limits import MAX_PAYLOAD_BYTES


def validate_diagram_payload(*values: Any, max_depth: int = 32, max_bytes: int = MAX_PAYLOAD_BYTES) -> None:
    """Validate diagram payloads bounded by byte budget & depth (fixes H5 — supports 2,000 elements & long strokes)."""
    total_str_bytes = 0
    stack: list[tuple[Any, int]] = [(v, 0) for v in values if v is not None]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            raise HTTPException(400, f"request payload exceeds maximum nesting depth ({max_depth})")
        if isinstance(cur, str):
            if "\x00" in cur:
                raise HTTPException(400, "NUL bytes are not permitted in text fields")
            try:
                encoded = cur.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise HTTPException(400, "invalid Unicode surrogate in text field") from exc
            total_str_bytes += len(encoded)
            if total_str_bytes > max_bytes:
                raise HTTPException(413, f"diagram payload exceeds {max_bytes // 1000} KB limit")
        elif isinstance(cur, float):
            if not math.isfinite(cur):
                raise HTTPException(400, "non-finite float (NaN/Infinity) is not permitted")
        elif isinstance(cur, int) and not isinstance(cur, bool):
            if cur.bit_length() > 64:
                raise HTTPException(400, "integer value out of supported 64-bit range")
        elif isinstance(cur, dict):
            nd = depth + 1
            for k, v in cur.items():
                stack.append((k, nd))
                stack.append((v, nd))
        elif isinstance(cur, (list, tuple)):
            nd = depth + 1
            for item in cur:
                if isinstance(item, (int, float)) and not isinstance(item, bool):
                    if isinstance(item, float) and not math.isfinite(item):
                        raise HTTPException(400, "non-finite float (NaN/Infinity) is not permitted")
                    if isinstance(item, int) and item.bit_length() > 64:
                        raise HTTPException(400, "integer value out of supported 64-bit range")
                else:
                    stack.append((item, nd))
