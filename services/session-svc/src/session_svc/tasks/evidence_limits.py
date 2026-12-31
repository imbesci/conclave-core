from __future__ import annotations

import json
from typing import Any


def _cap_evidence(ev: dict[str, Any]) -> str:
    if not ev:
        return "{}"
    raw = json.dumps(ev, default=str)
    if len(raw) <= 16_000:
        return raw
    slim: dict[str, Any] = {}
    for k, v in ev.items():
        if isinstance(v, str) and len(v) > 2000:
            slim[k] = v[:2000] + "…"
        else:
            slim[k] = v
    raw2 = json.dumps(slim, default=str)
    if len(raw2) <= 16_000:
        return raw2
    least = {"kind": ev.get("kind"), "title": str(ev.get("title", ""))[:200]}
    with_query = json.dumps({**least, "query": ev.get("query")}, default=str)
    return (
        with_query if isinstance(ev.get("query"), dict) and len(with_query) <= 16_000 else json.dumps(least)
    )
