from __future__ import annotations

from typing import Any


def _headers_dict(scope: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw_k, raw_v in scope.get("headers") or ():
        k = raw_k.decode("latin-1").lower()
        v = raw_v.decode("latin-1")
        out[k] = v
    return out


def _peer_ip(scope: dict[str, Any]) -> str | None:
    """Return direct peer socket IP (never trusting spoofable X-Forwarded-For)."""
    client = scope.get("client")
    if isinstance(client, (tuple, list)) and client:
        return str(client[0])
    return None


def _resolve_route(scope: dict[str, Any]) -> str | None:
    route = scope.get("route")
    path = getattr(route, "path", None)
    if isinstance(path, str) and path:
        return path
    return None


def _inject_response_trace_headers(
    headers: list[tuple[bytes, bytes]],
    trace_id: str | None,
    traceparent: str | None,
) -> list[tuple[bytes, bytes]]:
    if not trace_id and not traceparent:
        return headers
    existing_lower = {k.lower() for k, _ in headers}
    updated = list(headers)
    if trace_id and b"x-trace-id" not in existing_lower:
        updated.append((b"x-trace-id", trace_id.encode("ascii")))
    if traceparent and b"traceparent" not in existing_lower:
        updated.append((b"traceparent", traceparent.encode("ascii")))

    for idx, (k, v) in enumerate(updated):
        if k.lower() == b"access-control-expose-headers":
            val = v.decode("latin-1")
            parts = [p.strip() for p in val.split(",") if p.strip()]
            lower_parts = {p.lower() for p in parts}
            for needed in ("X-Trace-Id", "traceparent"):
                if needed.lower() not in lower_parts:
                    parts.append(needed)
            updated[idx] = (k, ", ".join(parts).encode("latin-1"))
            break
    return updated
