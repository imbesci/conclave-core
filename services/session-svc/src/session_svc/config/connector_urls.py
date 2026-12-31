from __future__ import annotations

import ipaddress
import os
import re
import socket
from typing import Any
from urllib.parse import urlparse

from fastapi import HTTPException

from session_svc.config.connector_ids import _RESERVED_CONNECTOR_IDS, _SERVER_ID_RE

_BLOCKED_METADATA_HOSTS = frozenset(
    {"metadata.google.internal", "metadata.goog", "169.254.169.254", "fd00:ec2::254"}
)


_OBFUSCATED_IPV4_PART_RE = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]+|[0-9]+)$", re.IGNORECASE)


def is_valid_server_id(sid: str) -> bool:
    """Validate connector server_id (<= 24 chars, no `__` separator, not a reserved internal namespace)."""
    return bool(_SERVER_ID_RE.fullmatch(sid)) and "__" not in sid and sid not in _RESERVED_CONNECTOR_IDS


def is_cluster_internal_host(host: str) -> bool:
    h = host.strip().lower().rstrip(".")
    return h.endswith((".svc", ".svc.cluster.local"))


def _check_connector_ip(ip_text: str, *, allow_loopback: bool) -> None:
    ip = ipaddress.ip_address(ip_text)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (
        ip.is_link_local
        or ip.is_unspecified
        or ip.is_multicast
        or ip.is_reserved
        or (not allow_loopback and ip.is_loopback)
    ):
        raise HTTPException(400, f"connector address {ip_text!r} is not allowed")


def _reject_obfuscated_ip(host: str, *, allow_loopback: bool) -> None:
    """Block decimal/hex/octal obfuscated IPv4 literals (e.g. 2852039166, 0xA9FEA9FE) that bypass ip_address()."""
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        _check_connector_ip(host, allow_loopback=allow_loopback)
        return
    except ValueError:
        pass
    parts = host.split(".")
    if 1 <= len(parts) <= 4 and all(_OBFUSCATED_IPV4_PART_RE.fullmatch(p) for p in parts):
        try:
            canonical = socket.inet_ntoa(socket.inet_aton(host))
        except OSError:
            raise HTTPException(
                400, f"connector host {host!r} is not a valid hostname or canonical IP"
            ) from None
        if canonical != host:
            raise HTTPException(400, f"connector host {host!r} must use canonical IP notation")
        _check_connector_ip(canonical, allow_loopback=allow_loopback)


def connector_url_origin(raw: str) -> tuple[str, str, int]:
    """Return canonical (scheme, hostname, port) origin for a connector URL."""
    parsed = urlparse((raw or "").strip())
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    port = parsed.port or (443 if scheme == "https" else 80)
    return (scheme, host, port)


def validate_connector_url(raw: str, *, resolve_dns: bool = False) -> str:
    """Validate an MCP connector URL and block cloud metadata / link-local / obfuscated-IP SSRF targets."""
    url = (raw or "").strip()
    if not url:
        return ""
    if len(url) > 1000:
        raise HTTPException(400, "connector URL is too long (max 1000 chars)")
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise HTTPException(400, "connector URL must use http:// or https://")
    if parsed.username or parsed.password:
        raise HTTPException(
            400, "connector URL must not contain embedded credentials; store a write-only secret instead"
        )
    if parsed.fragment:
        raise HTTPException(400, "connector URL must not contain a fragment")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise HTTPException(400, "connector URL must include a hostname")
    if host in _BLOCKED_METADATA_HOSTS:
        raise HTTPException(400, f"connector host {host!r} is not allowed")

    is_k8s = os.environ.get("CONCLAVE_SERVICE_AUTH", "static") == "k8s"
    allow_http = os.environ.get("CONCLAVE_CONNECTOR_ALLOW_HTTP", "").strip().lower() in ("1", "true", "yes")
    is_cluster_dns = is_cluster_internal_host(host)
    allow_loopback = not is_k8s
    _reject_obfuscated_ip(host, allow_loopback=allow_loopback)
    if is_k8s and parsed.scheme != "https" and not (allow_http or is_cluster_dns):
        raise HTTPException(
            400, "connector URL must use https:// in production (or internal .svc cluster DNS)"
        )
    if resolve_dns:
        resolve_connector_ips(url)
    return url


def resolve_connector_ips(url: str) -> tuple[str, int, list[str]]:
    """Resolve a validated connector URL once and return (host, port, safe_ips) for pinned-IP connections."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    is_k8s = os.environ.get("CONCLAVE_SERVICE_AUTH", "static") == "k8s"
    allow_loopback = not is_k8s
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise HTTPException(400, f"could not resolve connector host {host!r}") from exc
    ips: list[str] = []
    for info in infos:
        ip_text = str(info[4][0])
        _check_connector_ip(ip_text, allow_loopback=allow_loopback)
        if ip_text not in ips:
            ips.append(ip_text)
    if not ips:
        raise HTTPException(400, f"could not resolve connector host {host!r}")
    return host, port, ips


def connector_permits_space(cc: dict[str, Any], space_id: str | None, division_id: str | None) -> bool:
    if not cc.get("enabled"):
        return False
    scope = cc.get("rollout_scope") or "global"
    if scope == "global":
        return True
    if scope == "divisions":
        return bool(division_id and division_id in (cc.get("allowed_divisions") or []))
    if scope == "spaces":
        return bool(space_id and space_id in (cc.get("allowed_spaces") or []))
    return False
