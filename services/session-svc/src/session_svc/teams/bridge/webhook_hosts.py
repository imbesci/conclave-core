from __future__ import annotations

import ipaddress
import os
import re
import socket
from urllib.parse import urlparse

from fastapi import HTTPException

_INT_OR_HEX_HOST = re.compile(r"^(0x[0-9a-f]+|[0-9]+|0[0-7]+)$", re.IGNORECASE)


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return ip.is_global and not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


_WEBHOOK_HOSTS = (
    "*.webhook.office.com,*.webhook.office365.us,*.logic.azure.com,"
    "*.logic.azure.us,*.api.powerplatform.com,*.api.powerplatform.us"
)


def webhook_hosts_pinned() -> bool:
    """Whether the installation explicitly configured CONCLAVE_BRIDGE_WEBHOOK_HOSTS."""
    return os.environ.get("CONCLAVE_BRIDGE_WEBHOOK_HOSTS") is not None


def webhook_allowed(url: str) -> bool:
    """Whether the installation lets rooms post to this address.

    ``CONCLAVE_BRIDGE_WEBHOOK_HOSTS`` lists hosts (``*.example.com`` for any subdomain), each with an optional path
    prefix that pins one tenant, such as ``acme.webhook.office.com/webhookb2/``. Set but empty allows none.
    """
    parsed = urlparse(url)
    host, path = (parsed.hostname or "").lower().rstrip("."), parsed.path or "/"
    if ".." in path or "%" in path or "\\" in path:
        return False
    for entry in os.environ.get("CONCLAVE_BRIDGE_WEBHOOK_HOSTS", _WEBHOOK_HOSTS).split(","):
        want, slash, prefix = entry.strip().partition("/")
        want = want.lower()
        if not want or want == "*" or want == "*.":
            continue
        same = (
            host.endswith(want[1:]) and len(host) > len(want) - 1 if want.startswith("*.") else host == want
        )
        if same and path.startswith(slash + prefix):
            return True
    return False


def _validate_webhook_url(url: str) -> str:
    cleaned = url.strip()
    if not cleaned:
        return ""
    parsed = urlparse(cleaned)
    if parsed.scheme != "https":
        raise HTTPException(400, "webhook_url must use https://")
    if parsed.username or parsed.password:
        raise HTTPException(400, "webhook_url must not contain embedded credentials")
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise HTTPException(400, "webhook_url must specify a hostname")
    if host in ("localhost", "169.254.169.254", "metadata.google.internal") or host.endswith(
        (".local", ".internal", ".localhost", ".arpa")
    ):
        raise HTTPException(400, "disallowed webhook host")
    if _INT_OR_HEX_HOST.fullmatch(host) or all(_INT_OR_HEX_HOST.fullmatch(p) for p in host.split(".") if p):
        try:
            ip = ipaddress.ip_address(host)
            if not _is_public_ip(str(ip)):
                raise HTTPException(400, "disallowed non-public webhook IP address")
        except ValueError as exc:
            raise HTTPException(400, "disallowed numeric webhook host") from exc
    else:
        try:
            ip = ipaddress.ip_address(host)
            if not _is_public_ip(str(ip)):
                raise HTTPException(400, "disallowed non-public webhook IP address")
        except ValueError:
            labels = host.split(".")
            if len(labels) < 2 or not labels[-1].isalpha() or len(labels[-1]) < 2:
                raise HTTPException(400, "webhook_url must specify a valid public FQDN")
    if not webhook_allowed(cleaned):
        raise HTTPException(400, "webhook_url is not an address this installation allows rooms to post to")
    return cleaned


def _resolve_pinned_public_ip(hostname: str, port: int) -> str:
    """Resolve hostname and require EVERY returned address to be globally routable (DNS rebinding guard)."""
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    addrs = sorted({info[4][0] for info in infos})
    if not addrs:
        raise ValueError("DNS resolution returned no addresses")
    for addr in addrs:
        if not _is_public_ip(addr):
            raise ValueError(f"resolved non-public IP {addr}")
    return addrs[0]
