from __future__ import annotations

import hashlib
import logging
import os
from typing import Literal
from urllib.parse import urlparse

from conclave_service import require_caller_roles

log = logging.getLogger("conclave.chat")


ChatAdapter = require_caller_roles("edge:conclave-chat-adapter", "core:conclave-core")


Provider = Literal["teams"]


NAMES = {"teams": "Teams"}


LINK_MINUTES = 10


MAX_TRIES = 5


MAX_ASK = 4000


_TEAMS_SERVICE_HOSTS = frozenset(
    {
        "smba.trafficmanager.net",
        "smba.infra.gcc.teams.microsoft.com",
        "smba.infra.gov.teams.microsoft.us",
        "smba.infra.dod.teams.microsoft.us",
    }
)


_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def teams_service_url_ok(url: str) -> bool:
    """True only for Microsoft's documented Teams Bot Framework connector hosts over https on port 443."""
    cleaned = (url or "").strip()
    if not cleaned or any(ord(c) < 32 or c.isspace() for c in cleaned):
        return False
    try:
        u = urlparse(cleaned)
        port = u.port
    except ValueError:
        return False
    if u.username or u.password or not u.hostname or u.query or u.fragment:
        return False
    host = u.hostname.lower().rstrip(".")
    extra = {
        h.strip().lower().rstrip(".")
        for h in os.environ.get("CONCLAVE_TEAMS_ALLOWED_SERVICE_HOSTS", "").split(",")
        if h.strip()
    }
    if host in extra:
        if host in _LOOPBACK_HOSTS:
            return u.scheme in ("http", "https")
        return u.scheme == "https" and port in (None, 443)
    return u.scheme == "https" and port in (None, 443) and host in _TEAMS_SERVICE_HOSTS


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()
