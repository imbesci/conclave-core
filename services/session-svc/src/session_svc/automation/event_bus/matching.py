from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import re
import time
from typing import Any

from conclave_service import require_caller_roles

log = logging.getLogger("conclave.event_bus")


_SOURCE_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{1,47}$")


_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


_EVENT_TYPE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,95}$")


_RESERVED_INTERNAL_PREFIXES = ("room.", "approval.", "workflow.", "data.", "document.")


_EMIT_CALLER = require_caller_roles("agents:conclave-agents-worker", "core:conclave-core")


MAX_WEBHOOK_BYTES = 262_144


MAX_CHAIN_DEPTH = 3


MAX_LAUNCH_ATTEMPTS = 20


MAX_LAUNCH_DELAY_SECONDS = 900


MAX_TIMESTAMP_SKEW_SECONDS = 300


_BRIDGED_DOMAIN_KINDS = {
    "file.uploaded": "room.file_uploaded",
    "artifact.created": "room.artifact_created",
    "approval.decided": "approval.decided",
    "message.posted": "room.message_posted",
    "data.changed": "data.changed",
    "document.added": "document.added",
    "document.changed": "document.changed",
}


_BUS_VISIBLE_KINDS = set(_BRIDGED_DOMAIN_KINDS.keys()) | {"workflow.completed", "bus.external"}


def _extract_path(obj: Any, path: str | None) -> Any:
    """Safely traverse a dot-separated JSON path (e.g. 'data.deal.id')."""
    if not path or not isinstance(path, str):
        return None
    cur: Any = obj
    for seg in path.strip().split("."):
        if not seg:
            continue
        if isinstance(cur, dict) and seg in cur:
            cur = cur[seg]
        elif isinstance(cur, list) and seg.isdigit():
            idx = int(seg)
            if 0 <= idx < len(cur):
                cur = cur[idx]
            else:
                return None
        else:
            return None
    return cur


def _event_pattern_matches(pattern: str, event_type: str) -> bool:
    pat = (pattern or "").strip()
    if not pat or pat == "*":
        return True
    for raw in pat.split(","):
        p = raw.strip()
        if not p:
            continue
        if p == "*" or p == event_type:
            return True
        if p.endswith(".*") and event_type.startswith(p[:-1]):
            return True
    return False


def _match_rules_pass(rules: dict[str, Any], event_doc: dict[str, Any]) -> bool:
    """Evaluate declarative, non-regex dot-path match rules against an event."""
    if not rules:
        return True
    for key, expected in rules.items():
        actual = _extract_path(event_doc, key)
        if isinstance(expected, dict):
            if "eq" in expected and actual != expected["eq"]:
                return False
            if "in" in expected:
                allowed = expected["in"]
                if not isinstance(allowed, list) or actual not in allowed:
                    return False
            if "contains" in expected:
                needle = str(expected["contains"]).lower()
                if isinstance(actual, str):
                    if needle not in actual.lower():
                        return False
                elif isinstance(actual, list):
                    if not any(needle == str(x).lower() for x in actual):
                        return False
                else:
                    return False
            if "exists" in expected:
                want = bool(expected["exists"])
                if (actual is not None) != want:
                    return False
        elif isinstance(expected, list):
            if actual not in expected:
                return False
        else:
            if actual != expected:
                return False
    return True


def _verify_webhook_auth(
    source: dict,
    secret: str,
    raw_body: bytes,
    headers: dict[str, str],
    *,
    via_edge: bool = False,
) -> bool:
    """Verify HMAC-SHA256 or constant-time bearer token for an incoming webhook (UTF-8 safe, no info leaks)."""
    lower_headers = {k.lower(): v for k, v in headers.items()}
    mode = source.get("auth_mode") or "hmac_sha256"
    if mode == "none":
        return False
    if mode == "bearer_secret":
        auth = (
            lower_headers.get("x-conclave-webhook-authorization", "")
            if via_edge
            else (
                lower_headers.get("x-conclave-webhook-authorization")
                or lower_headers.get("authorization")
                or ""
            )
        ).strip()
        if not auth.lower().startswith("bearer "):
            return False
        presented = auth[7:].strip()
        return bool(presented) and hmac.compare_digest(presented.encode("utf-8"), secret.encode("utf-8"))

    sig_hdr = (source.get("signature_header") or "X-Conclave-Signature").strip().lower()
    raw_sig = (lower_headers.get(sig_hdr) or "").strip()
    if not raw_sig:
        return False
    ts_hdr = (source.get("timestamp_header") or "").strip().lower()
    signed_payload = raw_body
    if ts_hdr:
        ts_val = (lower_headers.get(ts_hdr) or "").strip()
        if not ts_val:
            return False
        try:
            ts_num = int(ts_val)
        except ValueError:
            return False
        if abs(int(time.time()) - ts_num) > MAX_TIMESTAMP_SKEW_SECONDS:
            return False
        signed_payload = f"{ts_val}.".encode() + raw_body

    expected_digest = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).digest()
    expected_hex_b = expected_digest.hex().encode("ascii")
    expected_b64_b = base64.b64encode(expected_digest)
    candidates = [raw_sig]
    if raw_sig.lower().startswith("sha256="):
        candidates.append(raw_sig[7:].strip())
    for part in raw_sig.split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            if k.strip().lower() in ("v1", "sha256", "sig"):
                candidates.append(v.strip())
    for cand in candidates:
        cand_b = cand.encode("utf-8")
        if hmac.compare_digest(cand.lower().encode("utf-8"), expected_hex_b) or hmac.compare_digest(
            cand_b, expected_b64_b
        ):
            return True
    return False
