from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from conclave_service import require_caller_roles
from fastapi import HTTPException

from session_svc.documents.slide_packs.schemas import MAX_FONTS_PER_PACK, FontAssetIn

SandboxOrAgentsOrCoreCaller = require_caller_roles(
    "sandbox:conclave-sandbox-mcp",
    "agents:conclave-agents-worker",
    "agents:conclave-agents-api",
    "core:conclave-core",
)


_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,47}$")


_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


_WS_RUN_RE = re.compile(r"[\r\n\t]+")


MAX_PACKS_IN_CONTEXT = 20


MAX_CATALOG_JSON_BYTES = 250_000


_SCOPE_RANK = {"space": 0, "group": 1, "division": 2, "global": 3}


def _clean_line(val: str | None, max_len: int) -> str:
    if not val:
        return ""
    s = _CONTROL_RE.sub("", str(val))
    s = _WS_RUN_RE.sub(" ", s)
    s = re.sub(r" {2,}", " ", s).strip()
    return s[:max_len]


def _safe_int(val: Any, default: int = 0) -> int:
    if isinstance(val, bool) or val is None:
        return default
    try:
        return max(0, int(val))
    except (TypeError, ValueError):
        return default


def _validate_slug(raw: str) -> str:
    slug = (raw or "").strip().lower()
    if not _SLUG_RE.fullmatch(slug):
        raise HTTPException(
            400, "slug must be 2-48 lowercase letters, digits, or hyphens (starting with a letter/digit)"
        )
    if slug in ("none", "default", "null", "off", "false"):
        raise HTTPException(400, f"slug {slug!r} is reserved")
    return slug


def _validate_sha256(raw: str | None, field: str, *, required: bool = False) -> str | None:
    if not raw:
        if required:
            raise HTTPException(400, f"{field} must be a 64-character hex sha256")
        return None
    val = str(raw).strip().lower().removeprefix("sha256:")
    if not _SHA256_RE.fullmatch(val):
        raise HTTPException(400, f"{field} must be a 64-character hex sha256")
    return val


def _validate_storage_uri(uri: str | None, field: str, *, required: bool = False) -> str | None:
    if not uri:
        if required:
            raise HTTPException(400, f"{field} is required")
        return None
    u = str(uri).strip()
    if len(u) > 1024:
        raise HTTPException(400, f"{field} is too long")
    parsed = urlparse(u)
    base = urlparse(os.environ.get("CONCLAVE_ARTIFACT_BASE", "file:///tmp/conclave-artifacts").rstrip("/"))
    if parsed.scheme == base.scheme == "file":
        if parsed.netloc not in ("", base.netloc):
            raise HTTPException(400, f"{field} must reside inside Conclave artifact storage")
        try:
            resolved = Path(parsed.path).resolve()
            base_resolved = Path(base.path).resolve()
            if resolved.is_relative_to(base_resolved) and resolved != base_resolved:
                return u
        except (OSError, ValueError) as exc:
            raise HTTPException(400, f"{field} must reside inside Conclave artifact storage") from exc
    elif parsed.scheme == base.scheme == "s3" and parsed.netloc == base.netloc:
        base_prefix = base.path.rstrip("/")
        if parsed.path.startswith(f"{base_prefix}/") and ".." not in parsed.path.split("/"):
            return u
    raise HTTPException(400, f"{field} must reside inside Conclave artifact storage")


def _validate_catalog(raw: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {}
    encoded = json.dumps(raw, separators=(",", ":"), default=str).encode("utf-8")
    if len(encoded) > MAX_CATALOG_JSON_BYTES:
        raise HTTPException(400, f"catalog exceeds maximum size ({MAX_CATALOG_JSON_BYTES} bytes)")
    return json.loads(encoded.decode("utf-8"))


def _validate_fonts(fonts: list[FontAssetIn] | None) -> list[dict[str, Any]]:
    if not fonts:
        return []
    if len(fonts) > MAX_FONTS_PER_PACK:
        raise HTTPException(400, f"at most {MAX_FONTS_PER_PACK} font files are allowed per slide pack")
    out: list[dict[str, Any]] = []
    seen_sha: set[str] = set()
    for i, f in enumerate(fonts):
        uri = _validate_storage_uri(f.uri, f"fonts[{i}].uri", required=True)
        sha = _validate_sha256(f.sha256, f"fonts[{i}].sha256", required=True)
        if sha in seen_sha:
            continue
        seen_sha.add(sha)
        fname = _clean_line(f.filename, 140)
        if not fname.lower().endswith((".ttf", ".otf")):
            raise HTTPException(400, f"fonts[{i}].filename must end with .ttf or .otf")
        out.append(
            {
                "uri": uri,
                "filename": fname,
                "sha256": sha,
                "size_bytes": int(f.size_bytes),
            }
        )
    return out
