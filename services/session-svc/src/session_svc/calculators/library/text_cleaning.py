"""Scoped Calculator Library, golden test-case evaluation, visibility rules, and promotion approval engine.

Three-layer control model:
1. Personal-only by default (zero-god-mode: no admin can read, list, run, edit, or delete another user's personal
   calculators). Only an immutable snapshot explicitly submitted in a promotion request is visible to approvers.
2. Per-calculator `agent_discoverable` toggle (default false) gated by BOTH `calculators` AND `calculators.agents`
   feature flags. Personal calculators with `agent_discoverable = true` are discoverable ONLY in the owner's own
   personal spaces (never in shared division or private rooms).
3. Promotion to broader scopes (`space`, `group`, `division`, `global`) goes through a durable Temporal multi-stage
   approval workflow with configurable stages, separation of duties (SoD), immutable `document_sha256` snapshots,
   DLP scanning, room-provenance stripping, and golden test-case verification.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from copy import deepcopy
from typing import Any

from fastapi import HTTPException

log = logging.getLogger(__name__)


_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,47}$")


_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


_WS_RUN_RE = re.compile(r"[\r\n\t]+")


VALID_SCOPES = ("personal", "space", "group", "division", "global")


PROMOTION_SCOPES = ("space", "group", "division", "global")


VALID_STAGE_KINDS = ("role", "permission", "group", "user", "room_peer")


MAX_TEST_CASES = 20


MAX_LIBRARY_IN_CONTEXT = 20


MAX_ROOM_IN_CONTEXT = 10


MAX_CALCULATORS_IN_CONTEXT = MAX_LIBRARY_IN_CONTEXT + MAX_ROOM_IN_CONTEXT


MAX_BATCH_RUNS = 50


def clean_single_line(val: str | None, max_len: int) -> str:
    """Collapse newlines/tabs and strip control chars so metadata cannot inject prompt lines."""
    if not val:
        return ""
    cleaned = _CONTROL_RE.sub("", val)
    cleaned = _WS_RUN_RE.sub(" ", cleaned)
    cleaned = re.sub(r" {2,}", " ", cleaned).strip()
    return cleaned[:max_len]


def clean_tags(tags: list[str] | None) -> list[str]:
    out: list[str] = []
    for t in tags or []:
        if not isinstance(t, str):
            continue
        c = re.sub(r"[^a-z0-9_-]+", "", t.strip().lower())[:24]
        if c and c not in out:
            out.append(c)
    return out[:12]


def normalize_slug(raw: str) -> str:
    slug = (raw or "").strip().lower()
    if not _SLUG_RE.match(slug):
        raise HTTPException(
            400,
            "slug must be 2-48 lowercase letters, digits, or hyphens starting with a letter or digit",
        )
    return slug


def slugify_title(title: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", (title or "").strip().lower()).strip("-")
    base = re.sub(r"-{2,}", "-", base)[:44]
    if len(base) < 2 or not base[0].isalnum():
        base = f"calc-{base}" if base else "custom-calculator"
    return base[:48]


def strip_room_provenance(doc: dict[str, Any]) -> dict[str, Any]:
    """Remove deal/room-specific EvidenceRef sources and personal attribution stamps from a methodology document."""
    cleaned = deepcopy(doc)
    for inp in cleaned.get("inputs") or []:
        if isinstance(inp, dict):
            inp.pop("source", None)
            inp.pop("set_by", None)
    for tbl in cleaned.get("tables") or []:
        if isinstance(tbl, dict):
            tbl.pop("source", None)
    for case in cleaned.get("cases") or []:
        if isinstance(case, dict):
            case.pop("by", None)
    return cleaned


def document_digest(doc: dict[str, Any]) -> tuple[str, str]:
    raw_json = json.dumps(doc, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    sha = hashlib.sha256(raw_json.encode("utf-8")).hexdigest()
    return raw_json, sha
