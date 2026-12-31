from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import HTTPException

from session_svc.access.live_access_watch import WAKE
from session_svc.access.permissions import can, can_any
from session_svc.features.catalog import GLOBAL_FEATURES_CHANNEL
from session_svc.notifications.preferences import category_of


def _shown(n: dict, permitted: frozenset[int]) -> dict[str, Any]:
    return {
        "notification_id": n["notification_id"],
        "kind": n["kind"],
        "category": category_of(n["kind"], n["severity"]),
        "severity": n["severity"],
        "title": n["title"],
        "body": n["body"] if set(n["label_ids"]) <= permitted else "",
        "link": n["link"],
        "count": n["group_count"],
        "settled": n["settled"],
        "space_id": n["space_id"],
        "space_name": n.get("space_name"),
        "created_at": n["created_at"],
        "updated_at": n["updated_at"],
        "read": n["read_at"] is not None,
    }


def _owns_policy(conn, actor: str, p: dict) -> bool:
    if p["owner_tier"] == "division":
        return can_any(conn, actor, "policies.division", "policies.compliance", division_id=p["division_id"])
    return can(conn, actor, f"policies.{p['owner_tier']}")


def _zone_ok(tz: str) -> bool:
    from zoneinfo import ZoneInfo

    try:
        ZoneInfo(tz)
        return bool(tz)
    except (KeyError, ValueError, OSError):
        return False


def _cursor(before: str) -> tuple[datetime | None, str]:
    """Several can arrive in the same instant, so the place in the list is a time and an id."""
    if not before:
        return None, ""
    at, _, ident = before.partition("~")
    try:
        when = datetime.fromisoformat(at)
    except ValueError as exc:
        raise HTTPException(400, "unknown place in the list") from exc
    if when.tzinfo is None:
        raise HTTPException(400, "unknown place in the list")
    return when, ident[:100]


ROOM_KINDS = frozenset({"message", "epoch", "epoch_rotated", "question", "run", "room", "renamed"})


def _what(ev: dict) -> str:
    """Which part of the page to refresh. '' for changes that touch no badge."""
    if ev is WAKE:
        return "rooms"
    kind = str(ev.get("kind") or "")
    sid = str(ev.get("space_id") or "")
    if sid == GLOBAL_FEATURES_CHANNEL or kind == "features":
        return "features"
    if sid.startswith("user:"):
        return "notifications" if kind == "notification" else "read"
    if kind == "approval":
        return "pending"
    return "rooms" if kind in ROOM_KINDS else ""
