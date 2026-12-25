from __future__ import annotations

from dataclasses import dataclass
from functools import cache
from importlib import resources

import cedarpy

WRITE_SERVERS = {"actions"}


def tool_writes(tool: str) -> bool:
    return tool.split(".", 1)[0] in WRITE_SERVERS


@cache
def _policies() -> str:
    return resources.files("conclave_policy").joinpath("policies/conclave.cedar").read_text()


def _uid(kind: str, ident: str) -> dict:
    return {"type": kind, "id": ident}


def _principal_entity(principal: dict) -> dict:
    return {
        "uid": _uid("User", principal["principal_id"]),
        "attrs": {"barrier": principal.get("barrier") or "none", "can_act": bool(principal.get("can_act", True))},
        "parents": [],
    }


@dataclass(frozen=True)
class AdmissionDecision:
    allowed: bool
    reason: str | None = None


DEFAULT_BARRIER_CONFLICTS: frozenset[tuple[str, str]] = frozenset({("private", "public")})


def canonical_barrier_pair(a: str, b: str) -> tuple[str, str]:
    x, y = a.strip().lower(), b.strip().lower()
    return (x, y) if x < y else (y, x)


def has_barrier_conflict(
    principal_barrier: str | None,
    space_barriers: list[str],
    conflict_pairs: set[tuple[str, str]] | frozenset[tuple[str, str]] | None = None,
) -> bool:
    pb = (principal_barrier or "").strip().lower()
    if not pb or pb == "none":
        return False
    pairs = DEFAULT_BARRIER_CONFLICTS if conflict_pairs is None else conflict_pairs
    norm_pairs = {canonical_barrier_pair(a, b) for a, b in pairs if a and b and a != b}
    for sb in space_barriers:
        sbn = (sb or "").strip().lower()
        if not sbn or sbn == "none" or sbn == pb:
            continue
        if canonical_barrier_pair(pb, sbn) in norm_pairs:
            return True
    return False


def authorize_join(
    principal: dict,
    space: dict,
    member_barriers: list[str],
    meets_admission: bool,
    *,
    has_wall_crossing: bool = False,
    conflict_pairs: set[tuple[str, str]] | frozenset[tuple[str, str]] | None = None,
) -> AdmissionDecision:
    """May ``principal`` join ``space``, given the barrier classes of the people already in it?"""
    barriers = sorted({b for b in [*member_barriers, *space.get("barriers", [])] if b})
    conflict = has_barrier_conflict(principal.get("barrier"), barriers, conflict_pairs)
    entities = [
        _principal_entity(principal),
        {"uid": _uid("Space", space["space_id"]), "attrs": {"kind": space["kind"], "barriers": barriers}, "parents": []},
    ]
    request = {
        "principal": f'User::"{principal["principal_id"]}"',
        "action": 'Action::"JoinSpace"',
        "resource": f'Space::"{space["space_id"]}"',
        "context": {
            "meets_admission": meets_admission,
            "has_wall_crossing": has_wall_crossing,
            "barrier_conflict": conflict,
        },
    }
    result = cedarpy.is_authorized(request, _policies(), entities)
    if result.allowed:
        return AdmissionDecision(True)
    if space["kind"] == "division" and not meets_admission:
        return AdmissionDecision(False, "does not meet this space's admission policy")
    return AdmissionDecision(False, "an information barrier prevents this")


def authorize_tool(principal: dict, tool: str, *, writes: bool | None = None) -> bool:
    is_write = tool_writes(tool) if writes is None else bool(writes)
    entities = [
        _principal_entity(principal),
        {"uid": _uid("Tool", tool), "attrs": {"writes": is_write}, "parents": []},
    ]
    request = {
        "principal": f'User::"{principal["principal_id"]}"',
        "action": 'Action::"UseTool"',
        "resource": f'Tool::"{tool}"',
        "context": {},
    }
    return cedarpy.is_authorized(request, _policies(), entities).allowed
