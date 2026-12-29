from __future__ import annotations

from collections.abc import Iterable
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


def _principal_barriers(principal: dict) -> list[str]:
    out: set[str] = set()
    raw_one = principal.get("barrier")
    if isinstance(raw_one, str) and raw_one.strip() and raw_one.strip().lower() != "none":
        out.add(raw_one.strip().lower())
    raw_many = principal.get("barriers")
    if isinstance(raw_many, (list, tuple, set, frozenset)):
        for b in raw_many:
            if isinstance(b, str) and b.strip() and b.strip().lower() != "none":
                out.add(b.strip().lower())
    return sorted(out)


def _principal_entity(principal: dict) -> dict:
    barriers = _principal_barriers(principal)
    primary = (principal.get("barrier") or "").strip().lower()
    if not primary or primary == "none":
        primary = barriers[0] if barriers else "none"
    return {
        "uid": _uid("User", principal["principal_id"]),
        "attrs": {
            "barrier": primary,
            "barriers": barriers,
            "can_act": bool(principal.get("can_act", True)),
        },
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
    principal_barrier: str | Iterable[str] | None,
    space_barriers: Iterable[str | None],
    conflict_pairs: set[tuple[str, str]] | frozenset[tuple[str, str]] | None = None,
) -> bool:
    if principal_barrier is None:
        return False
    if isinstance(principal_barrier, str):
        p_bars = [principal_barrier]
    else:
        p_bars = list(principal_barrier)
    norm_p = {
        b.strip().lower()
        for b in p_bars
        if isinstance(b, str) and b.strip() and b.strip().lower() != "none"
    }
    if not norm_p:
        return False
    pairs = DEFAULT_BARRIER_CONFLICTS if conflict_pairs is None else conflict_pairs
    norm_pairs = {canonical_barrier_pair(a, b) for a, b in pairs if a and b and a != b}
    for sb in space_barriers:
        sbn = (sb or "").strip().lower() if isinstance(sb, str) else ""
        if not sbn or sbn == "none":
            continue
        for pb in norm_p:
            if sbn == pb:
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
    conflict = has_barrier_conflict(_principal_barriers(principal), barriers, conflict_pairs)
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
    if not meets_admission:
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
