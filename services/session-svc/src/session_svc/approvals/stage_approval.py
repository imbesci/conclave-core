"""Unified multi-stage approval engine shared by feature governance, calculator promotions, and approvals.

Provides one source of truth for:
- Target/stage spec normalization and DB existence validation (`owner`, `user`, `group`, `permission`, `role`, `room_peer`)
- Principal eligibility matching & candidate resolution (with optional division / space / owner context)
- Separation-of-duties stage decision authorization (`can_decide_staged_request`)
- Stage list advancement (`advance_stage_decision`) and shared Pydantic request schemas
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from pydantic import BaseModel, Field

from session_svc.access.permissions import BY_ID as PERMISSION_BY_ID
from session_svc.access.permissions import can


class NotifyReminderIn(BaseModel):
    reminder: bool = False


WINDOW_OVER = "the time to decide on this request is over"


def window_over(row: dict[str, Any], ttl_hours: Any) -> bool:
    """A request nobody decided in time. Temporal expires it, but a decision that comes first must not count either."""
    return row["status"] == "pending" and row["created_at"] + timedelta(
        hours=int(ttl_hours or 168)
    ) <= datetime.now(UTC)


class CancelRequestIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    reason: str = Field(default="", max_length=500)


def validate_target_spec(
    conn,
    raw: dict[str, Any],
    *,
    allowed_kinds: Sequence[str],
    id_optional_kinds: Sequence[str] = (),
    label_clean: Callable[[str], str] | None = None,
    entity_prefix: str = "",
) -> dict[str, str]:
    if not isinstance(raw, dict):
        raise TypeError("each stage must be an object")
    kind = str(raw.get("kind") or "").strip().lower()
    if kind not in allowed_kinds:
        raise ValueError(f"invalid target kind {kind!r} (expected one of {', '.join(allowed_kinds)})")
    tid = str(raw.get("id") or "").strip()
    raw_label = str(raw.get("label") or "")
    label = label_clean(raw_label) if label_clean else raw_label.strip()[:80]
    if kind not in id_optional_kinds and not tid:
        raise ValueError(f"target of kind {kind!r} requires a non-empty id")
    pfx = f"{entity_prefix} " if entity_prefix else ""
    if kind == "permission" and tid not in PERMISSION_BY_ID:
        raise ValueError(f"unknown {pfx}permission {tid!r}")
    if kind == "role" and not conn.execute("select 1 from access_role where role_id = %s", (tid,)).fetchone():
        raise ValueError(f"unknown {pfx}role {tid!r}")
    if kind == "group" and not conn.execute("select 1 from acg_group where group_id = %s", (tid,)).fetchone():
        raise ValueError(f"unknown {pfx}group {tid!r}")
    if (
        kind == "user"
        and not conn.execute(
            "select 1 from principal where principal_id = %s and not is_service", (tid,)
        ).fetchone()
    ):
        raise ValueError(f"unknown {pfx}user {tid!r}")
    out: dict[str, str] = {"kind": kind}
    if tid:
        out["id"] = tid
    if label:
        out["label"] = label
    return out


def validate_target_list(
    conn,
    items: list[dict[str, Any]],
    *,
    allowed_kinds: Sequence[str],
    min_items: int = 0,
    max_items: int = 4,
    id_optional_kinds: Sequence[str] = (),
    dedupe: bool = False,
    label_clean: Callable[[str], str] | None = None,
    entity_prefix: str = "",
    list_name: str = "stages",
) -> list[dict[str, str]]:
    if not isinstance(items, list) or len(items) < min_items or len(items) > max_items:
        raise ValueError(f"{list_name} must be a list of {min_items} to {max_items} entries")
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for raw in items:
        norm = validate_target_spec(
            conn,
            raw,
            allowed_kinds=allowed_kinds,
            id_optional_kinds=id_optional_kinds,
            label_clean=label_clean,
            entity_prefix=entity_prefix,
        )
        if dedupe:
            key = (norm["kind"], norm.get("id", ""))
            if key in seen:
                continue
            seen.add(key)
        out.append(norm)
    return out


def principal_matches_target(
    conn,
    principal_id: str,
    target: dict[str, Any],
    *,
    owners: Sequence[dict[str, Any]] = (),
    division_id: str | None = None,
    space_id: str | None = None,
    scoped_roles: bool = False,
) -> bool:
    kind = target.get("kind")
    tid = str(target.get("id") or "")
    if kind == "owner":
        return any(
            principal_matches_target(
                conn,
                principal_id,
                o,
                owners=owners,
                division_id=division_id,
                space_id=space_id,
                scoped_roles=scoped_roles,
            )
            for o in owners
        )
    if kind == "user":
        return principal_id == tid
    if kind == "group":
        return (
            conn.execute(
                "select 1 from principal_group where principal_id = %s and group_id = %s",
                (principal_id, tid),
            ).fetchone()
            is not None
        )
    if kind == "permission":
        if tid not in PERMISSION_BY_ID:
            return False
        return bool(can(conn, principal_id, tid, division_id=division_id))
    if kind == "role":
        if scoped_roles:
            scope_ids = ["*"] + ([division_id] if division_id else [])
            return (
                conn.execute(
                    "select 1 from principal_permission where principal_id = %s and role_id = %s and scope_id = any(%s::text[]) limit 1",
                    (principal_id, tid, scope_ids),
                ).fetchone()
                is not None
            )
        return (
            conn.execute(
                "select 1 from principal_permission where principal_id = %s and role_id = %s limit 1",
                (principal_id, tid),
            ).fetchone()
            is not None
        )
    if kind == "room_peer":
        if not space_id:
            return False
        return (
            conn.execute(
                "select 1 from space_member where space_id = %s and principal_id = %s",
                (space_id, principal_id),
            ).fetchone()
            is not None
        )
    return False


def resolve_target_principals(
    conn,
    target: dict[str, Any],
    *,
    owners: Sequence[dict[str, Any]] = (),
    division_id: str | None = None,
    space_id: str | None = None,
    scoped_roles: bool = False,
) -> list[str]:
    """Return active non-service principal_ids matching a stage target (for notifications)."""
    kind = target.get("kind")
    tid = str(target.get("id") or "")
    scope_ids = ["*"] + ([division_id] if division_id else [])
    if kind == "owner":
        found: set[str] = set()
        for o in owners:
            found.update(
                resolve_target_principals(
                    conn,
                    o,
                    owners=owners,
                    division_id=division_id,
                    space_id=space_id,
                    scoped_roles=scoped_roles,
                )
            )
        return sorted(found)
    if kind == "user":
        row = conn.execute(
            "select principal_id from principal where principal_id = %s and active and not is_service", (tid,)
        ).fetchone()
        return [row["principal_id"]] if row else []
    if kind == "group":
        rows = conn.execute(
            """
            select pg.principal_id from principal_group pg
            join principal p on p.principal_id = pg.principal_id
            where pg.group_id = %s and p.active and not p.is_service
            """,
            (tid,),
        ).fetchall()
        return sorted({r["principal_id"] for r in rows})
    if kind == "permission":
        rows = conn.execute(
            """
            select distinct pp.principal_id from principal_permission pp
            join principal p on p.principal_id = pp.principal_id
            where pp.permission = %s and pp.scope_id = any(%s::text[]) and p.active and not p.is_service
            """,
            (tid, scope_ids),
        ).fetchall()
        return sorted({r["principal_id"] for r in rows})
    if kind == "role":
        if scoped_roles:
            rows = conn.execute(
                """
                select distinct pp.principal_id from principal_permission pp
                join principal p on p.principal_id = pp.principal_id
                where pp.role_id = %s and pp.scope_id = any(%s::text[]) and p.active and not p.is_service
                """,
                (tid, scope_ids),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                select distinct pp.principal_id from principal_permission pp
                join principal p on p.principal_id = pp.principal_id
                where pp.role_id = %s and p.active and not p.is_service
                """,
                (tid,),
            ).fetchall()
        return sorted({r["principal_id"] for r in rows})
    if kind == "room_peer":
        if not space_id:
            return []
        rows = conn.execute(
            """
            select sm.principal_id from space_member sm
            join principal p on p.principal_id = sm.principal_id
            where sm.space_id = %s and p.active and not p.is_service
            """,
            (space_id,),
        ).fetchall()
        return sorted({r["principal_id"] for r in rows})
    return []


def can_decide_staged_request(
    conn,
    req_row: dict[str, Any],
    principal_id: str,
    *,
    allow_self_approve: bool = False,
    self_approve_owner_only: bool = False,
    owners: Sequence[dict[str, Any]] = (),
    division_id: str | None = None,
    space_id: str | None = None,
    scoped_roles: bool = False,
    self_deny_msg: str = "separation of duties: requester cannot approve their own request",
) -> tuple[bool, str | None]:
    person = conn.execute(
        "select active, is_service from principal where principal_id = %s",
        (principal_id,),
    ).fetchone()
    if not person or not person.get("active", True) or person.get("is_service"):
        return False, "account is inactive"
    if req_row.get("status") != "pending":
        return False, f"request is already {req_row.get('status')}"
    stages = req_row.get("stages") or []
    idx = int(req_row.get("current_stage") or 0)
    if idx >= len(stages):
        return False, "request has no pending stage"

    stage = stages[idx]
    prior_deciders = {s.get("decided_by") for s in stages[:idx] if s.get("decided_by")}
    if principal_id in prior_deciders:
        return False, "separation of duties: you already decided an earlier stage"

    can_self = (
        allow_self_approve
        and idx == 0
        and len(stages) == 1
        and ((not self_approve_owner_only) or stage.get("kind") == "owner")
    )
    if principal_id == req_row.get("requested_by") and not can_self:
        return False, self_deny_msg

    if not principal_matches_target(
        conn,
        principal_id,
        stage,
        owners=owners,
        division_id=division_id,
        space_id=space_id,
        scoped_roles=scoped_roles,
    ):
        label = stage.get("label") or stage.get("id") or stage.get("kind") or "approver"
        return False, f"stage requires {label} authority"
    return True, None


def advance_stage_decision(
    stages: list[dict[str, Any]],
    current_stage: int,
    *,
    principal_id: str,
    allow: bool,
    reason: str | None = None,
) -> tuple[list[dict[str, Any]], Literal["declined", "next_stage", "all_approved"], int]:
    """Record one stage decision and return ``(updated_stages, outcome, next_stage_index)``."""
    updated = deepcopy(list(stages or []))
    idx = int(current_stage or 0)
    entry: dict[str, Any] = {
        **updated[idx],
        "status": "approved" if allow else "declined",
        "decided_by": principal_id,
        "decided_at": datetime.now(UTC).isoformat(),
    }
    if reason:
        entry["reason"] = reason
    updated[idx] = entry
    if not allow:
        return updated, "declined", idx
    if idx + 1 < len(updated):
        return updated, "next_stage", idx + 1
    return updated, "all_approved", len(updated)
