"""Division management, division space admission preview/edit, and desk playbooks."""

from __future__ import annotations

import hashlib
import json
from typing import Any, Literal

from conclave_db import Database
from conclave_labels import Audience, permitted_label_ids
from conclave_policy import authorize_join, effective_label_mode, groups_of, load_catalog, meets_admission
from conclave_service import AppCaller, EdgeOrCoreCaller, ServiceIdentity, new_id
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .compliance import expire_wall_crossings
from .config_common import (
    _DIVISION_ID_RE,
    _SLUG_RE,
    _SPACE_ID_RE,
    _VALID_AGENT_ROLES,
    _is_internal_system_caller,
    _pattern_covered,
    _require_active,
    _validate_cron,
    _validate_timezone,
    barrier_conflicts,
    can_view_playbook,
    is_valid_barrier,
    latest_platform_config,
)
from .epochs import start_new_epoch
from .live import hub
from .permissions import BY_ID, can, can_any, permission_scopes, permissions_of, require_permission
from .tool_catalog import unknown_tools

DEFAULT_TOKEN_BUDGET_PER_TASK = 1_000_000


class DivisionIn(BaseModel):
    division_id: str
    display_name: str
    group_ids: list[str] = Field(default_factory=list)
    enabled_tools: list[str] = Field(default_factory=list)
    label_mode: Literal["per_person", "strict"] | None = None
    # Left out: a new division gets the default, and an existing one keeps the limit an admin set.
    token_budget_per_task: int | None = Field(default=None, ge=1000, le=5000000)
    max_concurrent_tasks_per_room: int = Field(default=4, ge=1, le=50)
    allow_cross_division_rooms: bool = True
    actor: str = "system"


class DivisionPatchIn(BaseModel):
    actor: str
    display_name: str | None = None
    group_ids: list[str] | None = None
    enabled_tools: list[str] | None = None
    label_mode: Literal["per_person", "strict"] | None = None
    token_budget_per_task: int | None = Field(default=None, ge=1000, le=5000000)
    max_concurrent_tasks_per_room: int | None = Field(default=None, ge=1, le=50)
    allow_cross_division_rooms: bool | None = None


class DivisionSpaceIn(BaseModel):
    actor: str
    name: str = Field(min_length=1, max_length=120)
    admission: list[list[str]] = Field(min_length=1)
    barriers: list[str] | None = None
    label_mode: Literal["per_person", "strict"] | None = None
    space_id: str | None = None


class AdmissionEditIn(BaseModel):
    actor: str
    admission: list[list[str]] = Field(min_length=1)
    label_mode: Literal["per_person", "strict"] | None = None


class PlaybookIn(BaseModel):
    actor: str
    division_id: str | None = None
    space_id: str | None = None
    slug: str = Field(min_length=2, max_length=48)
    name: str = Field(min_length=2, max_length=120)
    description: str = ""
    prompt_template: str = Field(min_length=3, max_length=8000)
    role: str = "lead"
    steps: list[dict[str, Any]] = Field(default_factory=list)
    allowed_tools: list[str] = Field(default_factory=list)
    schedule_cron: str | None = None
    schedule_timezone: str = "America/New_York"
    schedule_enabled: bool = False
    diff_threshold_pct: float = Field(default=5.0, ge=0.0, le=100.0)


class PlaybookScheduleToggleIn(BaseModel):
    actor: str
    schedule_enabled: bool


def _shown(division: dict) -> dict:
    """A division as these endpoints give it. Its spending cap is for whoever may see spend (``/v1/spend``), not for
    everybody who can list divisions."""
    return {k: v for k, v in division.items() if k != "monthly_spend_cap_usd"}


def _clean(values: list[str]) -> list[str]:
    return list(dict.fromkeys(v.strip() for v in values if v.strip()))


def _checked_tools(conn, tools: list[str], had: list[str]) -> list[str]:
    """The tool list to save. Each new entry must be a real tool or server; one saved before stays, known or not."""
    tools = _clean(tools)
    unknown = unknown_tools(conn, [t for t in tools if t not in had])
    if unknown:
        raise HTTPException(400, f"no such tool: {', '.join(unknown)}")
    return tools


def _checked_groups(conn, groups: list[str], had: list[str]) -> list[str]:
    """The group list to save. A new group must be one the firm's directory has."""
    groups = _clean(groups)
    added = [g for g in groups if g not in had]
    known = {r["group_id"] for r in conn.execute("select group_id from acg_group where group_id = any(%s)", (added,)).fetchall()}
    unknown = [g for g in added if g not in known]
    if unknown:
        raise HTTPException(400, f"no such group in the directory: {', '.join(unknown)}")
    return groups


def _rooms_by_group(conn, division_id: str) -> dict[str, list[str]]:
    """For each group, the division's open spaces whose admission rule names it."""
    out: dict[str, list[str]] = {}
    for sp in conn.execute(
        "select name, admission from space where division_id = %s and closed_by is null order by name", (division_id,)
    ).fetchall():
        for g in sorted({g for alternative in sp["admission"] or [] for g in alternative}):
            out.setdefault(g, []).append(sp["name"])
    return out


def build_divisions_playbooks_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/divisions")
    def upsert_division(body: DivisionIn, caller: ServiceIdentity = EdgeOrCoreCaller) -> dict:
        if body.division_id == "global" or not _DIVISION_ID_RE.fullmatch(body.division_id):
            raise HTTPException(
                400, "division_id must be lowercase letters, digits, or '_' and cannot be 'global'"
            )
        with db.tx() as conn:
            internal = _is_internal_system_caller(caller, body.actor)
            if not internal:
                require_permission(conn, body.actor, "divisions.manage")
            prev_div = conn.execute(
                "select label_mode, group_ids, enabled_tools from division where division_id = %s for update",
                (body.division_id,),
            ).fetchone()
            if not internal:
                had = prev_div or {"group_ids": [], "enabled_tools": []}
                body.group_ids = _checked_groups(conn, body.group_ids, had["group_ids"])
                body.enabled_tools = _checked_tools(conn, body.enabled_tools, had["enabled_tools"])
            from .content_guard import check_text_dlp_global

            check_text_dlp_global(conn, texts=[body.display_name], actor=None if internal else body.actor)
            # R3-L-d: Omitting label_mode on upsert preserves existing division mode; relaxing strict->per_person
            # requires 'sharing.relax' and cannot contradict platform strict mode (matching PATCH /v1/divisions/{id}).
            eff_label_mode = (
                body.label_mode
                if body.label_mode is not None
                else (prev_div["label_mode"] if prev_div else "per_person")
            )
            if prev_div and prev_div["label_mode"] == "strict" and eff_label_mode == "per_person":
                if not internal:
                    require_permission(conn, body.actor, "sharing.relax")
                if latest_platform_config(conn)["default_label_mode"] == "strict":
                    raise HTTPException(
                        403, "cannot relax division label_mode while platform default_label_mode is strict"
                    )
            if eff_label_mode == "strict" and (not prev_div or prev_div["label_mode"] != "strict"):
                bad_priv = conn.execute(
                    """select space_id from space
                       where division_id = %s and kind = 'private' and archived_at is null
                         and jsonb_array_length(admission) > 1""",
                    (body.division_id,),
                ).fetchall()
                if bad_priv:
                    raise HTTPException(
                        409,
                        "cannot tighten division to strict mode while private rooms with multiple admission alternatives exist",
                    )
            row = conn.execute(
                """
                insert into division (
                  division_id, display_name, group_ids, enabled_tools, label_mode,
                  token_budget_per_task, max_concurrent_tasks_per_room, allow_cross_division_rooms
                )
                values (%s, %s, %s, %s, %s, coalesce(%s::int, %s), %s, %s)
                on conflict (division_id) do update
                  set display_name = excluded.display_name,
                      group_ids = excluded.group_ids,
                      enabled_tools = excluded.enabled_tools,
                      label_mode = excluded.label_mode,
                      token_budget_per_task = coalesce(%s::int, division.token_budget_per_task),
                      max_concurrent_tasks_per_room = excluded.max_concurrent_tasks_per_room,
                      allow_cross_division_rooms = excluded.allow_cross_division_rooms,
                      updated_at = now()
                returning *
                """,
                (
                    body.division_id,
                    body.display_name,
                    body.group_ids,
                    body.enabled_tools,
                    eff_label_mode,
                    body.token_budget_per_task,
                    DEFAULT_TOKEN_BUDGET_PER_TASK,
                    body.max_concurrent_tasks_per_room,
                    body.allow_cross_division_rooms,
                    body.token_budget_per_task,
                ),
            ).fetchone()
            if prev_div and prev_div["label_mode"] != eff_label_mode:
                reason = "revocation" if eff_label_mode == "strict" else "policy_changed"
                spaces = conn.execute(
                    "select * from space where division_id = %s order by space_id for update",
                    (body.division_id,),
                ).fetchall()
                for sp in spaces:
                    if eff_label_mode == "strict" or sp.get("label_mode") is None:
                        start_new_epoch(conn, sp, reason)
        return _shown(row)

    @router.get("/v1/divisions")
    def list_divisions(viewer: str | None = None, _=EdgeOrCoreCaller) -> list[dict]:
        with db.tx() as conn:
            all_divs = [_shown(d) for d in conn.execute("select * from division order by display_name").fetchall()]
            if not viewer:
                return all_divs
            p = conn.execute("select active from principal where principal_id = %s", (viewer,)).fetchone()
            if not p or not p.get("active", True):
                return []
            if can_any(conn, viewer, "divisions.manage", "roles.manage"):
                return all_divs
            allowed = {
                scope
                for perm in permissions_of(conn, viewer)
                for scope in perm["scopes"]
                if BY_ID[perm["permission"]].per_division
            }
            return [d for d in all_divs if d["division_id"] in allowed or "*" in allowed]

    @router.get("/v1/divisions/{division_id}/choices")
    def division_choices(division_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict:
        """What an admin picks from for this division: the directory's groups, with how many people each has and which rooms
        here rely on it, and the information barriers in use. Somebody who may only tighten the division sees just the
        groups it has, and only whoever may customize barriers gets those."""
        with db.tx() as conn:
            require_permission(
                conn, viewer, "divisions.settings", "divisions.manage", "spaces.manage", division_id=division_id
            )
            div = conn.execute("select group_ids from division where division_id = %s", (division_id,)).fetchone()
            if not div:
                raise HTTPException(404, "unknown division")
            rows = conn.execute(
                """select g.group_id, g.display_name,
                          (select count(*)::int from principal_group pg join principal p using (principal_id)
                           where pg.group_id = g.group_id and p.active) as people,
                          array(select d.display_name from division d
                                where g.group_id = any(d.group_ids) and d.division_id <> %s order by 1) as also_in
                   from acg_group g order by g.display_name, g.group_id""",
                (division_id,),
            ).fetchall()
            rooms = _rooms_by_group(conn, division_id)
            owned = list(div["group_ids"] or [])
            listed = {r["group_id"] for r in rows}
            everything = can(conn, viewer, "divisions.manage")
            out = [
                {**r, "known": True, "also_in": r["also_in"] if everything else []}
                for r in rows if everything or r["group_id"] in owned
            ]
            # A group typed in before this was checked, or deleted from the directory since.
            out += [
                {"group_id": g, "display_name": g, "people": 0, "also_in": [], "known": False} for g in owned if g not in listed
            ]
            barriers: list[str] = []
            if can(conn, viewer, "sharing.relax"):
                barriers = [
                    r["b"]
                    for r in conn.execute(
                        """select distinct lower(trim(b)) as b from (
                             select barrier as b from principal where active
                             union all select barrier_a from barrier_conflict union all select barrier_b from barrier_conflict
                             union all values ('public'), ('private')
                           ) x where coalesce(trim(b), '') <> '' order by 1"""
                    ).fetchall()
                    if is_valid_barrier(r["b"])
                ]
            return {"groups": [{**g, "rooms": rooms.get(g["group_id"], [])} for g in out], "barriers": barriers}

    @router.get("/v1/group-names")
    def group_names(viewer: str, _=EdgeOrCoreCaller) -> list[dict]:
        """The directory's groups, for whoever writes approval rules about what a run has read. A group's name can give away
        a deal, so somebody with rules in only some divisions sees those divisions' groups."""
        with db.tx() as conn:
            _require_active(conn, viewer)
            everything = can_any(conn, viewer, "policies.platform", "policies.compliance", "divisions.manage")
            scopes = permission_scopes(conn, viewer, "policies.division")
            if not everything and not scopes:
                raise HTTPException(403, "you need a permission to set approval rules")
            return conn.execute(
                """select group_id, display_name from acg_group
                   where %s or group_id in (select unnest(group_ids) from division where division_id = any(%s))
                   order by display_name, group_id""",
                (everything or "*" in scopes, sorted(scopes)),
            ).fetchall()

    @router.patch("/v1/divisions/{division_id}")
    def patch_division(division_id: str, body: DivisionPatchIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            _require_active(conn, body.actor)
            widens = can(conn, body.actor, "divisions.manage")
            if not widens:
                require_permission(conn, body.actor, "divisions.settings", division_id=division_id)
            # Only platform/compliance admins may change which IdP groups a division owns.
            if body.group_ids is not None and not widens:
                raise HTTPException(
                    403, "only platform or compliance admins may change a division's group list"
                )
            cur = conn.execute(
                "select * from division where division_id = %s for update", (division_id,)
            ).fetchone()
            if not cur:
                raise HTTPException(404, "unknown division")
            if body.group_ids is not None:
                body.group_ids = _checked_groups(conn, body.group_ids, cur["group_ids"])
                rooms = _rooms_by_group(conn, division_id)
                for g in cur["group_ids"]:
                    if g not in body.group_ids and g in rooms:
                        raise HTTPException(
                            409, f"{', '.join(rooms[g])} still lets in the group {g!r}. Change who may join there first"
                        )
            if body.enabled_tools is not None:
                body.enabled_tools = _checked_tools(conn, body.enabled_tools, cur["enabled_tools"])
            pc = latest_platform_config(conn)
            # Monotonic security ceilings for division_admin: can narrow, never widen above platform/current ceiling.
            if not widens:
                if body.enabled_tools is not None:
                    cur_tools = list(cur["enabled_tools"] or [])
                    if cur_tools and not body.enabled_tools:
                        raise HTTPException(
                            403, "division_admin cannot clear an existing division tool ceiling"
                        )
                    if cur_tools and any(not _pattern_covered(t, cur_tools) for t in body.enabled_tools):
                        raise HTTPException(
                            403, "only platform or compliance admins may widen a division's enabled_tools"
                        )
                if (
                    body.token_budget_per_task is not None
                    and body.token_budget_per_task > cur["token_budget_per_task"]
                ):
                    raise HTTPException(
                        403, "only platform or compliance admins may raise token_budget_per_task"
                    )
                if bool(body.allow_cross_division_rooms) and not cur["allow_cross_division_rooms"]:
                    raise HTTPException(
                        403, "only platform or compliance admins may enable allow_cross_division_rooms"
                    )
            if body.label_mode == "per_person" and cur["label_mode"] == "strict":
                require_permission(conn, body.actor, "sharing.relax")
                if pc["default_label_mode"] == "strict":
                    raise HTTPException(
                        403, "cannot relax division label_mode while platform default_label_mode is strict"
                    )
            max_conc = (
                body.max_concurrent_tasks_per_room
                if body.max_concurrent_tasks_per_room is not None
                else cur["max_concurrent_tasks_per_room"]
            )
            # Ceiling enforcement: division concurrency cannot exceed platform ceiling.
            if max_conc > pc["max_concurrent_tasks_per_room"]:
                raise HTTPException(
                    400,
                    f"exceeds platform ceiling of {pc['max_concurrent_tasks_per_room']} concurrent tasks per room",
                )
            if body.display_name is not None:
                from .content_guard import check_text_dlp_global

                check_text_dlp_global(conn, texts=[body.display_name], actor=body.actor)
            new_mode = body.label_mode or cur["label_mode"]
            mode_changed = new_mode != cur["label_mode"]
            row = conn.execute(
                """
                update division
                set display_name = %s, group_ids = %s, enabled_tools = %s, label_mode = %s,
                    token_budget_per_task = %s, max_concurrent_tasks_per_room = %s,
                    allow_cross_division_rooms = %s, updated_at = now()
                where division_id = %s returning *
                """,
                (
                    body.display_name or cur["display_name"],
                    body.group_ids if body.group_ids is not None else cur["group_ids"],
                    body.enabled_tools if body.enabled_tools is not None else cur["enabled_tools"],
                    new_mode,
                    body.token_budget_per_task
                    if body.token_budget_per_task is not None
                    else cur["token_budget_per_task"],
                    max_conc,
                    body.allow_cross_division_rooms
                    if body.allow_cross_division_rooms is not None
                    else cur["allow_cross_division_rooms"],
                    division_id,
                ),
            ).fetchone()
            # If label_mode changed, check strict multi-alt private rooms (M3) then rotate all division spaces affected.
            if mode_changed:
                if new_mode == "strict":
                    bad_priv = conn.execute(
                        """select space_id from space
                           where division_id = %s and kind = 'private' and archived_at is null
                             and jsonb_array_length(admission) > 1""",
                        (division_id,),
                    ).fetchall()
                    if bad_priv:
                        raise HTTPException(
                            409,
                            "cannot tighten division to strict mode while private rooms with multiple admission alternatives exist",
                        )
                reason = "revocation" if new_mode == "strict" else "policy_changed"
                spaces = conn.execute(
                    "select * from space where division_id = %s order by space_id for update",
                    (division_id,),
                ).fetchall()
                for sp in spaces:
                    if new_mode == "strict" or sp.get("label_mode") is None:
                        start_new_epoch(conn, sp, reason)
        return _shown(row)

    def _validate_division_admission(conn, division_id: str, admission: list[list[str]]) -> None:
        div = conn.execute("select group_ids from division where division_id = %s", (division_id,)).fetchone()
        if not div:
            raise HTTPException(404, "unknown division")
        allowed = set(div["group_ids"] or [])
        for alt in admission:
            if not alt:
                raise HTTPException(400, "admission alternatives cannot be empty")
            disallowed = set(alt) - allowed
            if disallowed:
                raise HTTPException(
                    403,
                    f"groups {sorted(disallowed)} are outside division {division_id!r}'s allowed group scope",
                )

    def _check_division_space_name_dlp(conn, name: str, admission: list[list[str]], actor: str) -> None:
        # N14 / R3-9 / R4-N8: Screen division room name against group DLP rules on creation AND admission edits;
        # allow naming a division room after its own deal ONLY when every admission alternative requires the
        # matched deal group(s) AND the actor holds them (or has barriers.manage).
        from .content_guard import NEUTRAL_RESTRICTED_MSG, match_group_dlp_patterns

        name_dlp = match_group_dlp_patterns(conn, [name])
        if name_dlp:
            admitted_for_all = all(name_dlp <= set(alt) for alt in admission)
            actor_ok = can(conn, actor, "barriers.manage") or (name_dlp <= groups_of(conn, actor))
            if not admitted_for_all or not actor_ok:
                raise HTTPException(403, NEUTRAL_RESTRICTED_MSG)

    @router.post("/v1/divisions/{division_id}/spaces")
    def create_division_space(division_id: str, body: DivisionSpaceIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            actor = _require_active(conn, body.actor)
            require_permission(conn, body.actor, "spaces.manage", division_id=division_id)
            _validate_division_admission(conn, division_id, body.admission)
            # Prevent personal-space ID squatting and cross-space existence oracles:
            # caller-supplied space_id must belong to this division's namespace.
            if body.space_id is not None:
                valid_prefixes = (
                    f"{division_id}-",
                    f"{division_id}_",
                    f"div-{division_id}-",
                    f"div_{division_id}_",
                )
                if (
                    body.space_id.startswith(("personal_", "sp_"))
                    or not _SPACE_ID_RE.fullmatch(body.space_id)
                    or not body.space_id.startswith(valid_prefixes)
                ):
                    raise HTTPException(
                        400,
                        f"invalid division space_id: must start with '{division_id}-' or 'div-{division_id}-'",
                    )
                if conn.execute("select 1 from space where space_id = %s", (body.space_id,)).fetchone():
                    raise HTTPException(409, "space_id already exists")
            _check_division_space_name_dlp(conn, body.name, body.admission, body.actor)
            sid = body.space_id or new_id("div")
            # Derive barriers safely using the full multi-barrier set; only compliance_admin may customize barriers (P1-H10).
            from conclave_policy import barriers_of

            actor_barriers = barriers_of(conn, body.actor)
            default_barriers = actor_barriers if actor_barriers else ["public"]
            if body.barriers is None:
                barriers = default_barriers
            else:
                if any(not is_valid_barrier(b) for b in body.barriers):
                    raise HTTPException(400, "invalid barrier value")
                norm_barriers = sorted({b.strip().lower() for b in body.barriers if b})
                if not can(conn, body.actor, "sharing.relax") and norm_barriers != sorted(set(default_barriers)):
                    raise HTTPException(403, "you need the 'loosen data sharing' permission to customize barriers")
                barriers = norm_barriers
            # Prevent division_admin from creating a space that relaxes division/platform strict mode.
            div_row = conn.execute(
                "select label_mode from division where division_id = %s", (division_id,)
            ).fetchone()
            pc = latest_platform_config(conn)
            if body.label_mode == "per_person" and (
                (div_row and div_row["label_mode"] == "strict") or pc["default_label_mode"] == "strict"
            ):
                raise HTTPException(403, "cannot set per_person label_mode under a strict division or platform")
            conn.execute(
                """insert into space (space_id, kind, name, created_by, admission, barriers, division_id, label_mode)
                   values (%s, 'division', %s, %s, %s, %s, %s, %s)""",
                (
                    sid,
                    body.name,
                    body.actor,
                    json.dumps(body.admission),
                    barriers,
                    division_id,
                    body.label_mode,
                ),
            )
            space = conn.execute("select * from space where space_id = %s for update", (sid,)).fetchone()
            qualifies = meets_admission(groups_of(conn, body.actor), body.admission)
            actor_with_barriers = {**dict(actor), "barriers": actor_barriers}
            if qualifies and authorize_join(
                actor_with_barriers, space, [], qualifies, has_wall_crossing=False, conflict_pairs=barrier_conflicts(conn)
            ).allowed:
                conn.execute("insert into space_member values (%s, %s, 1)", (sid, body.actor))
            info = start_new_epoch(conn, space, None)
        return {"space_id": sid, "epoch": info["epoch"], "division_id": division_id}

    @router.post("/v1/spaces/{space_id}/admission/preview")
    def preview_admission_change(space_id: str, body: AdmissionEditIn, _=EdgeOrCoreCaller) -> dict:
        """Safe count-only impact preview before changing a division space's admission policy or label_mode."""
        with db.tx() as conn:
            _require_active(conn, body.actor)
            expire_wall_crossings(conn, space_id=space_id)
            space = conn.execute("select * from space where space_id = %s", (space_id,)).fetchone()
            if not space or space["kind"] != "division":
                raise HTTPException(404, "unknown division space")
            if not body.admission or any(not alt for alt in body.admission):
                raise HTTPException(400, "admission alternatives cannot be empty")
            div_id = space.get("division_id")
            if div_id:
                require_permission(conn, body.actor, "spaces.manage", division_id=div_id)
                _validate_division_admission(conn, div_id, body.admission)
            else:
                require_permission(conn, body.actor, "spaces.manage")

            current_members = [
                r["principal_id"]
                for r in conn.execute(
                    "select principal_id from space_member where space_id = %s", (space_id,)
                ).fetchall()
            ]
            removed = [
                pid for pid in current_members if not meets_admission(groups_of(conn, pid), body.admission)
            ]
            catalog = load_catalog(conn)
            cur_ep = conn.execute(
                "select permitted_label_ids from epoch where space_id = %s and epoch = %s",
                (space_id, space["current_epoch"]),
            ).fetchone()
            old_permitted = set(cur_ep["permitted_label_ids"]) if cur_ep else set()
            candidate_space = {**space, "label_mode": body.label_mode or space.get("label_mode")}
            new_mode = effective_label_mode(conn, candidate_space)
            new_permitted = set(permitted_label_ids(catalog, Audience.declared(body.admission, new_mode)))
            scope_narrowed = not (old_permitted <= new_permitted)
            if removed or scope_narrowed:
                tasks_to_cancel = conn.execute(
                    """select count(*)::int as n from task
                       where space_id = %s and status = 'running'
                         and (epoch = %s or requested_by = any(%s))""",
                    (space_id, space["current_epoch"], removed),
                ).fetchone()["n"]
            else:
                tasks_to_cancel = 0
        return {
            "current_members": len(current_members),
            "would_remove_count": len(removed),
            "running_tasks_to_cancel": tasks_to_cancel,
            "permitted_labels_before": len(cur_ep["permitted_label_ids"]) if cur_ep else 0,
            "permitted_labels_after": len(new_permitted),
            "effective_label_mode": new_mode.value,
        }

    @router.patch("/v1/spaces/{space_id}/admission")
    def update_space_admission(space_id: str, body: AdmissionEditIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            _require_active(conn, body.actor)
            expire_wall_crossings(conn, space_id=space_id)
            space = conn.execute("select * from space where space_id = %s for update", (space_id,)).fetchone()
            if not space or space["kind"] != "division":
                raise HTTPException(404, "unknown division space")
            if not body.admission or any(not alt for alt in body.admission):
                raise HTTPException(400, "admission alternatives cannot be empty")
            div_id = space.get("division_id")
            require_permission(conn, body.actor, "spaces.manage", division_id=div_id)
            if space["closed_by"] is not None:
                raise HTTPException(409, "this room is closed. Reopen it to change who can join")
            if div_id:
                _validate_division_admission(conn, div_id, body.admission)
            _check_division_space_name_dlp(conn, space["name"], body.admission, body.actor)

            old_mode = effective_label_mode(conn, space)
            if body.label_mode == "per_person" and old_mode.value == "strict":
                require_permission(conn, body.actor, "sharing.relax")
                div_row = (
                    conn.execute("select label_mode from division where division_id = %s", (div_id,)).fetchone()
                    if div_id
                    else None
                )
                pc = latest_platform_config(conn)
                if (div_row and div_row["label_mode"] == "strict") or pc["default_label_mode"] == "strict":
                    raise HTTPException(
                        403, "cannot relax space label_mode while division or platform label_mode is strict"
                    )

            old_ep = conn.execute(
                "select permitted_label_ids from epoch where space_id = %s and epoch = %s",
                (space_id, space["current_epoch"]),
            ).fetchone()
            old_permitted = set(old_ep["permitted_label_ids"]) if old_ep else set()

            conn.execute(
                "update space set admission = %s, label_mode = coalesce(%s, label_mode) where space_id = %s",
                (json.dumps(body.admission), body.label_mode, space_id),
            )
            space["admission"] = body.admission
            if body.label_mode is not None:
                space["label_mode"] = body.label_mode
            new_mode = effective_label_mode(conn, space)
            new_permitted = set(
                permitted_label_ids(load_catalog(conn), Audience.declared(body.admission, new_mode))
            )
            scope_narrowed = not (old_permitted <= new_permitted)

            current_members = [
                r["principal_id"]
                for r in conn.execute(
                    "select principal_id from space_member where space_id = %s", (space_id,)
                ).fetchall()
            ]
            removed = [
                pid for pid in current_members if not meets_admission(groups_of(conn, pid), body.admission)
            ]
            if removed:
                from .bridge import disable_bindings_for_removed_member
                from .viewer_access import cancel_member_work_in_space

                conn.execute(
                    "delete from space_member where space_id = %s and principal_id = any(%s)",
                    (space_id, removed),
                )
                for rem_pid in removed:
                    disable_bindings_for_removed_member(conn, space_id, rem_pid)
                    cancel_member_work_in_space(conn, space_id, rem_pid)
            info = start_new_epoch(conn, space, "revocation" if (removed or scope_narrowed) else "policy_changed")
            conn.execute(
                "insert into message (message_id, space_id, epoch, author, kind, body) values (%s, %s, %s, 'system', 'event', %s)",
                (
                    new_id("msg"),
                    space_id,
                    info["epoch"],
                    json.dumps(
                        {"text": "Space admission policy updated · agents restarted for the new policy"}
                    ),
                ),
            )
            hub.publish_space_event(space_id, "message", epoch=info["epoch"], conn=conn)
        return {"space_id": space_id, "epoch": info["epoch"], "removed_count": len(removed)}

    # ------------------------------------------------------------ playbooks & scheduled briefs

    @router.get("/v1/playbooks")
    def list_playbooks(
        division_id: str | None = None,
        space_id: str | None = None,
        viewer: str | None = None,
        _=AppCaller,
    ) -> list[dict]:
        with db.tx() as conn:
            rows = conn.execute(
                """
                select distinct on (coalesce(division_id, ''), slug) *
                from playbook
                where (%s::text is null or division_id = %s)
                  and (%s::text is null or space_id = %s or space_id is null)
                order by coalesce(division_id, ''), slug, version desc
                """,
                (division_id, division_id, space_id, space_id),
            ).fetchall()
            if not viewer:
                return rows
            return [pb for pb in rows if can_view_playbook(conn, pb, viewer)]

    @router.post("/v1/playbooks")
    def create_playbook(body: PlaybookIn, caller: ServiceIdentity = EdgeOrCoreCaller) -> dict:
        if not _SLUG_RE.fullmatch(body.slug):
            raise HTTPException(400, "slug must be lowercase letters, digits, '-' or '_'")
        if body.role not in _VALID_AGENT_ROLES:
            raise HTTPException(400, f"unknown agent role {body.role!r}")
        if body.role == "subagent":  # core starts one only under a lead, so no run of this playbook could ever begin
            raise HTTPException(400, "a playbook can't run as a subagent")
        _validate_cron(body.schedule_cron)
        tz = _validate_timezone(body.schedule_timezone)
        has_cron = bool(body.schedule_cron and body.schedule_cron.strip())
        if body.schedule_enabled and not has_cron:
            raise HTTPException(400, "schedule_cron is required when schedule_enabled is true")
        if has_cron and not body.space_id:
            raise HTTPException(400, "space_id is required when schedule_cron is configured")
        with db.tx() as conn:
            internal = _is_internal_system_caller(caller, body.actor)
            if not internal:
                _require_active(conn, body.actor)
                require_permission(conn, body.actor, "automations.manage", division_id=body.division_id)
            sp_row: dict | None = None
            if body.space_id:
                sp = conn.execute(
                    "select * from space where space_id = %s", (body.space_id,)
                ).fetchone()
                if not sp:
                    raise HTTPException(404, "unknown space")
                if sp["kind"] != "division":
                    raise HTTPException(403, "playbooks may only target division spaces")
                if body.division_id and sp.get("division_id") != body.division_id:
                    raise HTTPException(403, "playbook space_id must belong to its division")
                if not body.division_id and sp.get("division_id") is not None:
                    raise HTTPException(403, "firmwide playbooks cannot target a division-owned space")
                sp_row = sp
            from .content_guard import (
                check_text_dlp_global,
                classify_and_check_room_content,
                extract_text_values,
            )

            pb_texts = [body.name, body.description, body.prompt_template, *extract_text_values(body.steps)]
            if sp_row is not None:
                classify_and_check_room_content(
                    conn,
                    space=sp_row,
                    actor=None if internal else body.actor,
                    texts=pb_texts,
                    existing_label_ids=[],
                    epoch=int(sp_row["current_epoch"]),
                    enforce_actor=not internal,
                    enforce_epoch=True,
                    include_space_admission=False,
                )
            else:
                check_text_dlp_global(conn, texts=pb_texts, actor=None if internal else body.actor)
            # Serialize concurrent version increments for the same (division_id, slug).
            lock_key = int.from_bytes(
                hashlib.sha256(f"pbk:{body.division_id or ''}:{body.slug}".encode()).digest()[:8],
                "big",
                signed=True,
            )
            conn.execute("select pg_advisory_xact_lock(%s)", (lock_key,))
            prev = conn.execute(
                "select max(version) as v from playbook where coalesce(division_id, '') = %s and slug = %s",
                (body.division_id or "", body.slug),
            ).fetchone()
            nxt_ver = int(prev["v"] or 0) + 1
            pid = new_id("pbk")
            row = conn.execute(
                """
                insert into playbook (
                  playbook_id, division_id, space_id, slug, name, description, version,
                  prompt_template, role, steps, allowed_tools, schedule_cron, schedule_timezone,
                  schedule_enabled, diff_threshold_pct, created_by
                )
                values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                returning *
                """,
                (
                    pid,
                    body.division_id,
                    body.space_id,
                    body.slug,
                    body.name,
                    body.description,
                    nxt_ver,
                    body.prompt_template,
                    body.role,
                    json.dumps(body.steps),
                    body.allowed_tools,
                    body.schedule_cron,
                    tz,
                    body.schedule_enabled,
                    body.diff_threshold_pct,
                    body.actor,
                ),
            ).fetchone()
        return row

    @router.patch("/v1/playbooks/{playbook_id}/schedule")
    def toggle_playbook_schedule(
        playbook_id: str, body: PlaybookScheduleToggleIn, _=EdgeOrCoreCaller
    ) -> dict:
        with db.tx() as conn:
            _require_active(conn, body.actor)
            pb = conn.execute(
                "select * from playbook where playbook_id = %s for update", (playbook_id,)
            ).fetchone()
            if not pb:
                raise HTTPException(404, "unknown playbook")
            from .features import is_feature_enabled

            if not is_feature_enabled(conn, "playbooks", body.actor, space_id=pb.get("space_id")):
                raise HTTPException(403, "Scheduled playbooks are disabled by feature flag policy.")
            latest = conn.execute(
                """select playbook_id from playbook
                   where coalesce(division_id, '') = %s and slug = %s
                   order by version desc limit 1""",
                (pb["division_id"] or "", pb["slug"]),
            ).fetchone()
            if latest and latest["playbook_id"] != playbook_id:
                raise HTTPException(409, "cannot modify schedule of a superseded playbook version")
            if body.schedule_enabled and not (pb.get("schedule_cron") or "").strip():
                raise HTTPException(400, "playbook has no schedule_cron configured")
            if body.schedule_enabled and not pb.get("space_id"):
                raise HTTPException(400, "playbook has no target space_id")
            require_permission(conn, body.actor, "automations.manage", division_id=pb["division_id"])
            if body.schedule_enabled and conn.execute(
                "select 1 from space where space_id = %s and closed_by is not null", (pb["space_id"],)
            ).fetchone():
                raise HTTPException(409, "the room this runs in is closed")
            return conn.execute(
                "update playbook set schedule_enabled = %s, updated_at = now() where playbook_id = %s returning *",
                (body.schedule_enabled, playbook_id),
            ).fetchone()

    @router.get("/v1/playbooks/{playbook_id}")
    def get_playbook(playbook_id: str, viewer: str | None = None, _=AppCaller) -> dict:
        with db.tx() as conn:
            row = conn.execute("select * from playbook where playbook_id = %s", (playbook_id,)).fetchone()
            if not row:
                raise HTTPException(404, "unknown playbook")
            if viewer and not can_view_playbook(conn, row, viewer):
                raise HTTPException(404, "unknown playbook")
            if viewer:
                from .features import is_feature_enabled

                if not is_feature_enabled(conn, "playbooks", viewer, space_id=row.get("space_id")):
                    raise HTTPException(403, "Scheduled playbooks are disabled by feature flag policy.")
            return row

    return router
