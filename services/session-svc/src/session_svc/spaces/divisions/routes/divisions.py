from __future__ import annotations

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, ServiceIdentity
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import (
    BY_ID,
    can,
    can_any,
    permission_scopes,
    permissions_of,
    require_permission,
)
from session_svc.config.identifiers import _DIVISION_ID_RE, is_valid_barrier
from session_svc.config.platform_settings import latest_platform_config
from session_svc.config.roles import _is_internal_system_caller, _require_active
from session_svc.config.tool_policy import _pattern_covered
from session_svc.spaces.divisions.division_checks import (
    _checked_groups,
    _checked_tools,
    _rooms_by_group,
    _shown,
)
from session_svc.spaces.divisions.schemas import DEFAULT_TOKEN_BUDGET_PER_TASK, DivisionIn, DivisionPatchIn
from session_svc.spaces.epochs import start_new_epoch


def add_divisions_routes(router: APIRouter, db: Database) -> None:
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
            from session_svc.governance.content_guard.checking import check_text_dlp_global

            check_text_dlp_global(conn, texts=[body.display_name], actor=None if internal else body.actor)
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
            all_divs = [
                _shown(d) for d in conn.execute("select * from division order by display_name").fetchall()
            ]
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
                conn,
                viewer,
                "divisions.settings",
                "divisions.manage",
                "spaces.manage",
                division_id=division_id,
            )
            div = conn.execute(
                "select group_ids from division where division_id = %s", (division_id,)
            ).fetchone()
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
                for r in rows
                if everything or r["group_id"] in owned
            ]
            out += [
                {"group_id": g, "display_name": g, "people": 0, "also_in": [], "known": False}
                for g in owned
                if g not in listed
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
            return {
                "groups": [{**g, "rooms": rooms.get(g["group_id"], [])} for g in out],
                "barriers": barriers,
            }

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
                            409,
                            f"{', '.join(rooms[g])} still lets in the group {g!r}. Change who may join there first",
                        )
            if body.enabled_tools is not None:
                body.enabled_tools = _checked_tools(conn, body.enabled_tools, cur["enabled_tools"])
            pc = latest_platform_config(conn)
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
            if max_conc > pc["max_concurrent_tasks_per_room"]:
                raise HTTPException(
                    400,
                    f"exceeds platform ceiling of {pc['max_concurrent_tasks_per_room']} concurrent tasks per room",
                )
            if body.display_name is not None:
                from session_svc.governance.content_guard.checking import check_text_dlp_global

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
