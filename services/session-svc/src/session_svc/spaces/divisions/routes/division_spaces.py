from __future__ import annotations

import json

from conclave_db import Database
from conclave_labels import Audience, permitted_label_ids
from conclave_policy import (
    authorize_join,
    barrier_conflicts,
    effective_label_mode,
    groups_of,
    load_catalog,
    meets_admission,
)
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import can, require_permission
from session_svc.config.identifiers import _SPACE_ID_RE, is_valid_barrier
from session_svc.config.platform_settings import latest_platform_config
from session_svc.config.roles import _require_active
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings
from session_svc.live.hub.live_hub import hub
from session_svc.spaces.divisions.schemas import AdmissionEditIn, DivisionSpaceIn
from session_svc.spaces.epochs import start_new_epoch


def add_division_spaces_routes(router: APIRouter, db: Database) -> None:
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
        from session_svc.governance.content_guard.checking import match_group_dlp_patterns
        from session_svc.governance.content_guard.normalizing import NEUTRAL_RESTRICTED_MSG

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
            from conclave_policy import barriers_of

            actor_barriers = barriers_of(conn, body.actor)
            default_barriers = actor_barriers if actor_barriers else ["public"]
            if body.barriers is None:
                barriers = default_barriers
            else:
                if any(not is_valid_barrier(b) for b in body.barriers):
                    raise HTTPException(400, "invalid barrier value")
                norm_barriers = sorted({b.strip().lower() for b in body.barriers if b})
                if not can(conn, body.actor, "sharing.relax") and norm_barriers != sorted(
                    set(default_barriers)
                ):
                    raise HTTPException(
                        403, "you need the 'loosen data sharing' permission to customize barriers"
                    )
                barriers = norm_barriers
            div_row = conn.execute(
                "select label_mode from division where division_id = %s", (division_id,)
            ).fetchone()
            pc = latest_platform_config(conn)
            if body.label_mode == "per_person" and (
                (div_row and div_row["label_mode"] == "strict") or pc["default_label_mode"] == "strict"
            ):
                raise HTTPException(
                    403, "cannot set per_person label_mode under a strict division or platform"
                )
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
            if (
                qualifies
                and authorize_join(
                    actor_with_barriers,
                    space,
                    [],
                    qualifies,
                    has_wall_crossing=False,
                    conflict_pairs=barrier_conflicts(conn),
                ).allowed
            ):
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
                    conn.execute(
                        "select label_mode from division where division_id = %s", (div_id,)
                    ).fetchone()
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
                from session_svc.access.viewer_access.cancelling import cancel_member_work_in_space
                from session_svc.teams.bridge.deliveries import disable_bindings_for_removed_member

                conn.execute(
                    "delete from space_member where space_id = %s and principal_id = any(%s)",
                    (space_id, removed),
                )
                for rem_pid in removed:
                    disable_bindings_for_removed_member(conn, space_id, rem_pid)
                    cancel_member_work_in_space(conn, space_id, rem_pid)
            info = start_new_epoch(
                conn, space, "revocation" if (removed or scope_narrowed) else "policy_changed"
            )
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
