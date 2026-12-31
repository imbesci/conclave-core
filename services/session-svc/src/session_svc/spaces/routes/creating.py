from __future__ import annotations

import json

from conclave_db import Database
from conclave_policy import authorize_join, barrier_conflicts, groups_of, meets_admission
from conclave_service import EdgeOrCoreCaller, ServiceIdentity, new_id
from fastapi import APIRouter, HTTPException

from session_svc.access.viewer_access.rooms import require_active_principal
from session_svc.config.identifiers import is_valid_barrier
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings, has_active_wall_crossing
from session_svc.governance.content_guard.admission import validate_admission_complexity
from session_svc.governance.content_guard.checking import check_text_dlp_global
from session_svc.spaces.epochs import members, settle_entitlements, start_new_epoch
from session_svc.spaces.membership.admission import _admit, check_cross_division_room_allowed
from session_svc.spaces.membership.lookups import _principal, _space, _space_barriers
from session_svc.spaces.membership.task_context import _event
from session_svc.spaces.personal_sessions import open_personal_session
from session_svc.spaces.schemas import CheckInviteIn, SpaceIn


def add_creating_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/spaces/check-invite")
    def check_invite(body: CheckInviteIn, _=EdgeOrCoreCaller) -> dict:
        """Check Cedar barrier rules, deal-room admission, and cross-division room policy for a specific invite."""
        with db.tx() as conn:
            require_active_principal(conn, body.inviter)
            candidate = _principal(conn, body.candidate)
            if body.space_id:
                expire_wall_crossings(conn, space_id=body.space_id, principal_id=body.candidate)
                space = _space(conn, body.space_id)
                current_mems = members(conn, body.space_id)
                if body.inviter not in current_mems:
                    raise HTTPException(403, "inviter is not a member of this space")
                barriers = _space_barriers(conn, body.space_id)
                crossed = has_active_wall_crossing(conn, body.candidate, body.space_id)
                proposed = [*current_mems, body.candidate]
                admission = space.get("admission") or []
                qualifies = (not admission) or meets_admission(groups_of(conn, body.candidate), admission)
            else:
                space = {"space_id": "new-room", "kind": "private", "barriers": []}
                inv = _principal(conn, body.inviter)
                barriers = list(inv.get("barriers") or ([] if not inv.get("barrier") else [inv["barrier"]]))
                crossed = False
                proposed = [body.inviter, body.candidate]
                qualifies = True
            decision = authorize_join(
                candidate,
                space,
                barriers,
                qualifies,
                has_wall_crossing=crossed,
                conflict_pairs=barrier_conflicts(conn),
            )
            if decision.allowed and space["kind"] == "private":
                cross_ok, cross_reason = check_cross_division_room_allowed(
                    conn, proposed, space_id=body.space_id
                )
                if not cross_ok:
                    return {"allowed": False, "reason": cross_reason, "wall_crossed": crossed}
        return {"allowed": decision.allowed, "reason": decision.reason, "wall_crossed": crossed}

    @router.post("/v1/spaces")
    def create_space(body: SpaceIn, caller: ServiceIdentity = EdgeOrCoreCaller) -> dict:
        if body.kind == "division" and caller.name in ("edge", "conclave-edge-api"):
            raise HTTPException(403, "division spaces are created by the division's administrators")
        if body.space_id and body.space_id.startswith("personal_"):
            raise HTTPException(400, "space_id cannot use the reserved personal_ prefix")
        if body.kind == "personal":
            extra_members = [m for m in body.members if m != body.created_by]
            if extra_members:
                raise HTTPException(400, "personal sessions cannot include other members")
            if body.admission:
                raise HTTPException(400, "personal sessions cannot have an admission policy")
            clean_name = (body.name or "").strip()[:120] or "New session"
            title_custom = clean_name.lower() not in ("new session", "my workspace")
            title_source = "user" if title_custom else "default"
            space_id = body.space_id or new_id("ps")
            with db.tx() as conn:
                if (
                    body.space_id
                    and conn.execute("select 1 from space where space_id = %s", (space_id,)).fetchone()
                ):
                    raise HTTPException(409, "space_id already exists")
                return open_personal_session(
                    conn,
                    body.created_by,
                    clean_name,
                    space_id=space_id,
                    customized=title_custom,
                    title_source=title_source,
                )

        if body.kind == "division" and (not body.admission or any(not alt for alt in body.admission)):
            raise HTTPException(400, "division space admission alternatives cannot be empty")
        if body.kind == "private" and any(
            not alt or any(not str(g).strip() for g in alt) for alt in body.admission or []
        ):
            raise HTTPException(400, "private room admission alternatives cannot be empty")
        if any(not is_valid_barrier(b) for b in body.barriers):
            raise HTTPException(400, "invalid barrier compartment identifier")
        clean_admission = [sorted({str(g).strip() for g in alt if str(g).strip()}) for alt in body.admission]
        if clean_admission:
            validate_admission_complexity(clean_admission)
        space_id = body.space_id or new_id("sp")
        with db.tx() as conn:
            if (
                body.space_id
                and conn.execute("select 1 from space where space_id = %s", (space_id,)).fetchone()
            ):
                raise HTTPException(409, "space_id already exists")
            initial_members = list(dict.fromkeys([body.created_by, *body.members]))
            settle_entitlements(conn, initial_members)
            if body.kind == "private" and clean_admission:
                from conclave_labels import Mode
                from conclave_policy import effective_label_mode

                eff_mode = effective_label_mode(
                    conn, {"division_id": body.division_id, "label_mode": body.label_mode}
                )
                if eff_mode == Mode.STRICT and len(clean_admission) > 1:
                    raise HTTPException(
                        400,
                        "strict-mode private rooms support a single admission group clause; multiple alternatives are not permitted",
                    )
                wanted_groups = sorted({g for alt in clean_admission for g in alt})
                known_groups = {
                    r["group_id"]
                    for r in conn.execute(
                        "select group_id from acg_group where group_id = any(%s)", (wanted_groups,)
                    ).fetchall()
                }
                from session_svc.access.permissions import can

                is_barrier_mgr = can(conn, body.created_by, "barriers.manage")
                creator_groups = groups_of(conn, body.created_by) if not is_barrier_mgr else known_groups
                if (set(wanted_groups) - known_groups) or (
                    not is_barrier_mgr and not (set(wanted_groups) <= creator_groups)
                ):
                    raise HTTPException(
                        403,
                        {"error": "admission_denied", "reason": "invalid or unauthorized admission policy"},
                    )
            if body.kind == "private":
                cross_ok, cross_reason = check_cross_division_room_allowed(conn, initial_members)
                if not cross_ok:
                    raise HTTPException(403, {"error": "admission_denied", "reason": cross_reason})
            conn.execute(
                """insert into space (space_id, kind, name, created_by, admission, barriers, division_id, label_mode, title_customized, title_source)
                   values (%s, %s, %s, %s, %s, %s, %s, %s, true, 'user')""",
                (
                    space_id,
                    body.kind,
                    body.name,
                    body.created_by,
                    json.dumps(clean_admission),
                    body.barriers,
                    body.division_id,
                    body.label_mode,
                ),
            )
            space = _space(conn, space_id, for_update=True)
            for pid in initial_members:
                _admit(conn, space, pid)
                conn.execute("insert into space_member values (%s, %s, 1)", (space_id, pid))
            info = start_new_epoch(conn, space, None)
            check_text_dlp_global(conn, actor=body.created_by, texts=[body.name], allowed_space=space)
            _event(conn, space_id, info["epoch"], f"Space created by {body.created_by}")
        return {"space_id": space_id, "epoch": info["epoch"]}
