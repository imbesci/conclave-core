from __future__ import annotations

from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import groups_of, viewer_permitted
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import permission_scopes
from session_svc.access.viewer_access.rooms import room_scope
from session_svc.documents.slide_packs.access import (
    _can_manage_scope,
    _member_divisions,
    _require_active_human,
    _viewer_divisions,
    _viewer_space_memberships,
    _visible_pack_for_viewer,
)
from session_svc.documents.slide_packs.schemas import ScopeKind
from session_svc.documents.slide_packs.serializing import (
    _batch_scope_labels,
    _derive_pack_labels,
    _serialize_pack,
)
from session_svc.documents.slide_packs.task_packs import _effective_default_pack_id
from session_svc.features.evaluation import is_feature_enabled
from session_svc.files.uploads.room_files import _room_file_min_epoch


def add_browsing_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/slide-packs/authorize")
    def authorize_slide_pack_write(
        actor: str,
        pack_id: str | None = None,
        scope: ScopeKind | None = None,
        division_id: str | None = None,
        group_id: str | None = None,
        space_id: str | None = None,
        _=EdgeOrCoreCaller,
    ) -> dict[str, Any]:
        """Lightweight pre-upload permission check so edge rejects unauthorized uploads before storing or indexing."""
        with db.tx() as conn:
            person = _require_active_human(conn, actor)
            if not is_feature_enabled(conn, "office_deliverables", actor, space_id=space_id):
                raise HTTPException(
                    403, "Office deliverables & brand kits are disabled by feature flag policy."
                )
            if pack_id:
                rd = _visible_pack_for_viewer(conn, pack_id, actor, person)
                if not _can_manage_scope(
                    conn,
                    actor,
                    rd["scope"],
                    division_id=rd.get("division_id"),
                    group_id=rd.get("group_id"),
                    space_id=rd.get("space_id"),
                ):
                    raise HTTPException(403, "you do not have permission to edit this slide pack")
                return {"allowed": True, "pack_id": pack_id}

            if scope is not None:
                target_space: dict[str, Any] | None = None
                div_id = division_id if scope == "division" else None
                grp_id = group_id if scope == "group" else None
                sp_id = space_id if scope == "space" else None
                if scope == "division":
                    if not div_id:
                        raise HTTPException(400, "division_id is required for division scope")
                    if not conn.execute(
                        "select 1 from division where division_id = %s", (div_id,)
                    ).fetchone():
                        raise HTTPException(404, "division not found")
                elif scope == "group":
                    if not grp_id:
                        raise HTTPException(400, "group_id is required for group scope")
                    if not conn.execute("select 1 from acg_group where group_id = %s", (grp_id,)).fetchone():
                        raise HTTPException(404, "group not found")
                elif scope == "space":
                    if not sp_id:
                        raise HTTPException(400, "space_id is required for space scope")
                    target_space, _, _ = room_scope(conn, sp_id, actor)
                if not _can_manage_scope(
                    conn,
                    actor,
                    scope,
                    division_id=div_id,
                    group_id=grp_id,
                    space_id=sp_id,
                ):
                    raise HTTPException(403, "you do not have permission to create slide packs in this scope")
                labels = _derive_pack_labels(
                    conn, scope, division_id=div_id, group_id=grp_id, space=target_space
                )
                if labels and not label_set_readable(labels, viewer_permitted(conn, actor)):
                    raise HTTPException(403, "you do not hold label access required for this scope")
                return {"allowed": True}

            if permission_scopes(conn, actor, "slide_packs.manage"):
                return {"allowed": True}
            has_personal = conn.execute(
                """
                select 1 from space_member sm
                join space s on s.space_id = sm.space_id
                where sm.principal_id = %s and s.kind = 'personal' and s.archived_at is null
                limit 1
                """,
                (actor,),
            ).fetchone()
            if has_personal:
                return {"allowed": True}
            raise HTTPException(403, "you do not have permission to manage slide packs")

    @router.get("/v1/slide-packs")
    def list_slide_packs(
        viewer: str,
        scope: str | None = None,
        space_id: str | None = None,
        q: str | None = None,
        _=EdgeOrCoreCaller,
    ) -> dict[str, Any]:
        with db.tx() as conn:
            person = _require_active_human(conn, viewer)
            if not is_feature_enabled(conn, "office_deliverables", viewer, space_id=space_id):
                raise HTTPException(
                    403, "Office deliverables & brand kits are disabled by feature flag policy."
                )
            v_divs = _viewer_divisions(conn, viewer, person)
            v_groups = set(groups_of(conn, viewer))
            v_space_mems = _viewer_space_memberships(conn, viewer)
            v_spaces = set(v_space_mems.keys())
            manage_scopes = permission_scopes(conn, viewer, "slide_packs.manage")
            can_manage_global = "*" in manage_scopes

            target_space: dict[str, Any] | None = None
            target_allowed_divs: set[str] | None = None
            target_allowed_groups: set[str] | None = None
            target_min_ep: int | None = None
            if space_id:
                target_space, _, _ = room_scope(conn, space_id, viewer)
                if target_space["kind"] == "division":
                    did = target_space.get("division_id")
                    target_allowed_divs = {did} if did else set()
                    d_row = (
                        conn.execute(
                            "select group_ids from division where division_id = %s", (did,)
                        ).fetchone()
                        if did
                        else None
                    )
                    div_groups = set(d_row["group_ids"] or []) if d_row else set()
                    mems = conn.execute(
                        "select sm.principal_id from space_member sm join principal p on p.principal_id = sm.principal_id "
                        "where sm.space_id = %s and p.active and not p.is_service",
                        (target_space["space_id"],),
                    ).fetchall()
                    mids = [m["principal_id"] for m in mems] or [viewer]
                    common_g = (
                        set.intersection(*(set(groups_of(conn, mid)) for mid in mids)) if mids else set()
                    )
                    target_allowed_groups = div_groups & common_g
                elif target_space["kind"] == "private":
                    target_min_ep = _room_file_min_epoch(conn, target_space)
                    mems = conn.execute(
                        "select sm.principal_id from space_member sm join principal p on p.principal_id = sm.principal_id "
                        "where sm.space_id = %s and p.active and not p.is_service",
                        (target_space["space_id"],),
                    ).fetchall()
                    mids = [m["principal_id"] for m in mems] or [viewer]
                    target_allowed_divs = (
                        set.intersection(*(_member_divisions(conn, mid) for mid in mids)) if mids else set()
                    )
                    target_allowed_groups = (
                        set.intersection(*(set(groups_of(conn, mid)) for mid in mids)) if mids else set()
                    )

            rows = conn.execute(
                """
                select *
                from slide_pack
                where archived_at is null
                  and (
                    scope = 'global'
                    or (scope = 'division' and division_id = any(%(divs)s::text[]))
                    or (scope = 'group' and (group_id = any(%(groups)s::text[]) or %(manage_global)s))
                    or (scope = 'space' and space_id = any(%(spaces)s::text[]))
                  )
                order by
                  case scope when 'space' then 0 when 'group' then 1 when 'division' then 2 else 3 end,
                  is_default desc,
                  updated_at desc,
                  pack_id asc
                limit 200
                """,
                {
                    "divs": sorted(v_divs),
                    "groups": sorted(v_groups),
                    "manage_global": can_manage_global,
                    "spaces": sorted(v_spaces),
                },
            ).fetchall()

            v_permitted = viewer_permitted(conn, viewer)
            filtered: list[dict[str, Any]] = []
            epoch_restricted_ids: set[str] = set()
            priv_min_ep_cache: dict[str, int] = {}
            if target_space is not None and target_space["kind"] == "private" and target_min_ep is not None:
                priv_min_ep_cache[target_space["space_id"]] = target_min_ep
            needle = (q or "").strip().casefold()
            for r in rows:
                rd = dict(r)
                if rd["scope"] == "space":
                    info = v_space_mems.get(rd["space_id"])
                    if not info:
                        continue
                    sp_kind, joined_ep = info
                    if sp_kind == "private" and int(rd.get("created_epoch") or 0) < joined_ep:
                        continue
                    if sp_kind == "private":
                        sid_k = str(rd["space_id"])
                        if sid_k not in priv_min_ep_cache:
                            sp_row = conn.execute(
                                "select space_id, kind, current_epoch from space where space_id = %s",
                                (sid_k,),
                            ).fetchone()
                            priv_min_ep_cache[sid_k] = (
                                _room_file_min_epoch(conn, dict(sp_row)) if sp_row else 0
                            )
                        if int(rd.get("created_epoch") or 0) < priv_min_ep_cache[sid_k]:
                            epoch_restricted_ids.add(rd["pack_id"])
                if rd.get("label_ids") and not label_set_readable(rd["label_ids"], v_permitted):
                    continue
                if scope and scope != "all" and rd["scope"] != scope:
                    continue
                if target_space is not None:
                    if rd["scope"] == "space" and rd["space_id"] != target_space["space_id"]:
                        continue
                    if (
                        rd["scope"] == "division"
                        and target_allowed_divs is not None
                        and rd["division_id"] not in target_allowed_divs
                    ):
                        continue
                    if (
                        rd["scope"] == "group"
                        and target_allowed_groups is not None
                        and rd["group_id"] not in target_allowed_groups
                    ):
                        continue
                if needle:
                    hay = f"{rd['name']} {rd['slug']} {rd['description']} {rd['when_to_use']} {' '.join(rd['tags'] or [])}".casefold()
                    if needle not in hay:
                        continue
                filtered.append(rd)

            maps = _batch_scope_labels(conn, filtered)
            eff_candidates = [p for p in filtered if p["pack_id"] not in epoch_restricted_ids]
            eff_def = _effective_default_pack_id(eff_candidates) if target_space is not None else None
            items = [
                _serialize_pack(
                    conn,
                    rd,
                    maps=maps,
                    viewer=viewer,
                    include_catalog=False,
                    effective_default_id=eff_def,
                    epoch_restricted=(rd["pack_id"] in epoch_restricted_ids),
                )
                for rd in filtered
            ]

            if can_manage_global:
                raw_divs = conn.execute(
                    "select division_id, display_name as name, group_ids from division order by display_name"
                ).fetchall()
                raw_grps = conn.execute(
                    "select group_id, display_name from acg_group order by display_name"
                ).fetchall()
            else:
                managed_divs = sorted(d for d in manage_scopes if d != "*")
                raw_divs = (
                    conn.execute(
                        "select division_id, display_name as name, group_ids from division where division_id = any(%s::text[]) order by display_name",
                        (managed_divs,),
                    ).fetchall()
                    if managed_divs
                    else []
                )
                raw_grps = []

            divisions: list[dict[str, Any]] = []
            for d in raw_divs:
                gids = sorted({str(g) for g in (d.get("group_ids") or []) if g})
                if not gids or (set(gids) & v_groups):
                    divisions.append({"division_id": d["division_id"], "name": d["name"]})

            groups = [
                {"group_id": g["group_id"], "display_name": g["display_name"]}
                for g in raw_grps
                if g["group_id"] in v_groups
            ]

            return {
                "slide_packs": items,
                "can_manage_global": can_manage_global,
                "manageable_divisions": divisions,
                "manageable_groups": groups,
            }

    @router.get("/v1/slide-packs/{pack_id}")
    def get_slide_pack(
        pack_id: str, viewer: str, include_uris: bool = False, _=EdgeOrCoreCaller
    ) -> dict[str, Any]:
        with db.tx() as conn:
            person = _require_active_human(conn, viewer)
            if not is_feature_enabled(conn, "office_deliverables", viewer):
                raise HTTPException(
                    403, "Office deliverables & brand kits are disabled by feature flag policy."
                )
            rd = _visible_pack_for_viewer(conn, pack_id, viewer, person)
            maps = _batch_scope_labels(conn, [rd])
            return _serialize_pack(
                conn,
                rd,
                maps=maps,
                viewer=viewer,
                include_catalog=True,
                include_uris=include_uris,
            )
