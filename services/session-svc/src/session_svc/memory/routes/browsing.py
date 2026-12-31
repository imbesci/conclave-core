from __future__ import annotations

from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter

from session_svc.access.permissions import permission_scopes
from session_svc.access.viewer_access.rooms import require_active_principal
from session_svc.features.evaluation import is_feature_enabled
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings
from session_svc.memory.embeddings.queries import embed_query_outside_tx
from session_svc.memory.ranking import rank_memories_hybrid
from session_svc.memory.route_helpers import (
    _can_edit_memory,
    _division_barrier_ok,
    _enrich_memory_row,
    _require_memory_enabled,
)
from session_svc.memory.sharing_barriers import member_divisions, share_barriers_compatible


def _collect_personal_and_session(
    viewer: str, space_id: str | None, cap, allowed_statuses, want_scope, _fetch
) -> None:
    if want_scope in (None, "personal"):
        _fetch(
            """
                    select m.*, coalesce(p.display_name, m.created_by) as created_by_name,
                           coalesce(u.hit_count, 0) as hit_count, u.last_used_at
                    from memory m
                    left join principal p on p.principal_id = m.created_by
                    left join memory_usage u on u.memory_id = m.memory_id
                    where m.scope = 'personal' and m.owner_id = %s and m.status = any(%s)
                    order by m.updated_at desc limit %s
                    """,
            (viewer, allowed_statuses, cap),
        )

    if want_scope in (None, "session"):
        if space_id:
            _fetch(
                """
                        select m.*, coalesce(p.display_name, m.created_by) as created_by_name,
                               coalesce(u.hit_count, 0) as hit_count, u.last_used_at
                        from memory m
                        left join principal p on p.principal_id = m.created_by
                        left join memory_usage u on u.memory_id = m.memory_id
                        where m.scope = 'session' and m.owner_id = %s and m.space_id = %s and m.status = any(%s)
                        order by m.updated_at desc limit %s
                        """,
                (viewer, space_id, allowed_statuses, cap),
            )
        else:
            _fetch(
                """
                        select m.*, coalesce(p.display_name, m.created_by) as created_by_name,
                               coalesce(u.hit_count, 0) as hit_count, u.last_used_at
                        from memory m
                        left join principal p on p.principal_id = m.created_by
                        left join memory_usage u on u.memory_id = m.memory_id
                        where m.scope = 'session' and m.owner_id = %s and m.status = any(%s)
                        order by m.updated_at desc limit %s
                        """,
                (viewer, allowed_statuses, cap),
            )


def _collect_by_scope(
    viewer: str,
    space_id: str | None,
    cap,
    conn,
    mine,
    v_divs,
    memberships,
    allowed_statuses,
    non_standard_status,
    items: list[dict[str, Any]],
    seen_ids: set[str],
    want_scope,
    _fetch,
) -> None:
    _collect_personal_and_session(viewer, space_id, cap, allowed_statuses, want_scope, _fetch)

    if want_scope in (None, "space") and memberships:
        target_spaces = [space_id] if (space_id and space_id in memberships) else list(memberships.keys())
        if target_spaces:
            rows = conn.execute(
                """
                        select m.*, coalesce(p.display_name, m.created_by) as created_by_name,
                               s.name as space_name,
                               coalesce(u.hit_count, 0) as hit_count, u.last_used_at
                        from memory m
                        join space s on s.space_id = m.space_id
                        join space_member sm on sm.space_id = m.space_id and sm.principal_id = %s
                        left join principal p on p.principal_id = m.created_by
                        left join memory_usage u on u.memory_id = m.memory_id
                        where m.scope = 'space'
                          and m.space_id = any(%s)
                          and m.status = any(%s)
                          and (s.kind <> 'private' or coalesce(m.epoch, 0) >= sm.joined_epoch)
                        order by m.updated_at desc limit %s
                        """,
                (viewer, target_spaces, allowed_statuses, cap),
            ).fetchall()
            for r in rows:
                rd = dict(r)
                if rd["memory_id"] in seen_ids or not label_set_readable(rd.get("label_ids") or [], mine):
                    continue
                if (
                    non_standard_status
                    and rd["status"] not in ("active", "candidate")
                    and not _can_edit_memory(conn, rd, viewer)
                ):
                    continue
                rd["effective_scope"] = "space"
                items.append(rd)
                seen_ids.add(rd["memory_id"])

    if want_scope in (None, "division") and v_divs:
        _fetch(
            """
                    select m.*, d.display_name as division_name,
                           coalesce(p.display_name, m.created_by) as created_by_name,
                           coalesce(u.hit_count, 0) as hit_count, u.last_used_at
                    from memory m
                    left join division d on d.division_id = m.division_id
                    left join principal p on p.principal_id = m.created_by
                    left join memory_usage u on u.memory_id = m.memory_id
                    where m.scope = 'division' and m.division_id = any(%s) and m.status = any(%s)
                    order by m.updated_at desc limit %s
                    """,
            (sorted(v_divs), allowed_statuses, cap),
        )


def _collect_shared_with_viewer(
    viewer: str, cap, conn, mine, items: list[dict[str, Any]], seen_ids: set[str]
) -> None:
    sh_rows = conn.execute(
        """
                    select m.*, sh.share_id, sh.status as share_status, sh.owner_id as share_owner_id,
                           sh.accepted_version, sh.accepted_sha256, sh.accepted_title, sh.accepted_body,
                           sh.accepted_authority, sh.note as share_note,
                           coalesce(p.display_name, sh.owner_id) as share_owner_name,
                           coalesce(p2.display_name, m.created_by) as created_by_name,
                           coalesce(u.hit_count, 0) as hit_count, u.last_used_at
                    from memory_share sh
                    join memory m on m.memory_id = sh.memory_id
                    join principal p on p.principal_id = sh.owner_id
                    left join principal p2 on p2.principal_id = m.created_by
                    left join memory_usage u on u.memory_id = m.memory_id
                    where sh.recipient_id = %s
                      and p.active
                      and not p.is_service
                      and sh.status in ('offered', 'accepted', 'muted')
                      and m.status = 'active'
                    order by sh.updated_at desc limit %s
                    """,
        (viewer, cap),
    ).fetchall()
    for r in sh_rows:
        rd = dict(r)
        if not label_set_readable(rd.get("label_ids") or [], mine):
            continue
        if not share_barriers_compatible(conn, rd["share_owner_id"], viewer):
            continue
        rd["effective_scope"] = "shared"
        rd["needs_reacceptance"] = bool(
            rd["share_status"] == "accepted"
            and rd.get("accepted_version") is not None
            and int(rd["version"]) > int(rd["accepted_version"])
        )
        if rd["memory_id"] not in seen_ids:
            items.append(rd)
            seen_ids.add(rd["memory_id"])


def _governed_memories_answer(viewer: str, conn, items: list[dict[str, Any]]) -> dict[str, Any]:
    mids = [m["memory_id"] for m in items]
    ev_map: dict[str, int] = {}
    sess_map: dict[str, int] = {}
    pending_map: dict[str, str] = {}
    if mids:
        for r in conn.execute(
            """select memory_id, count(*)::int as cnt, count(distinct space_id)::int as sess
                       from memory_evidence where memory_id = any(%s) group by memory_id""",
            (mids,),
        ).fetchall():
            ev_map[r["memory_id"]] = int(r["cnt"])
            sess_map[r["memory_id"]] = int(r["sess"])
        for r in conn.execute(
            """select source_memory_id, request_id from memory_change_request
                       where source_memory_id = any(%s) and status = 'pending'""",
            (mids,),
        ).fetchall():
            pending_map[r["source_memory_id"]] = r["request_id"]

    enriched = [
        _enrich_memory_row(
            conn,
            m,
            viewer,
            distinct_sessions_map=sess_map,
            evidence_count_map=ev_map,
            pending_req_map=pending_map,
        )
        for m in items
    ]
    return {
        "memories": enriched,
        "autonomous_memory_enabled": is_feature_enabled(conn, "memory", viewer),
    }


def _collect_governed_memories(
    viewer: str, scope: str | None, status: str | None, space_id: str | None, cap, conn, mine, v_divs
) -> list[dict[str, Any]]:
    memberships = {
        r["space_id"]: (r["kind"], int(r["joined_epoch"]), r["name"])
        for r in conn.execute(
            """select sm.space_id, sm.joined_epoch, s.kind, s.name
                       from space_member sm join space s on s.space_id = sm.space_id
                       where sm.principal_id = %s""",
            (viewer,),
        ).fetchall()
    }

    allowed_statuses = [status] if status else ["active", "candidate"]
    non_standard_status = any(st not in ("active", "candidate") for st in allowed_statuses)
    items: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    def _fetch(sql: str, params: tuple[Any, ...], eff_scope_override: str | None = None) -> None:
        rows = conn.execute(sql, params).fetchall()
        for r in rows:
            rd = dict(r)
            if rd["memory_id"] in seen_ids:
                continue
            if not label_set_readable(rd.get("label_ids") or [], mine):
                continue
            if (
                non_standard_status
                and rd["status"] not in ("active", "candidate")
                and not _can_edit_memory(conn, rd, viewer)
            ):
                continue
            rd["effective_scope"] = eff_scope_override or rd["scope"]
            if rd.get("space_id") and rd["space_id"] in memberships:
                rd["space_name"] = memberships[rd["space_id"]][2]
            items.append(rd)
            seen_ids.add(rd["memory_id"])

    want_scope = scope.strip().lower() if scope else None

    _collect_by_scope(
        viewer,
        space_id,
        cap,
        conn,
        mine,
        v_divs,
        memberships,
        allowed_statuses,
        non_standard_status,
        items,
        seen_ids,
        want_scope,
        _fetch,
    )

    if want_scope in (None, "shared"):
        _collect_shared_with_viewer(viewer, cap, conn, mine, items, seen_ids)
    return items


def _list_governed_memories(
    viewer: str,
    scope: str | None,
    status: str | None,
    space_id: str | None,
    q: str | None,
    limit: int,
    db: Database,
) -> dict[str, Any]:
    cap = max(1, min(limit, 300))
    q_vec, q_model_id = (
        embed_query_outside_tx(db, q.strip(), allow_external_egress=False)
        if (q and q.strip())
        else (None, None)
    )
    with db.tx() as conn:
        person = require_active_principal(conn, viewer)
        _require_memory_enabled(conn, viewer, space_id=space_id)
        expire_wall_crossings(conn, principal_id=viewer)
        mine = set(viewer_permitted(conn, viewer))
        v_divs = member_divisions(conn, viewer, person=person)
        managed_divs = permission_scopes(conn, viewer, "memory.manage")
        cand_managed = (
            {r["division_id"] for r in conn.execute("select division_id from division").fetchall()}
            if "*" in managed_divs
            else set(managed_divs)
        )
        for did in cand_managed:
            if did not in v_divs and _division_barrier_ok(conn, viewer, did, person):
                v_divs.add(did)

        items = _collect_governed_memories(viewer, scope, status, space_id, cap, conn, mine, v_divs)

        if q and q.strip():
            ranked = rank_memories_hybrid(
                conn,
                items,
                q.strip(),
                query_embedding=q_vec,
                embedding_model_id=q_model_id,
                limit=cap,
                min_score=0.0,
                strict_recall=False,
            )
            items = ranked
        else:
            items.sort(key=lambda m: m.get("updated_at") or m.get("created_at"), reverse=True)
            items = items[:cap]

        return _governed_memories_answer(viewer, conn, items)


def add_browsing_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/memories")
    def list_governed_memories(
        viewer: str,
        scope: str | None = None,
        status: str | None = None,
        space_id: str | None = None,
        q: str | None = None,
        limit: int = 120,
        _=EdgeOrCoreCaller,
    ) -> dict[str, Any]:
        """List all memories visible to ``viewer`` across personal, shared, session, space, and division scopes."""
        return _list_governed_memories(viewer, scope, status, space_id, q, limit, db)
