from __future__ import annotations

from conclave_db import Database
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.grids.agent_tools import build_grid_tools_router
from session_svc.grids.contents import _changed, _no_nul, make_grid
from session_svc.grids.export import build_grid_export_router, grid_export_save_reason
from session_svc.grids.question_sets_router import build_question_sets_router
from session_svc.grids.reading import (
    MAX_COLUMNS,
    MAX_ROWS,
    VISIBLE_ROWS,
    Reader,
    change_cursor,
    columns_of,
    open_grid,
    progress,
    public_column,
    read_rows,
)
from session_svc.grids.runs.ending import stop
from session_svc.grids.runs.planning import AGENTS_LOCKED_OUT, agents_can_work
from session_svc.grids.schemas import MAX_GRIDS_LISTED, GridIn, GridPatch
from session_svc.live.hub.live_hub import hub
from session_svc.spaces.membership.acting_for import made_for_whom


def _list_grids(viewer: str, space_id: str | None, limit: int, db: Database) -> list[dict]:
    limit = max(1, min(limit, MAX_GRIDS_LISTED))
    with db.tx() as conn:
        from session_svc.access.viewer_access.rooms import require_active_principal
        from session_svc.governance.compliance.wall_crossings import expire_wall_crossings

        require_active_principal(conn, viewer)
        expire_wall_crossings(conn, principal_id=viewer)
        mine = sorted(viewer_permitted(conn, viewer))
        rows = conn.execute(
            """select g.*, s.name as space_name, s.kind as space_kind, coalesce(p.display_name, g.created_by) as created_by_name,
                          case when s.kind = 'private' then m.joined_epoch else 0 end as floor
                   from grid g join space s using (space_id)
                   join space_member m on m.space_id = g.space_id and m.principal_id = %(me)s
                   left join principal p on p.principal_id = g.created_by
                   where case when %(space)s::text is null then s.archived_at is null else g.space_id = %(space)s end
                     and (s.kind <> 'private' or g.epoch >= m.joined_epoch) and g.label_ids <@ %(labels)s::int[]
                   order by g.updated_at desc limit %(limit)s""",
            {"me": viewer, "space": space_id, "labels": mine, "limit": limit},
        ).fetchall()
        return [
            {
                **{
                    k: g[k]
                    for k in (
                        "grid_id",
                        "title",
                        "space_id",
                        "space_name",
                        "space_kind",
                        "created_by",
                        "created_by_name",
                        "created_at",
                        "updated_at",
                    )
                },
                **progress(conn, g["grid_id"], Reader(g["floor"], mine, viewer)),
            }
            for g in rows
        ]


def _create_grid(space_id: str, body: GridIn, db: Database) -> dict:
    _no_nul(body.title, *body.artifact_ids)
    with db.tx() as conn:
        return make_grid(
            conn,
            space_id,
            body.created_by,
            body.title,
            body.questions,
            artifact_ids=body.artifact_ids,
            set_ids=body.from_set_ids,
        )


def _get_grid(grid_id: str, viewer: str, db: Database) -> dict:
    with db.tx() as conn:
        grid, space, reader = open_grid(conn, grid_id, viewer)
        working = agents_can_work(conn, grid, space)
        archived = space.get("archived_at") is not None
        cols = columns_of(conn, grid_id, reader)
        export_save_reason = grid_export_save_reason(conn, grid, space, reader, columns=cols)
        return {
            **{
                k: grid[k] for k in ("grid_id", "space_id", "title", "created_by", "created_at", "updated_at")
            },
            "space_name": space["name"],
            "space_kind": space["kind"],
            "columns": [public_column(c) for c in cols],
            "progress": progress(conn, grid_id, reader),
            "archived": archived,
            "can_delete": grid["created_by"] == viewer and not archived,
            "can_edit": not archived,
            "can_ask": working and not archived,
            "can_save_export": not export_save_reason,
            "export_save_reason": export_save_reason,
            "notice": "" if working else AGENTS_LOCKED_OUT,
            "agent_made_for": made_for_whom(conn, "grid", [grid_id]).get(grid_id),
            "limits": {"files": MAX_ROWS, "questions": MAX_COLUMNS},
        }


def _rename_grid(grid_id: str, body: GridPatch, db: Database) -> dict:
    from session_svc.governance.content_guard.checking import classify_and_check_room_content

    _no_nul(body.title)
    with db.tx() as conn:
        grid, space_row, _reader = open_grid(conn, grid_id, body.actor, lock=True)
        next_labels = classify_and_check_room_content(
            conn,
            space=space_row,
            actor=body.actor,
            texts=[body.title],
            existing_label_ids=grid["label_ids"],
            epoch=int(grid["epoch"]),
            enforce_actor=True,
            enforce_epoch=True,
            enforce_epoch_on_existing=False,
        )
        conn.execute(
            """update grid set title = %s,
                          label_ids = (select coalesce(array_agg(distinct x order by x), '{}'::int[])
                                       from unnest(grid.label_ids || %s::int[]) as x)
                   where grid_id = %s""",
            (body.title.strip(), next_labels, grid_id),
        )
        _changed(conn, grid)
        return {"grid_id": grid_id, "title": body.title.strip()}


def _delete_grid(grid_id: str, actor: str, db: Database) -> dict:
    with db.tx() as conn:
        grid, _space_row, _reader = open_grid(conn, grid_id, actor, lock=True)
        if grid["created_by"] != actor:
            raise HTTPException(403, "Only the person who made this grid can delete it.")
        stop(conn, db, grid)
        conn.execute("delete from grid where grid_id = %s", (grid_id,))
        hub.publish_space_event(grid["space_id"], "grid", epoch=grid["epoch"], conn=conn)
        return {"deleted": True}


def _get_rows(grid_id: str, viewer: str, offset: int, limit: int, since: str | None, db: Database) -> dict:
    if since is not None and not (since.isdigit() and len(since) < 20):
        raise HTTPException(400, "bad cursor")
    with db.tx() as conn:
        _grid, _space_row, reader = open_grid(conn, grid_id, viewer)
        cursor = change_cursor(conn)
        if since is None:
            rows = read_rows(conn, grid_id, reader, offset=max(0, offset), limit=max(1, min(limit, 200)))
        else:
            rows = read_rows(conn, grid_id, reader, changed_since=since)
        keys = conn.execute(
            f"select md5(coalesce(string_agg(r.row_id, ',' order by r.position, r.row_id), '')) as h {VISIBLE_ROWS}",
            reader.args(grid_id),
        ).fetchone()["h"]
        shape = conn.execute(
            """select md5(coalesce(string_agg(column_id || updated_at::text || position, ',' order by position), '')) as h
                   from grid_column
                   where grid_id = %(grid)s and epoch between %(floor)s and %(ceiling)s and label_ids <@ %(labels)s::int[]""",
            reader.args(grid_id),
        ).fetchone()["h"]
        return {
            "cursor": cursor,
            "rows": rows,
            "progress": progress(conn, grid_id, reader),
            "rows_key": keys,
            "columns_key": shape,
        }


def add_managing_routes(router: APIRouter, db: Database) -> None:
    router.include_router(build_question_sets_router(db))

    router.include_router(build_grid_export_router(db))

    router.include_router(build_grid_tools_router(db))

    @router.get("/v1/grids")
    def list_grids(
        viewer: str, space_id: str | None = None, limit: int = MAX_GRIDS_LISTED, _=EdgeOrCoreCaller
    ) -> list[dict]:
        """The grids of one room, also when it is closed; or, without one, of every room still open."""
        return _list_grids(viewer, space_id, limit, db)

    @router.post("/v1/spaces/{space_id}/grids", status_code=201)
    def create_grid(space_id: str, body: GridIn, _=EdgeOrCoreCaller) -> dict:
        return _create_grid(space_id, body, db)

    @router.get("/v1/grids/{grid_id}")
    def get_grid(grid_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict:
        return _get_grid(grid_id, viewer, db)

    @router.patch("/v1/grids/{grid_id}")
    def rename_grid(grid_id: str, body: GridPatch, _=EdgeOrCoreCaller) -> dict:
        return _rename_grid(grid_id, body, db)

    @router.delete("/v1/grids/{grid_id}")
    def delete_grid(grid_id: str, actor: str, _=EdgeOrCoreCaller) -> dict:
        return _delete_grid(grid_id, actor, db)

    @router.get("/v1/grids/{grid_id}/rows")
    def get_rows(
        grid_id: str,
        viewer: str,
        offset: int = 0,
        limit: int = 100,
        since: str | None = None,
        _=EdgeOrCoreCaller,
    ) -> dict:
        """A page of rows, or with ``since`` the rows that changed after an earlier answer's ``cursor``."""
        return _get_rows(grid_id, viewer, offset, limit, since, db)
