from __future__ import annotations

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import can
from session_svc.access.viewer_access.rooms import room_scope
from session_svc.files.uploads.room_files import _room_file_min_epoch
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings
from session_svc.live.hub.live_hub import hub
from session_svc.memory.route_helpers import _require_memory_enabled
from session_svc.messages.history.pins.creating import create_pin
from session_svc.messages.history.taint import MemoryIn, _MemoryWriteCaller
from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership.lookups import _space


def add_pinned_memories_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/spaces/{space_id}/memories")
    def create_memory(space_id: str, body: MemoryIn, _=_MemoryWriteCaller) -> dict:
        with db.tx() as conn:
            return create_pin(conn, space_id, body)

    @router.get("/v1/spaces/{space_id}/memories")
    def list_memories(
        space_id: str,
        viewer: str | None = None,
        epoch: int | None = None,
        limit: int = 50,
        _=EdgeOrCoreCaller,
    ) -> list[dict]:
        """Return only space memories whose label set is readable by the epoch (and active viewer if provided)."""
        with db.tx() as conn:
            if viewer:
                space, min_epoch, mine = room_scope(
                    conn, space_id, viewer, not_member_status=403, not_member_detail="not a member"
                )
                _require_memory_enabled(conn, viewer, space_id=space_id)
            else:
                expire_wall_crossings(conn, space_id=space_id)
                space = _space(conn, space_id, for_update=False)
                min_epoch = 0
                mine = None
            ep = epoch_info(conn, space_id, epoch if epoch is not None else space["current_epoch"])
            if not ep:
                raise HTTPException(404, "unknown epoch")
            permitted = set(ep["permitted_label_ids"])
            if mine is not None:
                permitted &= mine
            agent_min_epoch = _room_file_min_epoch(conn, space)
            rows = conn.execute(
                """
                select m.*, coalesce(p.display_name, m.created_by) as created_by_name
                from memory m
                left join principal p on p.principal_id = m.created_by
                where m.space_id = %s
                  and m.scope = 'space'
                  and m.status = 'active'
                  and m.epoch >= %s
                  and m.label_ids <@ %s::int[]
                order by m.created_at desc
                limit %s
                """,
                (space_id, min_epoch, sorted(permitted), max(1, min(limit, 200))),
            ).fetchall()
            return [
                {
                    **{k: v for k, v in dict(r).items() if k != "tsv"},
                    "agent_visible": (space["kind"] != "private" or int(r["epoch"]) >= agent_min_epoch),
                }
                for r in rows
                if label_set_readable(r["label_ids"], permitted)
            ]

    @router.delete("/v1/spaces/{space_id}/memories/{memory_id}")
    def delete_memory(space_id: str, memory_id: str, actor: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            space, min_epoch, mine = room_scope(
                conn, space_id, actor, not_member_status=404, not_member_detail="unknown memory"
            )
            _require_memory_enabled(conn, actor, space_id=space_id)
            row = conn.execute(
                "select * from memory where memory_id = %s and space_id = %s and scope = 'space' and status = 'active'",
                (memory_id, space_id),
            ).fetchone()
            if not row or row["epoch"] < min_epoch or not label_set_readable(row["label_ids"], mine):
                raise HTTPException(404, "unknown memory")
            if space["kind"] == "division":
                div_id = space.get("division_id")
                can_unpin = row["created_by"] == actor or can(conn, actor, "content.moderate", div_id)
                if not can_unpin:
                    raise HTTPException(403, "only the author or a division admin can unpin this item")
            elif space["kind"] == "private" and row["created_by"] != actor:
                raise HTTPException(403, "only the author of this pin can unpin it in a private room")
            conn.execute("select set_config('conclave.actor', %s, true)", (actor,))
            conn.execute("delete from memory where memory_id = %s", (memory_id,))
            hub.publish_space_event(
                space_id,
                "memory",
                epoch=int(row["epoch"]),
                vis_epoch=int(row["epoch"]),
                vis_labels=list(row["label_ids"] or []),
                conn=conn,
            )
        return {"deleted": True, "memory_id": memory_id}
