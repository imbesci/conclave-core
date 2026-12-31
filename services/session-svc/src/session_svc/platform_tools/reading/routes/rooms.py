from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter

from session_svc.files.room_files import AgentsOrCoreCaller
from session_svc.platform_tools.reading.schemas import ListPeopleIn, ListRoomsIn
from session_svc.platform_tools.task_access import PRIVATE_SCOPE, SHARED_SCOPE, acting_for_task
from session_svc.search.sources.rooms_and_people import people_called


def add_rooms_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/tasks/{task_id}/conclave/list-rooms")
    def list_rooms_for_task(task_id: str, body: ListRoomsIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            _task, acting = acting_for_task(conn, task_id, "conclave.list_rooms")
            q = body.query.strip().lower()
            rooms = []
            for r in acting.reach.rooms.values():
                if not body.include_archived and r.archived:
                    continue
                if body.kind != "all" and r.kind != body.kind:
                    continue
                if q and q not in r.name.lower() and q not in r.space_id.lower():
                    continue
                rooms.append(
                    {
                        "space_id": r.space_id,
                        "name": r.name,
                        "kind": r.kind,
                        "archived": r.archived,
                        "link": f"/spaces/{r.space_id}",
                    }
                )
            rooms.sort(key=lambda x: (x["kind"] != "personal", x["name"].lower()))
            return {
                "rooms": rooms[: body.limit],
                "total": len(rooms),
                "scope": PRIVATE_SCOPE if acting.alone else SHARED_SCOPE,
            }

    @router.post("/v1/tasks/{task_id}/conclave/list-people")
    def list_people_for_task(task_id: str, body: ListPeopleIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, acting = acting_for_task(conn, task_id, "conclave.list_people")
            here_ids = {
                r["principal_id"]
                for r in conn.execute(
                    """select m.principal_id from space_member m join principal p using (principal_id)
                       where m.space_id = %s and p.active and not p.is_service""",
                    (task["space_id"],),
                ).fetchall()
            }
            if body.in_this_room:
                rows = conn.execute(
                    """select principal_id, display_name from principal
                       where principal_id = any(%s) order by display_name, principal_id""",
                    (sorted(here_ids),),
                ).fetchall()
                q = body.query.strip().lower()
                if q:
                    rows = [
                        r for r in rows if q in r["display_name"].lower() or q in r["principal_id"].lower()
                    ]
                people = [
                    {
                        "principal_id": r["principal_id"],
                        "display_name": r["display_name"],
                        "in_this_room": True,
                    }
                    for r in rows[: body.limit]
                ]
            else:
                found = people_called(conn, acting.reach, body.query, limit=body.limit)
                people = [
                    {
                        "principal_id": r["principal_id"],
                        "display_name": r["display_name"],
                        "in_this_room": r["principal_id"] in here_ids,
                    }
                    for r in found
                ]
            return {
                "people": people,
                "count": len(people),
                "scope": PRIVATE_SCOPE if acting.alone else SHARED_SCOPE,
            }
