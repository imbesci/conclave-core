from __future__ import annotations

from conclave_db import Database
from conclave_policy import authorize_join, barrier_conflicts, groups_of, meets_admission
from fastapi import APIRouter

from session_svc.files.room_files import AgentsOrCoreCaller, log_reads
from session_svc.governance.compliance.wall_crossings import has_active_wall_crossing
from session_svc.platform_tools.reading.schemas import ListGroupsIn
from session_svc.platform_tools.task_access import PRIVATE_SCOPE, SHARED_SCOPE, acting_for_task


def add_groups_routes(router: APIRouter, db: Database) -> None:
    def _member_groups_clean(conn, principal_id: str) -> set[str]:
        return {g for g in groups_of(conn, principal_id) if not g.startswith("user:")}

    def _member_accessible_divisions(conn, principal_id: str) -> set[str]:
        """Divisions this active principal belongs to (membership or barrier-valid division admission; no admin overrides)."""
        person = conn.execute("select * from principal where principal_id = %s", (principal_id,)).fetchone()
        if not person or not person.get("active", True):
            return set()
        divs: set[str] = {
            r["division_id"]
            for r in conn.execute(
                """select distinct s.division_id
                   from space_member sm join space s on s.space_id = sm.space_id
                   where sm.principal_id = %s and s.division_id is not null""",
                (principal_id,),
            ).fetchall()
        }
        g = groups_of(conn, principal_id)
        from conclave_policy import barriers_of, space_member_barriers

        person_b = {**dict(person), "barriers": barriers_of(conn, principal_id)}
        conflicts = barrier_conflicts(conn)
        for sp in conn.execute(
            "select * from space where kind = 'division' and division_id is not null"
        ).fetchall():
            if sp["division_id"] in divs:
                continue
            if not meets_admission(g, sp["admission"] or []):
                continue
            barriers = space_member_barriers(conn, sp["space_id"])
            crossed = has_active_wall_crossing(conn, principal_id, sp["space_id"])
            if authorize_join(
                person_b, sp, barriers, True, has_wall_crossing=crossed, conflict_pairs=conflicts
            ).allowed:
                divs.add(sp["division_id"])
        return divs

    @router.post("/v1/tasks/{task_id}/conclave/list-groups")
    def list_groups_for_task(task_id: str, body: ListGroupsIn, _=AgentsOrCoreCaller) -> dict:
        """List ACG group_ids and division_ids safe to reference in this room (strictly intersected in shared rooms)."""
        with db.tx() as conn:
            task, acting = acting_for_task(conn, task_id, "conclave.list_groups")
            space = conn.execute("select * from space where space_id = %s", (task["space_id"],)).fetchone()
            viewer = acting.reach.principal_id
            linked_teams = bool(
                conn.execute(
                    "select 1 from channel_binding where space_id = %s and provider = 'teams' and enabled and deleted_at is null limit 1",
                    (space["space_id"],),
                ).fetchone()
            )
            if acting.alone and not linked_teams:
                allowed_groups = _member_groups_clean(conn, viewer)
                allowed_divs = _member_accessible_divisions(conn, viewer)
            elif space["kind"] == "division" or linked_teams:
                declared: set[str] = {
                    g
                    for clause in (space.get("admission") or [])
                    for g in (clause or [])
                    if not g.startswith("user:")
                }
                div_id = space.get("division_id")
                if div_id:
                    drow = conn.execute(
                        "select group_ids from division where division_id = %s", (div_id,)
                    ).fetchone()
                    if drow:
                        declared.update(g for g in (drow["group_ids"] or []) if not g.startswith("user:"))
                allowed_groups = _member_groups_clean(conn, viewer) & declared
                allowed_divs = {div_id} if div_id else set()
            else:
                mems = [
                    r["principal_id"]
                    for r in conn.execute(
                        """select m.principal_id from space_member m join principal p using (principal_id)
                           where m.space_id = %s and p.active and not p.is_service""",
                        (space["space_id"],),
                    ).fetchall()
                ]
                if mems:
                    allowed_groups = set.intersection(*(_member_groups_clean(conn, m) for m in mems))
                    allowed_divs = set.intersection(*(_member_accessible_divisions(conn, m) for m in mems))
                else:
                    allowed_groups, allowed_divs = set(), set()

            q = body.query.strip().casefold()
            g_rows = (
                conn.execute(
                    "select group_id, display_name from acg_group where group_id = any(%s) order by display_name, group_id",
                    (sorted(allowed_groups),),
                ).fetchall()
                if allowed_groups
                else []
            )
            groups = [
                {"group_id": r["group_id"], "display_name": r["display_name"]}
                for r in g_rows
                if not q or q in r["group_id"].casefold() or q in r["display_name"].casefold()
            ][: body.limit]

            d_rows = (
                conn.execute(
                    "select division_id, display_name, group_ids from division where division_id = any(%s) order by display_name, division_id",
                    (sorted(allowed_divs),),
                ).fetchall()
                if allowed_divs
                else []
            )
            divisions = [
                {
                    "division_id": r["division_id"],
                    "display_name": r["display_name"],
                    "group_ids": [g for g in (r["group_ids"] or []) if g in allowed_groups],
                }
                for r in d_rows
                if not q or q in r["division_id"].casefold() or q in r["display_name"].casefold()
            ][: body.limit]

            if groups or divisions:
                summary_txt = ", ".join(
                    [*(g["group_id"] for g in groups), *(d["division_id"] for d in divisions)]
                )
                log_reads(
                    conn,
                    task,
                    "conclave",
                    [
                        (
                            f"groups:{space['space_id']}",
                            [],
                            {
                                "kind": "passage",
                                "title": "Groups and divisions",
                                "text": summary_txt[:4000],
                                "from_space": space["space_id"],
                            },
                        )
                    ],
                )

            return {
                "groups": groups,
                "divisions": divisions,
                "count": len(groups),
                "division_count": len(divisions),
                "scope": PRIVATE_SCOPE if (acting.alone and not linked_teams) else SHARED_SCOPE,
            }
