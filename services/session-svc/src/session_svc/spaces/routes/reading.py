from __future__ import annotations

from typing import Any

from conclave_contracts import EpochInfo
from conclave_db import Database
from conclave_policy import authorize_join, barrier_conflicts, groups_of, meets_admission, viewer_permitted
from conclave_service import EdgeOrCoreCaller, ServiceCaller
from fastapi import APIRouter, HTTPException

from session_svc.access.viewer_access.rooms import require_active_principal, room_scope
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings
from session_svc.governance.content_guard.checking import check_text_dlp_global
from session_svc.spaces.epochs import epoch_info, members
from session_svc.spaces.membership.lookups import _advisory_lock_key, _space
from session_svc.spaces.room_closing import closing_state
from session_svc.spaces.schemas import SpaceUpdateIn


def _load_visible_spaces(principal_id: str, include_archived: bool, conn):
    person = require_active_principal(conn, principal_id)
    expire_wall_crossings(conn, principal_id=principal_id)
    readable = sorted(viewer_permitted(conn, principal_id))
    mine_rows = conn.execute(
        """
                select s.space_id, s.kind, s.name, s.current_epoch, s.division_id, s.archived_at, s.closed_by is not null as closed, s.created_at,
                       true as member,
                       (select count(*)::int from task t
                        where t.space_id = s.space_id and t.status = 'running' and t.parent_task_id is null and t.purpose = 'chat'
                          and (s.kind <> 'private' or t.epoch >= m.joined_epoch)
                          and (t.thread_root_id is null or exists (
                            select 1 from message r
                            where r.message_id = t.thread_root_id and r.space_id = s.space_id and r.thread_root_id is null
                              and (s.kind <> 'private' or r.epoch >= m.joined_epoch)
                              and r.label_ids <@ %(labels)s::int[]
                          ))) as active_tasks,
                       (select count(*)::int from approval a join task t using (task_id)
                        where t.space_id = s.space_id and a.status = 'pending' and t.status = 'running'
                          and (s.kind <> 'private' or t.epoch >= m.joined_epoch)
                          and (t.thread_root_id is null or exists (
                            select 1 from message r
                            where r.message_id = t.thread_root_id and r.space_id = s.space_id and r.thread_root_id is null
                              and (s.kind <> 'private' or r.epoch >= m.joined_epoch)
                              and r.label_ids <@ %(labels)s::int[]
                          ))) as pending_approvals,
                       (select count(*)::int from agent_question q
                        where q.space_id = s.space_id and q.status = 'pending'
                          and (s.kind <> 'private' or q.epoch >= m.joined_epoch)
                          and (q.thread_root_id is null or exists (
                            select 1 from message r
                            where r.message_id = q.thread_root_id and r.space_id = s.space_id and r.thread_root_id is null
                              and (s.kind <> 'private' or r.epoch >= m.joined_epoch)
                              and r.label_ids <@ %(labels)s::int[]
                          ))) as open_questions,
                       greatest(
                         s.created_at,
                         coalesce(msg_stats.last_msg_at, s.created_at),
                         coalesce((select max(t.created_at) from task t
                                   where t.space_id = s.space_id and t.purpose <> 'widget'
                                     and (s.kind <> 'private' or t.epoch >= m.joined_epoch)
                                     and (t.thread_root_id is null or exists (
                                       select 1 from message r
                                       where r.message_id = t.thread_root_id and r.space_id = s.space_id and r.thread_root_id is null
                                         and (s.kind <> 'private' or r.epoch >= m.joined_epoch)
                                         and r.label_ids <@ %(labels)s::int[]
                                     ))), s.created_at)
                       ) as last_activity_at,
                       msg_stats.last_agent_at
                from space s
                join space_member m using (space_id)
                left join lateral (
                  select max(msg.created_at) as last_msg_at,
                         max(msg.created_at) filter (where msg.kind = 'agent') as last_agent_at
                  from message msg
                  where msg.space_id = s.space_id
                    and (s.kind <> 'private' or msg.epoch >= m.joined_epoch)
                    and msg.label_ids <@ %(labels)s::int[]
                    and (msg.thread_root_id is null or exists (
                      select 1 from message r
                      where r.message_id = msg.thread_root_id and r.space_id = s.space_id and r.thread_root_id is null
                        and (s.kind <> 'private' or r.epoch >= m.joined_epoch)
                        and r.label_ids <@ %(labels)s::int[]
                    ))
                ) msg_stats on true
                where m.principal_id = %(pid)s and (%(include_archived)s or s.archived_at is null)
                order by s.kind, last_activity_at desc, s.name
                """,
        {"pid": principal_id, "include_archived": include_archived, "labels": readable},
    ).fetchall()
    mine = []
    for r in mine_rows:
        item = dict(r)
        active = int(item.get("active_tasks") or 0)
        pending = int(item.get("pending_approvals") or 0) + int(item["open_questions"])
        item["activity_state"] = "needs_input" if pending > 0 else ("working" if active > 0 else "idle")
        mine.append(item)
    groups = groups_of(conn, principal_id)
    candidates = conn.execute(
        """
                select * from space s where kind = 'division' and archived_at is null
                and not exists (select 1 from space_member m where m.space_id = s.space_id and m.principal_id = %s)
                order by s.name
                """,
        (principal_id,),
    ).fetchall()
    qualifying = [r for r in candidates if meets_admission(groups, r["admission"])]
    return person, mine, qualifying


def add_reading_routes(router: APIRouter, db: Database) -> None:
    @router.patch("/v1/spaces/{space_id}")
    def update_space(space_id: str, body: SpaceUpdateIn, _=EdgeOrCoreCaller) -> dict:
        """Rename or archive/unarchive an owner's personal session (strictly sole-owner; zero admin override)."""
        with db.tx() as conn:
            room_scope(conn, space_id, body.actor)
            space = _space(conn, space_id, for_update=True)
            if space["kind"] != "personal":
                raise HTTPException(400, "only personal sessions can be renamed or archived here")
            if space["created_by"] != body.actor:
                raise HTTPException(404, "unknown space")
            new_name = space["name"]
            new_custom = bool(space.get("title_customized"))
            new_source = space.get("title_source") or ("user" if new_custom else "default")
            if body.name is not None:
                cleaned = body.name.strip()[:120]
                if not cleaned:
                    raise HTTPException(400, "session name cannot be empty")
                check_text_dlp_global(conn, actor=body.actor, texts=[cleaned], allowed_space=space)
                new_name = cleaned
                new_custom = True
                new_source = "user"
            new_archived = space.get("archived_at")
            if body.archived is True and new_archived is None:
                conn.execute(
                    "select pg_advisory_xact_lock(%s)",
                    (_advisory_lock_key(f"personal_archive:{body.actor}"),),
                )
                others = conn.execute(
                    """
                    select count(*)::int as cnt
                    from space s join space_member m using (space_id)
                    where m.principal_id = %s and s.kind = 'personal'
                      and s.archived_at is null and s.space_id <> %s
                    """,
                    (body.actor, space_id),
                ).fetchone()["cnt"]
                if others < 1:
                    raise HTTPException(400, "cannot archive your only active personal session")
                cancelled = conn.execute(
                    """update task set status = 'cancelled', ended_at = now()
                       where space_id = %s and status = 'running' returning task_id""",
                    (space_id,),
                ).fetchall()
                if cancelled:
                    conn.execute(
                        "update approval set status = 'cancelled', decided_at = now() where task_id = any(%s) and status = 'pending'",
                        ([r["task_id"] for r in cancelled],),
                    )
                if not new_custom and new_source == "pending":
                    new_source = "default"
                conn.execute(
                    "update space set name = %s, title_customized = %s, title_source = %s, archived_at = now() where space_id = %s",
                    (new_name, new_custom, new_source, space_id),
                )
            elif body.archived is False:
                conn.execute(
                    "update space set name = %s, title_customized = %s, title_source = %s, archived_at = null where space_id = %s",
                    (new_name, new_custom, new_source, space_id),
                )
            else:
                conn.execute(
                    "update space set name = %s, title_customized = %s, title_source = %s where space_id = %s",
                    (new_name, new_custom, new_source, space_id),
                )
            updated = conn.execute("select * from space where space_id = %s", (space_id,)).fetchone()
            if updated["name"] != space["name"]:
                from session_svc.live.hub.live_hub import hub

                hub.publish_space_event(space_id, "renamed", epoch=int(updated["current_epoch"]), conn=conn)
        return {
            "space_id": updated["space_id"],
            "kind": updated["kind"],
            "name": updated["name"],
            "archived_at": updated.get("archived_at"),
            "current_epoch": updated["current_epoch"],
        }

    @router.get("/v1/spaces")
    def list_spaces(principal_id: str, include_archived: bool = False, _=EdgeOrCoreCaller) -> list[dict]:
        """The directory: spaces you're in (with live working/idle activity status), plus joinable division spaces."""
        with db.tx() as conn:
            person, mine, qualifying = _load_visible_spaces(principal_id, include_archived, conn)
            joinable = []
            if qualifying:
                from conclave_policy import barriers_of

                cand_ids = [r["space_id"] for r in qualifying]
                person_with_barriers = {**dict(person), "barriers": barriers_of(conn, principal_id)}
                conflicts = barrier_conflicts(conn)
                barriers_by_space: dict[str, list[str]] = {sid: [] for sid in cand_ids}
                for br in conn.execute(
                    """
                    select distinct space_id, b from (
                      select m.space_id, lower(btrim(pb.barrier)) as b
                      from space_member m join principal_barrier pb using (principal_id)
                      where m.space_id = any(%s) and btrim(pb.barrier) <> ''
                      union
                      select m.space_id, lower(btrim(p.barrier)) as b
                      from space_member m join principal p using (principal_id)
                      where m.space_id = any(%s) and p.barrier is not null and btrim(p.barrier) <> ''
                    ) x
                    order by space_id, b
                    """,
                    (cand_ids, cand_ids),
                ).fetchall():
                    if br["b"]:
                        barriers_by_space[br["space_id"]].append(str(br["b"]))
                crossed_spaces = {
                    wr["space_id"]
                    for wr in conn.execute(
                        """select distinct space_id from wall_crossing
                           where principal_id = %s and space_id = any(%s)
                             and status = 'approved' and expires_at > now()""",
                        (principal_id, cand_ids),
                    ).fetchall()
                }
                for r in qualifying:
                    barriers = barriers_by_space.get(r["space_id"], [])
                    crossed = r["space_id"] in crossed_spaces
                    if not authorize_join(
                        person_with_barriers,
                        r,
                        barriers,
                        True,
                        has_wall_crossing=crossed,
                        conflict_pairs=conflicts,
                    ).allowed:
                        continue
                    joinable.append(
                        {
                            "space_id": r["space_id"],
                            "kind": r["kind"],
                            "name": r["name"],
                            "current_epoch": r["current_epoch"],
                            "division_id": r.get("division_id"),
                            "member": False,
                            "active_tasks": 0,
                            "pending_approvals": 0,
                            "activity_state": "idle",
                        }
                    )
        return [*mine, *joinable]

    @router.get("/v1/spaces/{space_id}")
    def get_space(space_id: str, viewer: str | None = None, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            if viewer is not None:
                space, _min_epoch, _mine = room_scope(
                    conn, space_id, viewer, with_labels=False, expire_all_in_space=True
                )
            else:
                expire_wall_crossings(conn, space_id=space_id)
                space = _space(conn, space_id, for_update=False)
            return {
                "space_id": space_id,
                "kind": space["kind"],
                "name": space["name"],
                "current_epoch": space["current_epoch"],
                "division_id": space.get("division_id"),
                "label_mode": space.get("label_mode"),
                "admission": space.get("admission", []),
                "members": members(conn, space_id),
                "archived_at": space.get("archived_at"),
                **closing_state(conn, space, viewer),
            }

    @router.get("/v1/spaces/{space_id}/epochs/{epoch}", response_model=EpochInfo)
    def get_epoch(space_id: str, epoch: int, _=ServiceCaller) -> Any:
        with db.tx() as conn:
            expire_wall_crossings(conn, space_id=space_id)
            info = epoch_info(conn, space_id, epoch)
        if not info:
            raise HTTPException(404, "unknown epoch")
        return info
