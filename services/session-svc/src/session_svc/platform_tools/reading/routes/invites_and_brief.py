from __future__ import annotations

from conclave_db import Database
from conclave_policy import authorize_join, barrier_conflicts, groups_of, meets_admission
from fastapi import APIRouter, HTTPException

from session_svc.files.room_files import AgentsOrCoreCaller, log_reads
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings, has_active_wall_crossing
from session_svc.notifications.morning_brief.building import brief_lines
from session_svc.notifications.morning_brief.sections import MAX_LINES
from session_svc.platform_tools.reading.common import ALL_BRIEF_SECTIONS, _require_task_tool
from session_svc.platform_tools.reading.schemas import CheckInviteToolIn
from session_svc.platform_tools.task_access import NOT_PRIVATE, acting_for_task, check_person, is_alone
from session_svc.spaces.membership.admission import check_cross_division_room_allowed
from session_svc.spaces.membership.lookups import _space_barriers


def add_invites_and_brief_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/tasks/{task_id}/conclave/check-invite")
    def check_invite_for_task(task_id: str, body: CheckInviteToolIn, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, space, _min_ep, _permitted = _require_task_tool(conn, task_id, "conclave.check_invite")
            who = check_person(conn, task, space, "conclave.check_invite")
            cand_row = conn.execute(
                "select * from principal where principal_id = %s", (body.candidate.strip(),)
            ).fetchone()
            if not cand_row or not cand_row.get("active", True) or cand_row.get("is_service"):
                raise HTTPException(404, f"unknown active colleague {body.candidate!r}")
            target_space = space
            if body.room.strip():
                from session_svc.platform_tools.making.audience import _target
                from session_svc.platform_tools.making.proposals import Ask

                ask = Ask("conclave.check_invite", task, space, who, body, [], is_alone(conn, space))
                target_space = _target(conn, ask, body.room.strip())
                if target_space["space_id"] != space["space_id"] and not is_alone(conn, space):
                    raise HTTPException(403, NOT_PRIVATE)
            expire_wall_crossings(
                conn, space_id=target_space["space_id"], principal_id=cand_row["principal_id"]
            )
            current_mems = [
                r["principal_id"]
                for r in conn.execute(
                    "select principal_id from space_member where space_id = %s", (target_space["space_id"],)
                ).fetchall()
            ]
            barriers = _space_barriers(conn, target_space["space_id"])
            crossed = has_active_wall_crossing(conn, cand_row["principal_id"], target_space["space_id"])
            admission = target_space.get("admission") or []
            qualifies = (not admission) or meets_admission(
                groups_of(conn, cand_row["principal_id"]), admission
            )
            decision = authorize_join(
                cand_row,
                target_space,
                barriers,
                qualifies,
                has_wall_crossing=crossed,
                conflict_pairs=barrier_conflicts(conn),
            )
            allowed, reason = decision.allowed, decision.reason
            if allowed and target_space["kind"] == "private":
                cross_ok, cross_reason = check_cross_division_room_allowed(
                    conn, [*current_mems, cand_row["principal_id"]], space_id=target_space["space_id"]
                )
                if not cross_ok:
                    allowed, reason = False, cross_reason
            return {
                "candidate": cand_row["principal_id"],
                "display_name": cand_row["display_name"],
                "space_id": target_space["space_id"],
                "room": target_space["name"],
                "allowed": allowed,
                "reason": reason,
                "wall_crossed": crossed,
                "already_member": cand_row["principal_id"] in current_mems,
            }

    @router.post("/v1/tasks/{task_id}/conclave/morning-brief")
    def morning_brief_for_task(task_id: str, _=AgentsOrCoreCaller) -> dict:
        with db.tx() as conn:
            task, acting = acting_for_task(conn, task_id, "conclave.morning_brief")
            if not acting.alone:
                raise HTTPException(403, NOT_PRIVATE)
            since, found, failed = brief_lines(conn, acting.reach.principal_id, only=ALL_BRIEF_SECTIONS)
            sections, labels = [], set()
            for key, title, lines in found:
                items = []
                for x in lines[:MAX_LINES]:
                    open_text = x.labels is not None and x.labels <= acting.reach.labels
                    if open_text:
                        labels |= x.labels
                    items.append(
                        {"text": x.text if open_text else x.safe or x.text, "link": x.link, "at": x.at}
                    )
                sections.append({"key": key, "title": title, "total": len(lines), "items": items})
            text = (
                "\n".join(f"{s['title']}: {i['text']}" for s in sections for i in s["items"])
                or "Nothing pending."
            )
            log_reads(
                conn,
                task,
                "conclave",
                [
                    (
                        "morning_brief",
                        sorted(labels),
                        {"kind": "passage", "title": "Morning brief", "text": text[:4000]},
                    )
                ],
            )
            return {"sections": sections, "since": since, "incomplete": failed, "label_ids": sorted(labels)}
