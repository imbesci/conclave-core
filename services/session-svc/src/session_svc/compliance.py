"""Compliance workflows: time-bounded wall-crossings, controlled declassification releases, and data lineage DAG."""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import UTC, datetime, timedelta
from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import (
    authorize_join,
    canonical_barrier_pair,
    groups_of,
    may_stay,
    meets_admission,
    viewer_permitted,
)
from conclave_service import EdgeOrCoreCaller, ServiceCaller, new_id
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .epochs import epoch_info, members, start_new_epoch
from .jobs import periodic
from .live import hub
from .permissions import can, can_any, require_permission

log = logging.getLogger("conclave.compliance")


def _event(conn, space_id: str, epoch: int, text: str, **extra: Any) -> None:
    conn.execute(
        "insert into message (message_id, space_id, epoch, author, kind, body) values (%s, %s, %s, 'system', 'event', %s)",
        (new_id("msg"), space_id, epoch, json.dumps({"text": text, **extra})),
    )
    hub.publish_space_event(space_id, "message", epoch=epoch, conn=conn)


def has_active_wall_crossing(conn, principal_id: str, space_id: str) -> bool:
    """True when an approved, unexpired wall-crossing covers (principal_id, space_id)."""
    row = conn.execute(
        """
        select 1 from wall_crossing
        where principal_id = %s and space_id = %s and status = 'approved' and expires_at > now()
        limit 1
        """,
        (principal_id, space_id),
    ).fetchone()
    return row is not None


def _separate(conn, a: str, b: str) -> list[dict]:
    """Take one side of a new wall out of every space both sides are in. The side of whoever made the space stays, or
    the larger one when they have left. People with an approved wall-crossing stay. Returns the division spaces that
    changed; a private room's existence is nobody else's business, so its members are told in the room."""
    spaces = conn.execute(
        """select s.* from space s
           where s.kind <> 'personal' and (
             select count(distinct side) from (
               select lower(btrim(pb.barrier)) as side
               from space_member m join principal_barrier pb using (principal_id)
               where m.space_id = s.space_id and lower(btrim(pb.barrier)) in (%s, %s)
               union
               select lower(btrim(p.barrier)) as side
               from space_member m join principal p using (principal_id)
               where m.space_id = s.space_id and p.barrier is not null and lower(btrim(p.barrier)) in (%s, %s)
             ) u
           ) = 2
           order by s.space_id for update of s""",
        (a, b, a, b),
    ).fetchall()
    changed: list[dict] = []
    for space in spaces:
        rows = conn.execute(
            """select distinct m.principal_id, side from (
                 select m.principal_id, lower(btrim(pb.barrier)) as side
                 from space_member m join principal_barrier pb using (principal_id)
                 where m.space_id = %s and lower(btrim(pb.barrier)) in (%s, %s)
                 union
                 select m.principal_id, lower(btrim(p.barrier)) as side
                 from space_member m join principal p using (principal_id)
                 where m.space_id = %s and p.barrier is not null and lower(btrim(p.barrier)) in (%s, %s)
               ) m order by m.principal_id""",
            (space["space_id"], a, b, space["space_id"], a, b),
        ).fetchall()
        sides = {side: [r["principal_id"] for r in rows if r["side"] == side] for side in (a, b)}
        stays = next((side for side, who in sides.items() if space["created_by"] in who), None)
        stays = stays or max((a, b), key=lambda side: (len(sides[side]), side))
        gone = 0
        for pid in sides[b if stays == a else a]:
            if has_active_wall_crossing(conn, pid, space["space_id"]):
                continue
            got = _remove_wall_crossed_member(
                conn, space["space_id"], pid, "An ethical wall now applies here · some people were removed and agents restarted",
                kind_detail="ethical_wall",
            )  # fmt: skip
            gone += bool(got["removed"])
        if gone and space["kind"] == "division":
            changed.append({"space_id": space["space_id"], "name": space["name"], "removed": gone})
    return changed


@periodic("enforce_ethical_walls", seconds=300)
def enforce_ethical_walls(conn) -> int:
    """Enforce every declared ethical wall on existing rooms, including walls that existed before an upgrade."""
    rows = conn.execute(
        "select barrier_a, barrier_b from barrier_conflict order by barrier_a, barrier_b"
    ).fetchall()
    changed = 0
    for r in rows:
        changed += len(_separate(conn, r["barrier_a"], r["barrier_b"]))
    return changed


def _remove_wall_crossed_member(
    conn, space_id: str, principal_id: str, notice: str, *, kind_detail: str = "wall_crossing_ended"
) -> dict:
    space = conn.execute("select * from space where space_id = %s for update", (space_id,)).fetchone()
    if not space:
        return {"space_id": space_id, "removed": False}
    if may_stay(conn, principal_id, space):
        return {"space_id": space_id, "removed": False}  # they belong here without the crossing
    deleted = conn.execute(
        "delete from space_member where space_id = %s and principal_id = %s returning principal_id",
        (space_id, principal_id),
    ).fetchone()
    if deleted:
        from .bridge import disable_bindings_for_removed_member

        disable_bindings_for_removed_member(conn, space_id, principal_id)
    from .viewer_access import cancel_member_work_in_space

    cancel_member_work_in_space(conn, space_id, principal_id)
    if not deleted:
        return {"space_id": space_id, "removed": False}
    if space["kind"] == "division":
        hub.publish_space_event(space_id, "epoch", epoch=int(space["current_epoch"]), conn=conn)
        return {"space_id": space_id, "removed": True, "epoch": space["current_epoch"]}
    info = start_new_epoch(conn, space, "revocation")
    _event(conn, space_id, info["epoch"], notice, kind_detail=kind_detail)
    return {"space_id": space_id, "removed": True, "epoch": info["epoch"]}


def expire_wall_crossings(
    conn, *, space_id: str | None = None, principal_id: str | None = None
) -> list[dict]:
    """Expire overdue wall-crossings in deterministic space_id order, removing access & cancelling tasks."""
    clauses = ["status = 'approved'", "expires_at <= now()"]
    params: list[Any] = []
    if space_id:
        clauses.append("space_id = %s")
        params.append(space_id)
    if principal_id:
        clauses.append("principal_id = %s")
        params.append(principal_id)
    where = " and ".join(clauses)
    # Fast read-only probe against wall_crossing_active_idx / wall_crossing_expiry_idx so normal page loads
    # never acquire write locks or allocate a transaction XID when nothing is overdue.
    if not conn.execute(f"select 1 from wall_crossing where {where} limit 1", params).fetchone():
        return []
    overdue = conn.execute(
        f"update wall_crossing set status = 'expired', revoked_at = now() where {where} "
        "returning crossing_id, principal_id, space_id",
        params,
    ).fetchall()
    out: list[dict] = []
    for row in sorted(overdue, key=lambda r: (r["space_id"], r["principal_id"])):
        if has_active_wall_crossing(conn, row["principal_id"], row["space_id"]):
            out.append({"crossing_id": row["crossing_id"], "principal_id": row["principal_id"], "space_id": row["space_id"], "removed": False})
            continue
        effect = _remove_wall_crossed_member(
            conn,
            row["space_id"],
            row["principal_id"],
            "A wall-crossing window expired · running tasks stopped and agents restarted",
        )
        out.append({"crossing_id": row["crossing_id"], "principal_id": row["principal_id"], **effect})
    return out


@periodic("expire-wall-crossings", seconds=10)
def _expire_wall_crossings_job(conn) -> int:
    """Periodic backstop expiring overdue wall-crossings even when nobody opens the room."""
    return len(expire_wall_crossings(conn))


class WallCrossingIn(BaseModel):
    principal_id: str
    space_id: str
    requested_by: str
    purpose: str = Field(min_length=3, max_length=1000)
    duration_hours: int = Field(default=72, ge=1, le=720)


class WallCrossingDecision(BaseModel):
    approver: str
    allow: bool
    duration_hours: int | None = Field(default=None, ge=1, le=720)
    auto_join: bool = True


class RevokeIn(BaseModel):
    revoked_by: str


class BarrierConflictIn(BaseModel):
    actor: str
    barrier_a: str = Field(min_length=1, max_length=64)
    barrier_b: str = Field(min_length=1, max_length=64)
    description: str = Field(default="", max_length=500)


class ReleaseIn(BaseModel):
    source_message_id: str
    target_space_id: str
    requested_by: str
    redacted_text: str = Field(min_length=1, max_length=16000)
    justification: str = Field(min_length=3, max_length=2000)


class ReleaseDecision(BaseModel):
    approver: str
    allow: bool


def never_released_groups(conn, label_ids: list[int]) -> list[str]:
    """Groups behind these labels whose content may never be released wider (`allow_release` is off)."""
    if not label_ids:
        return []
    rows = conn.execute(
        """
        select distinct g.group_id
        from label l
        cross join lateral unnest(l.all_of || l.any_of || l.none_of) as gid
        join acg_group g on g.group_id = gid
        where l.label_id = any(%s) and g.allow_release = false
        order by g.group_id
        """,
        (label_ids,),
    ).fetchall()
    return [r["group_id"] for r in rows]


def build_compliance_router(db: Database) -> APIRouter:
    router = APIRouter()

    # ------------------------------------------------------------ wall-crossings

    @router.post("/v1/wall-crossings")
    def request_wall_crossing(body: WallCrossingIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            space = conn.execute("select * from space where space_id = %s", (body.space_id,)).fetchone()
            if not space or space["kind"] == "personal":
                raise HTTPException(404, "unknown space")
            for pid in (body.principal_id, body.requested_by):
                p_row = conn.execute(
                    "select principal_id, is_service, active from principal where principal_id = %s", (pid,)
                ).fetchone()
                if not p_row:
                    raise HTTPException(404, f"unknown principal {pid}")
                if p_row.get("is_service") or pid.startswith("svc:"):
                    raise HTTPException(403, "service principals cannot participate in wall-crossings")
                if not p_row.get("active", True):
                    raise HTTPException(403, f"principal {pid} is inactive")
            cid = new_id("wc")
            row = conn.execute(
                """
                insert into wall_crossing (crossing_id, principal_id, space_id, requested_by, purpose, duration_hours)
                values (%s, %s, %s, %s, %s, %s)
                returning *
                """,
                (cid, body.principal_id, body.space_id, body.requested_by, body.purpose, body.duration_hours),
            ).fetchone()
        return row

    @router.get("/v1/wall-crossings")
    def list_wall_crossings(viewer: str, status: str | None = None, _=EdgeOrCoreCaller) -> list[dict]:
        with db.tx() as conn:
            from .viewer_access import require_active_principal

            expire_wall_crossings(conn)
            require_active_principal(conn, viewer)
            if can(conn, viewer, "barriers.manage"):
                rows = conn.execute(
                    """
                    select wc.*,
                           case
                             when s.kind = 'private' and not exists (
                               select 1 from space_member sm where sm.space_id = s.space_id and sm.principal_id = %s
                             ) then 'Private room'
                             else s.name
                           end as space_name,
                           p.display_name as principal_name,
                           r.display_name as requester_name
                    from wall_crossing wc
                    join space s using (space_id)
                    join principal p on p.principal_id = wc.principal_id
                    join principal r on r.principal_id = wc.requested_by
                    where (%s::text is null or wc.status = %s)
                    order by wc.created_at desc limit 100
                    """,
                    (viewer, status, status),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    select wc.*,
                           case
                             when s.kind = 'private' and not exists (
                               select 1 from space_member sm where sm.space_id = s.space_id and sm.principal_id = %s
                             ) then 'Private room'
                             else s.name
                           end as space_name,
                           p.display_name as principal_name,
                           r.display_name as requester_name
                    from wall_crossing wc
                    join space s using (space_id)
                    join principal p on p.principal_id = wc.principal_id
                    join principal r on r.principal_id = wc.requested_by
                    where (wc.principal_id = %s or wc.requested_by = %s)
                      and (%s::text is null or wc.status = %s)
                    order by wc.created_at desc limit 100
                    """,
                    (viewer, viewer, viewer, status, status),
                ).fetchall()
        return rows

    @router.post("/v1/wall-crossings/{crossing_id}/decide")
    def decide_wall_crossing(crossing_id: str, body: WallCrossingDecision, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            require_permission(conn, body.approver, "barriers.manage")
            wc = conn.execute(
                "select * from wall_crossing where crossing_id = %s for update", (crossing_id,)
            ).fetchone()
            if not wc:
                raise HTTPException(404, "unknown wall-crossing")
            # Separation of duties: compliance approver cannot be the requester or the wall-crossed subject.
            if body.approver in (wc["requested_by"], wc["principal_id"]):
                raise HTTPException(
                    403, "separation of duties: compliance approver cannot be the requester or subject"
                )
            if wc["status"] != "pending":
                return wc
            if not body.allow:
                return conn.execute(
                    """update wall_crossing set status = 'declined', approver = %s, decided_at = now()
                       where crossing_id = %s returning *""",
                    (body.approver, crossing_id),
                ).fetchone()
            hours = body.duration_hours or wc["duration_hours"]
            expires_at = datetime.now(UTC) + timedelta(hours=hours)
            updated = conn.execute(
                """update wall_crossing
                   set status = 'approved', approver = %s, duration_hours = %s, expires_at = %s, decided_at = now()
                   where crossing_id = %s returning *""",
                (body.approver, hours, expires_at, crossing_id),
            ).fetchone()
            if body.auto_join:
                space = conn.execute(
                    "select * from space where space_id = %s for update", (wc["space_id"],)
                ).fetchone()
                already = conn.execute(
                    "select 1 from space_member where space_id = %s and principal_id = %s",
                    (wc["space_id"], wc["principal_id"]),
                ).fetchone()
                if space and not already:
                    from conclave_policy import barriers_of, space_member_barriers

                    from .epochs import settle_entitlements

                    # B3: Settle entitlements BEFORE reading principal/groups/barriers so concurrent revocations cannot race!
                    settle_entitlements(conn, [wc["principal_id"]])
                    person = conn.execute(
                        "select * from principal where principal_id = %s", (wc["principal_id"],)
                    ).fetchone()
                    if not person or person.get("is_service") or not person.get("active", True):
                        return updated
                    person_b = {**dict(person), "barriers": barriers_of(conn, wc["principal_id"])}
                    barriers = space_member_barriers(conn, space["space_id"])
                    admission = space.get("admission") or []
                    if space["kind"] == "division":
                        qualifies = meets_admission(groups_of(conn, wc["principal_id"]), admission)
                    else:
                        qualifies = (not admission) or meets_admission(groups_of(conn, wc["principal_id"]), admission)
                    from .config_common import barrier_conflicts

                    if authorize_join(
                        person_b,
                        space,
                        barriers,
                        qualifies,
                        has_wall_crossing=True,
                        conflict_pairs=barrier_conflicts(conn),
                    ).allowed:
                        if space["kind"] == "division":
                            conn.execute(
                                "insert into space_member values (%s, %s, %s)",
                                (space["space_id"], wc["principal_id"], space["current_epoch"]),
                            )
                        else:
                            conn.execute(
                                "insert into space_member values (%s, %s, %s)",
                                (space["space_id"], wc["principal_id"], space["current_epoch"] + 1),
                            )
                            info = start_new_epoch(conn, space, "member_joined")
                            _event(
                                conn,
                                space["space_id"],
                                info["epoch"],
                                f"{person['display_name']} joined under an approved wall-crossing · agents restarted",
                                kind_detail="wall_crossing_joined",
                                crossing_id=crossing_id,
                            )
        return updated

    @router.post("/v1/wall-crossings/{crossing_id}/revoke")
    def revoke_wall_crossing(crossing_id: str, body: RevokeIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            require_permission(conn, body.revoked_by, "barriers.manage")
            wc = conn.execute(
                "select * from wall_crossing where crossing_id = %s for update", (crossing_id,)
            ).fetchone()
            if not wc:
                raise HTTPException(404, "unknown wall-crossing")
            if wc["status"] != "approved":
                raise HTTPException(409, f"cannot revoke wall-crossing in status {wc['status']!r}")
            updated = conn.execute(
                """update wall_crossing set status = 'revoked', revoked_at = now()
                   where crossing_id = %s returning *""",
                (crossing_id,),
            ).fetchone()
            effect = _remove_wall_crossed_member(
                conn,
                wc["space_id"],
                wc["principal_id"],
                "Compliance revoked a wall-crossing · running tasks stopped and agents restarted",
            )
        return {**updated, "effect": effect}

    @router.post("/v1/wall-crossings/expire")
    def run_wall_crossing_expiry(_=ServiceCaller) -> dict:
        with db.tx() as conn:
            expired = expire_wall_crossings(conn)
        return {"expired": expired}

    # ------------------------------------------------------------ controlled releases / redaction

    @router.post("/v1/releases")
    def request_release(body: ReleaseIn, _=EdgeOrCoreCaller) -> dict:
        """Request compliance-approved release of a redacted/aggregated draft into a wider space.

        Restricted to agent messages (never approvals/events/already-released items) and refuses immediately
        if any source label references a non-declassifiable (allow_release=false) group.
        """
        with db.tx() as conn:
            from .features import is_feature_enabled
            from .viewer_access import effective_thread_visibility, room_scope, visible_message

            src, src_space, _mine = visible_message(conn, body.source_message_id, body.requested_by)
            if not is_feature_enabled(conn, "redacted_releases", body.requested_by, space_id=src["space_id"]) or not is_feature_enabled(conn, "redacted_releases", body.requested_by, space_id=body.target_space_id):
                raise HTTPException(403, "Controlled declassification releases are disabled by feature flag policy.")
            if src["kind"] != "agent" or src["body"].get("released"):
                raise HTTPException(404, "unknown message")
            room_scope(conn, body.target_space_id, body.requested_by)
            _eff_epoch, src_labels, _rid = effective_thread_visibility(
                conn,
                src_space,
                epoch=int(src["epoch"]),
                label_ids=src["label_ids"] or [],
                source_message=src,
            )
            if never_released_groups(conn, src_labels):
                raise HTTPException(
                    403,
                    {
                        "error": "non_declassifiable",
                        "reason": "Content carrying restricted barrier or deal-wall labels cannot be released.",
                    },
                )
            rid = new_id("rel")
            row = conn.execute(
                """
                insert into release_request (
                  release_id, source_message_id, source_space_id, target_space_id, requested_by,
                  original_label_ids, redacted_text, justification
                )
                values (%s, %s, %s, %s, %s, %s, %s, %s)
                returning *
                """,
                (
                    rid,
                    body.source_message_id,
                    src["space_id"],
                    body.target_space_id,
                    body.requested_by,
                    src_labels,
                    body.redacted_text,
                    body.justification,
                ),
            ).fetchone()
            from .send_gate import release_requested

            release_requested(conn, row)
        return row

    @router.get("/v1/releases")
    def list_releases(viewer: str, status: str | None = None, _=EdgeOrCoreCaller) -> list[dict]:
        with db.tx() as conn:
            from .features import is_feature_enabled, is_firm_feature_enabled
            from .viewer_access import require_active_principal

            require_active_principal(conn, viewer)
            is_officer = can(conn, viewer, "approvals.compliance")
            if is_officer:
                if not is_firm_feature_enabled(conn, "redacted_releases"):
                    raise HTTPException(403, "Controlled declassification releases are disabled by feature flag policy.")
                rows = conn.execute(
                    """
                    select rr.*, concat_ws(E'\n\n', m.body->>'text', nullif(m.body->>'figure_notes', '')) as original_text, m.body->'sources' as original_sources,
                           ss.name as source_space_name, ts.name as target_space_name, p.display_name as requester_name
                    from release_request rr
                    join message m on m.message_id = rr.source_message_id
                    join space ss on ss.space_id = rr.source_space_id
                    join space ts on ts.space_id = rr.target_space_id
                    join principal p on p.principal_id = rr.requested_by
                    where (%s::text is null or rr.status = %s)
                    order by rr.created_at desc limit 100
                    """,
                    (status, status),
                ).fetchall()
                viewer_on = is_feature_enabled(conn, "redacted_releases", viewer)
                rows = [
                    r
                    for r in rows
                    if viewer_on
                    or is_feature_enabled(conn, "redacted_releases", viewer, space_id=r["source_space_id"])
                    or is_feature_enabled(conn, "redacted_releases", r["requested_by"], space_id=r["source_space_id"])
                ]
                for r in rows:
                    if r["original_label_ids"]:
                        r["label_details"] = conn.execute(
                            "select label_id, all_of, any_of, none_of from label where label_id = any(%s) order by label_id",
                            (r["original_label_ids"],),
                        ).fetchall()
                    else:
                        r["label_details"] = []
            else:
                if not is_firm_feature_enabled(conn, "redacted_releases"):
                    raise HTTPException(403, "Controlled declassification releases are disabled by feature flag policy.")
                rows = conn.execute(
                    """
                    select rr.release_id, rr.source_message_id, rr.source_space_id, rr.target_space_id,
                           rr.requested_by, rr.redacted_text, rr.justification, rr.status, rr.approver,
                           rr.decided_at, rr.released_message_id, rr.created_at,
                           ss.name as source_space_name, ts.name as target_space_name
                    from release_request rr
                    join space ss on ss.space_id = rr.source_space_id
                    join space ts on ts.space_id = rr.target_space_id
                    where rr.requested_by = %s and (%s::text is null or rr.status = %s)
                    order by rr.created_at desc limit 100
                    """,
                    (viewer, status, status),
                ).fetchall()
                viewer_on = is_feature_enabled(conn, "redacted_releases", viewer)
                rows = [
                    r
                    for r in rows
                    if viewer_on or is_feature_enabled(conn, "redacted_releases", viewer, space_id=r["source_space_id"])
                ]
        return rows

    @router.post("/v1/releases/{release_id}/decide")
    def decide_release(release_id: str, body: ReleaseDecision, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            from .features import is_feature_enabled

            approver = require_permission(conn, body.approver, "approvals.compliance")
            rr = conn.execute(
                "select * from release_request where release_id = %s for update", (release_id,)
            ).fetchone()
            if not rr:
                raise HTTPException(404, "unknown release request")
            if body.allow and not (
                is_feature_enabled(conn, "redacted_releases", body.approver, space_id=rr["source_space_id"])
                or is_feature_enabled(conn, "redacted_releases", rr["requested_by"], space_id=rr["source_space_id"])
            ):
                raise HTTPException(403, "Controlled declassification releases are disabled by feature flag policy.")
            if body.approver == rr["requested_by"]:
                raise HTTPException(
                    403, "separation of duties: compliance approver cannot approve own release"
                )
            if rr["status"] != "pending":
                return rr
            if not body.allow:
                return conn.execute(
                    """update release_request set status = 'declined', approver = %s, decided_at = now()
                       where release_id = %s returning *""",
                    (body.approver, release_id),
                ).fetchone()
            # Re-verify requester still has access to source labels & target membership, and groups remain releasable.
            if never_released_groups(conn, rr["original_label_ids"]):
                raise HTTPException(
                    403,
                    {
                        "error": "non_declassifiable",
                        "reason": "Content carrying restricted barrier or deal-wall labels cannot be released.",
                    },
                )
            if rr["requested_by"] not in members(conn, rr["target_space_id"]):
                raise HTTPException(409, "requester is no longer a member of the target space")
            if not label_set_readable(rr["original_label_ids"], viewer_permitted(conn, rr["requested_by"])):
                raise HTTPException(409, "requester can no longer read the original source content")
            from .send_gate import require_passed_release

            require_passed_release(conn, rr)
            target = conn.execute(
                "select * from space where space_id = %s for update", (rr["target_space_id"],)
            ).fetchone()
            requester = conn.execute(
                "select display_name from principal where principal_id = %s", (rr["requested_by"],)
            ).fetchone()
            msg_id = new_id("msg")
            digest = "sha256:" + hashlib.sha256(rr["redacted_text"].encode()).hexdigest()
            msg_body = {
                "text": rr["redacted_text"],
                "released": True,
                "no_reshare": True,  # approved ONLY for this target room; cannot be re-shared wider without new review
                "release_id": release_id,
                "approved_by": body.approver,
                "approved_by_name": approver["display_name"],
                "shared_by": rr["requested_by"],
                "shared_by_name": requester["display_name"] if requester else rr["requested_by"],
                "shared_from": "a compliance-approved release",
                "source_message_id": rr["source_message_id"],
                "redacted_sha256": digest,
            }
            conn.execute(
                """insert into message (message_id, space_id, epoch, author, kind, body, label_ids)
                   values (%s, %s, %s, 'agent:release', 'agent', %s, '{}')""",
                (msg_id, target["space_id"], target["current_epoch"], json.dumps(msg_body)),
            )
            hub.publish_space_event(target["space_id"], "message", epoch=int(target["current_epoch"]), conn=conn)
            updated = conn.execute(
                """update release_request
                   set status = 'approved', approver = %s, decided_at = now(), released_message_id = %s
                   where release_id = %s returning *""",
                (body.approver, msg_id, release_id),
            ).fetchone()
        return updated

    # ------------------------------------------------------------ provenance & lineage DAG

    @router.get("/v1/lineage")
    def lineage(
        viewer: str,
        message_id: str | None = None,
        artifact_id: str | None = None,
        task_id: str | None = None,
        approval_id: str | None = None,
        _=EdgeOrCoreCaller,
    ) -> dict:
        """Trace the immutable provenance DAG.

        * Compliance officers (`is_compliance=True`) see full cross-space provenance and labels (and every
          compliance lineage lookup is recorded in `audit_event`).
        * Regular room members ONLY see nodes within their current space (respecting `joined_epoch` and
          `viewer_permitted`); cross-space source task trees, approvals, and release justifications are never leaked.
        """
        with db.tx() as conn:
            from .viewer_access import (
                compliance_may_see_space_item,
                hidden_thread_roots,
                require_active_principal,
                thread_root_visible,
            )

            person = require_active_principal(conn, viewer)
            expire_wall_crossings(conn, principal_id=viewer)
            mine = set(viewer_permitted(conn, viewer))

            msg = None
            art = None
            apr = None
            root_task_id = None
            space_id = None
            target_epoch = None
            target_labels: list[int] = []
            target_thread_root_id: str | None = None

            if message_id:
                msg = conn.execute("select * from message where message_id = %s", (message_id,)).fetchone()
                if not msg:
                    raise HTTPException(404, "unknown message")
                space_id, target_epoch, target_labels = msg["space_id"], msg["epoch"], list(msg["label_ids"])
                target_thread_root_id = msg.get("thread_root_id")
                if msg["task_id"]:
                    t = conn.execute(
                        "select root_task_id, space_id, thread_root_id from task where task_id = %s", (msg["task_id"],)
                    ).fetchone()
                    if t and t["space_id"] == space_id:
                        root_task_id = t["root_task_id"]
                        if not target_thread_root_id:
                            target_thread_root_id = t.get("thread_root_id")
            elif artifact_id:
                art = conn.execute("select * from artifact where artifact_id = %s", (artifact_id,)).fetchone()
                if not art:
                    raise HTTPException(404, "unknown artifact")
                space_id, target_epoch, target_labels = art["space_id"], art["epoch"], list(art["label_ids"])
                if art["task_id"]:
                    t = conn.execute(
                        "select root_task_id, space_id from task where task_id = %s", (art["task_id"],)
                    ).fetchone()
                    if t and t["space_id"] == space_id:
                        root_task_id = t["root_task_id"]
            elif approval_id:
                apr = conn.execute("select * from approval where approval_id = %s", (approval_id,)).fetchone()
                if not apr:
                    raise HTTPException(404, "unknown approval")
                t = conn.execute("select * from task where task_id = %s", (apr["task_id"],)).fetchone()
                root_task_id, space_id, target_epoch = t["root_task_id"], t["space_id"], t["epoch"]
                target_thread_root_id = t.get("thread_root_id")
                target_labels = [
                    r["label_id"]
                    for r in conn.execute(
                        "select distinct label_id from read_log where root_task_id = %s", (root_task_id,)
                    ).fetchall()
                ]
            elif task_id:
                t = conn.execute("select * from task where task_id = %s", (task_id,)).fetchone()
                if not t:
                    raise HTTPException(404, "unknown task")
                root_task_id, space_id, target_epoch = t["root_task_id"], t["space_id"], t["epoch"]
                target_thread_root_id = t.get("thread_root_id")
                target_labels = [
                    r["label_id"]
                    for r in conn.execute(
                        "select distinct label_id from read_log where root_task_id = %s", (root_task_id,)
                    ).fetchall()
                ]
            else:
                raise HTTPException(400, "provide message_id, artifact_id, task_id or approval_id")

            space = conn.execute("select * from space where space_id = %s", (space_id,)).fetchone()
            mem = conn.execute(
                "select joined_epoch from space_member where space_id = %s and principal_id = %s",
                (space_id, viewer),
            ).fetchone()
            allow_comp_lineage = compliance_may_see_space_item(
                conn,
                space,
                viewer,
                person=person,
                message_id=message_id,
                approval=apr,
                task_id=root_task_id if (task_id or approval_id) else None,
            )
            min_ep = int(mem["joined_epoch"]) if (mem and space["kind"] == "private") else 0

            def visible_here(rows: list[dict]) -> list[dict]:
                """The rows a regular member may see: in this room, since they joined, in a thread they can open."""
                if allow_comp_lineage:
                    return rows
                here = [r for r in rows if r["space_id"] == space_id and r["epoch"] >= min_ep]
                hidden = hidden_thread_roots(conn, space, min_ep, mine, {r.get("thread_root_id") for r in here})
                return [
                    r
                    for r in here
                    if r.get("thread_root_id") not in hidden and label_set_readable(r.get("label_ids") or [], mine)
                ]

            if not allow_comp_lineage:
                if not mem or target_epoch < min_ep:
                    raise HTTPException(404, "not found")
                if not label_set_readable(target_labels, mine):
                    raise HTTPException(404, "not found")
                if not thread_root_visible(conn, space, min_ep, mine, target_thread_root_id):
                    raise HTTPException(404, "not found")
            else:
                # Only authorized Compliance oversight may traverse cross-space task/release provenance.
                if msg and not root_task_id:
                    if msg["task_id"]:
                        t = conn.execute(
                            "select root_task_id from task where task_id = %s", (msg["task_id"],)
                        ).fetchone()
                        root_task_id = t["root_task_id"] if t else None
                    if not root_task_id:
                        orig_id = msg["body"].get("source_message_id") or msg["body"].get("shared_from_message_id")
                        if orig_id:
                            orig = conn.execute(
                                "select task_id from message where message_id = %s", (orig_id,)
                            ).fetchone()
                            if orig and orig["task_id"]:
                                t = conn.execute(
                                    "select root_task_id from task where task_id = %s", (orig["task_id"],)
                                ).fetchone()
                                root_task_id = t["root_task_id"] if t else None
                elif art and not root_task_id and art["task_id"]:
                    t = conn.execute(
                        "select root_task_id from task where task_id = %s", (art["task_id"],)
                    ).fetchone()
                    root_task_id = t["root_task_id"] if t else None
                # Audit every Compliance lineage inspection in the WORM audit_event stream.
                conn.execute(
                    "insert into audit_event (stream, record_id, op, record) values ('lineage_access', %s, 'read', %s)",
                    (
                        message_id or artifact_id or task_id or approval_id or "",
                        json.dumps(
                            {
                                "viewer": viewer,
                                "message_id": message_id,
                                "artifact_id": artifact_id,
                                "task_id": task_id,
                                "approval_id": approval_id,
                            }
                        ),
                    ),
                )

            comp_view = allow_comp_lineage

            nodes: list[dict[str, Any]] = []
            edges: list[dict[str, str]] = []
            seen_nodes: set[str] = set()

            def add_node(nid: str, kind: str, title: str, **meta: Any) -> None:
                if nid not in seen_nodes:
                    seen_nodes.add(nid)
                    nodes.append({"id": nid, "kind": kind, "title": title, **meta})

            ep = epoch_info(conn, space_id, target_epoch)
            space_node = f"space:{space_id}:e{target_epoch}"
            add_node(
                space_node,
                "space",
                f"{space['name']} (epoch {target_epoch})",
                space_id=space_id,
                space_kind=space["kind"],
                epoch=target_epoch,
                participants=ep["participants"] if ep else [],
            )

            label_map: dict[int, dict] = {}
            if comp_view and target_labels:
                for lr in conn.execute(
                    "select label_id, all_of, any_of, none_of from label where label_id = any(%s)", (target_labels,)
                ).fetchall():
                    label_map[lr["label_id"]] = {
                        "all_of": lr["all_of"],
                        "any_of": lr["any_of"],
                        "none_of": lr["none_of"],
                    }

            if root_task_id:
                tasks = conn.execute(
                    "select * from task where root_task_id = %s order by created_at", (root_task_id,)
                ).fetchall()
                tasks = visible_here(tasks)
                tids = [t["task_id"] for t in tasks]
                # A lead words a title from what it has read, so it is for those who may read all of that.
                context_labels = [
                    r["label_id"]
                    for r in conn.execute(
                        "select distinct label_id from read_log where root_task_id = %s", (root_task_id,)
                    ).fetchall()
                ]
                show_titles = comp_view or label_set_readable(context_labels, mine)
                for t in tasks:
                    tid = f"task:{t['task_id']}"
                    title = t.get("title") if show_titles else None
                    add_node(
                        tid,
                        "task",
                        f"{title or t['agent_role'] + ' agent'} ({t['status']})",
                        task_id=t["task_id"],
                        role=t["agent_role"],
                        task_title=title,
                        requested_by=t["requested_by"],
                        status=t["status"],
                        epoch=t["epoch"],
                        scope=t["scope"],
                    )
                    if t["parent_task_id"]:
                        edges.append(
                            {"from": f"task:{t['parent_task_id']}", "to": tid, "relation": "delegated"}
                        )
                    else:
                        edges.append({"from": space_node, "to": tid, "relation": "scoped_by"})

                reads = conn.execute(
                    """
                    select distinct task_id, server, object_ref, label_id
                    from read_log where task_id = any(%s)
                    order by server, object_ref
                    """,
                    (tids,),
                ).fetchall()
                if comp_view:
                    all_lids = sorted({r["label_id"] for r in reads})
                    if all_lids:
                        for lr in conn.execute(
                            "select label_id, all_of, any_of, none_of from label where label_id = any(%s)", (all_lids,)
                        ).fetchall():
                            label_map[lr["label_id"]] = {
                                "all_of": lr["all_of"],
                                "any_of": lr["any_of"],
                                "none_of": lr["none_of"],
                            }
                for r in reads:
                    if not comp_view and r["label_id"] not in mine:
                        continue
                    ref = r["object_ref"] or "derived"
                    sid = f"source:{r['server']}:{ref}"
                    meta: dict[str, Any] = {"server": r["server"], "object_ref": ref}
                    if comp_view:
                        meta["label_id"] = r["label_id"]
                        meta["label"] = label_map.get(r["label_id"])
                    add_node(sid, "source", f"{ref} ({r['server']})", **meta)
                    edges.append({"from": sid, "to": f"task:{r['task_id']}", "relation": "read_by"})

                arts = conn.execute(
                    "select * from artifact where task_id = any(%s) order by created_at", (tids,)
                ).fetchall()
                for a in visible_here(arts):
                    aid = f"artifact:{a['artifact_id']}"
                    add_node(
                        aid,
                        "artifact",
                        a["name"],
                        artifact_id=a["artifact_id"],
                        artifact_kind=a["kind"],
                        size_bytes=a["size_bytes"],
                    )
                    edges.append({"from": f"task:{a['task_id']}", "to": aid, "relation": "exported"})

                # The Python sessions these tasks worked in and the sandboxes that ran them: ids only.
                linked: set[tuple[str, str, str]] = set()

                def link(source: str, target: str, relation: str) -> None:
                    if (source, target, relation) not in linked:
                        linked.add((source, target, relation))
                        edges.append({"from": source, "to": target, "relation": relation})

                def add_session(session_id: str, session_kind: str | None, **meta: Any) -> str:
                    nid = f"session:{session_id}"
                    title = f"Python session ({session_kind})" if session_kind else "Python session"
                    add_node(nid, "sandbox_session", title, session_id=session_id, session_kind=session_kind, **meta)
                    return nid

                sandbox_events = conn.execute(
                    """select task_id, session_id, session_kind, sandbox_id, parent_session_id, occurred_at, created_at
                       from sandbox_audit_event where task_id = any(%s)
                       order by occurred_at, source_event_id nulls last, created_at, event_id""",
                    (tids,),
                ).fetchall()
                # The first event of each says since when it was there.
                for ev in sandbox_events:
                    add_session(
                        ev["session_id"], ev["session_kind"], occurred_at=ev["occurred_at"], created_at=ev["created_at"]
                    )
                for ev in sandbox_events:
                    task_node, session_node = f"task:{ev['task_id']}", f"session:{ev['session_id']}"
                    link(task_node, session_node, "used_session")
                    if ev["sandbox_id"]:
                        sandbox_node = f"sandbox:{ev['sandbox_id']}"
                        add_node(
                            sandbox_node, "sandbox", "Sandbox", sandbox_id=ev["sandbox_id"], occurred_at=ev["occurred_at"],
                            created_at=ev["created_at"],
                        )  # fmt: skip
                        link(task_node, sandbox_node, "ran_in")
                    if ev["parent_session_id"]:
                        link(add_session(ev["parent_session_id"], None), session_node, "seeded")

                aprs = conn.execute(
                    "select * from approval where task_id = any(%s) order by created_at", (tids,)
                ).fetchall()
                for ap in aprs:
                    if not comp_view and ap["approver"] != viewer:
                        continue
                    apid = f"approval:{ap['approval_id']}"
                    add_node(
                        apid,
                        "approval",
                        f"{ap['tool']} ({ap['status']})",
                        approval_id=ap["approval_id"],
                        approver=ap["approver"],
                        status=ap["status"],
                        to=ap["summary"].get("to"),
                        decided_at=ap["decided_at"],
                    )
                    edges.append(
                        {"from": f"task:{ap['task_id']}", "to": apid, "relation": "requested_action"}
                    )

                asked = conn.execute(
                    "select * from agent_question where task_id = any(%s) order by created_at", (tids,)
                ).fetchall()
                for q in visible_here(asked):
                    qid = f"question:{q['question_id']}"
                    add_node(
                        qid,
                        "question",
                        f"Question ({q['status']})",
                        question_id=q["question_id"],
                        message_id=q["message_id"],
                        status=q["status"],
                        answered_by=q["answered_by"],
                        settled_at=q["settled_at"],
                    )
                    edges.append({"from": f"task:{q['task_id']}", "to": qid, "relation": "asked"})

                msgs = conn.execute(
                    "select message_id, space_id, epoch, thread_root_id, label_ids from message where task_id = any(%s) and kind = 'agent'",
                    (tids,),
                ).fetchall()
                for dm in visible_here(msgs):
                    mid = f"message:{dm['message_id']}"
                    add_node(
                        mid,
                        "message",
                        f"Answer in {dm['space_id']}",
                        message_id=dm["message_id"],
                        space_id=dm["space_id"],
                        epoch=dm["epoch"],
                    )
                    edges.append({"from": f"task:{root_task_id}", "to": mid, "relation": "delivered"})

            if msg:
                mid = f"message:{msg['message_id']}"
                add_node(
                    mid,
                    "message",
                    f"Message in {space['name']}",
                    message_id=msg["message_id"],
                    space_id=space_id,
                    epoch=target_epoch,
                )
                if msg["body"].get("release_id"):
                    rel_id = msg["body"]["release_id"]
                    rr = conn.execute(
                        "select * from release_request where release_id = %s", (rel_id,)
                    ).fetchone()
                    if rr:
                        rnid = f"release:{rel_id}"
                        rel_meta: dict[str, Any] = {
                            "release_id": rel_id,
                            "approver": rr["approver"],
                            "decided_at": rr["decided_at"],
                        }
                        if comp_view:
                            rel_meta["justification"] = rr["justification"]
                            edges.append(
                                {
                                    "from": f"message:{rr['source_message_id']}",
                                    "to": rnid,
                                    "relation": "redacted_from",
                                }
                            )
                        add_node(rnid, "release", f"Compliance release by {rr['approver']}", **rel_meta)
                        edges.append({"from": rnid, "to": mid, "relation": "released_as"})
                elif comp_view and msg["body"].get("shared_from_message_id"):
                    edges.append(
                        {
                            "from": f"message:{msg['body']['shared_from_message_id']}",
                            "to": mid,
                            "relation": "shared_as",
                        }
                    )

            if art and not root_task_id:
                aid = f"artifact:{art['artifact_id']}"
                add_node(
                    aid, "artifact", art["name"], artifact_id=art["artifact_id"], artifact_kind=art["kind"]
                )
                edges.append({"from": space_node, "to": aid, "relation": "belongs_to"})

        return {
            "compliance_view": comp_view,
            "space_id": space_id,
            "epoch": target_epoch,
            "nodes": nodes,
            "edges": edges,
            "labels": list(label_map.values()) if comp_view else None,
        }

    # ------------------------------------------------- multi-compartment ethical walls

    @router.get("/v1/barriers/conflicts")
    def list_barrier_conflicts(viewer: str | None = None, _=EdgeOrCoreCaller) -> list[dict]:
        with db.tx() as conn:
            if viewer:
                from .viewer_access import require_active_principal

                require_active_principal(conn, viewer)
                if not can_any(conn, viewer, "barriers.manage", "divisions.manage"):
                    raise HTTPException(403, "you can't see information barriers")
            return conn.execute(
                "select barrier_a, barrier_b, description, created_by, created_at from barrier_conflict order by barrier_a, barrier_b"
            ).fetchall()

    @router.post("/v1/barriers/conflicts")
    def upsert_barrier_conflict(body: BarrierConflictIn, _=EdgeOrCoreCaller) -> dict:
        from .config_common import is_valid_barrier

        if not is_valid_barrier(body.barrier_a) or not is_valid_barrier(body.barrier_b):
            raise HTTPException(400, "invalid barrier compartment identifier")
        a, b = canonical_barrier_pair(body.barrier_a, body.barrier_b)
        if a == b:
            raise HTTPException(400, "a barrier compartment cannot conflict with itself")
        with db.tx() as conn:
            require_permission(conn, body.actor, "barriers.manage")
            conn.execute("select set_config('conclave.actor', %s, true)", (body.actor,))
            row = conn.execute(
                """
                insert into barrier_conflict (barrier_a, barrier_b, description, created_by)
                values (%s, %s, %s, %s)
                on conflict (barrier_a, barrier_b) do update
                  set description = excluded.description
                returning barrier_a, barrier_b, description, created_by, created_at
                """,
                (a, b, body.description.strip(), body.actor),
            ).fetchone()
            changed = _separate(conn, a, b)
            # M4: Report any principals who currently hold both conflicting barriers so compliance can remediate them.
            holders = [
                r["principal_id"]
                for r in conn.execute(
                    """select principal_id from principal_barrier
                       where lower(btrim(barrier)) in (%s, %s)
                       group by principal_id
                       having count(distinct lower(btrim(barrier))) >= 2
                       order by principal_id""",
                    (a, b),
                ).fetchall()
            ]
        return {**row, "spaces_changed": changed, "conflicting_principals": holders}

    @router.delete("/v1/barriers/conflicts")
    def delete_barrier_conflict(actor: str, barrier_a: str, barrier_b: str, _=EdgeOrCoreCaller) -> dict:
        a, b = canonical_barrier_pair(barrier_a, barrier_b)
        if (a, b) == ("private", "public"):
            raise HTTPException(403, "cannot remove the default private/public ethical wall")
        with db.tx() as conn:
            require_permission(conn, actor, "barriers.manage")
            conn.execute("select set_config('conclave.actor', %s, true)", (actor,))
            deleted = conn.execute(
                "delete from barrier_conflict where barrier_a = %s and barrier_b = %s returning barrier_a",
                (a, b),
            ).fetchone()
            if not deleted:
                raise HTTPException(404, "unknown barrier conflict")
        return {"deleted": True, "barrier_a": a, "barrier_b": b}

    return router
