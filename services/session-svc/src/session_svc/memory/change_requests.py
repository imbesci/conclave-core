from __future__ import annotations

import json
from typing import Any

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import new_id
from fastapi import HTTPException

from session_svc.access.permissions import can
from session_svc.features.evaluation import is_feature_enabled
from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.live.hub import hub
from session_svc.memory.change_decisions import notify_memory_change_stage
from session_svc.memory.evidence_copies import _copy_source_evidence
from session_svc.memory.memory_rules import MAX_AGENT_REMOVALS_PER_RUN, VALID_AUTHORITIES
from session_svc.memory.reading_rights import can_viewer_read_memory
from session_svc.memory.sharing_barriers import member_divisions
from session_svc.memory.text_safety import assert_no_secrets
from session_svc.memory.versions import _record_version, add_memory_evidence
from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership.acting_for import act_as
from session_svc.spaces.membership.lookups import _space
from session_svc.spaces.membership.untrusted_reads import task_has_untrusted_reads


def create_agent_removal_request(
    conn,
    *,
    task: dict[str, Any],
    space: dict[str, Any],
    memory_id: str,
    rationale: str,
) -> dict[str, Any]:
    """Locked Decision #3:
    - Removing a `candidate` memory executes directly (audited, no approval nag).
    - Removing an `active` memory creates a non-blocking Inbox `memory_change_request` (max 3/run,
      flagged with `untrusted_source` if the run read untrusted external data); the memory stays active until approved.
    """
    requester = task["requested_by"]
    if not is_feature_enabled(conn, "memory", requester, space_id=space["space_id"]):
        raise HTTPException(403, "Autonomous memory is disabled by feature flag policy.")
    mem = conn.execute("select * from memory where memory_id = %s", (memory_id,)).fetchone()
    if not mem or mem["status"] in ("removed", "expired", "superseded"):
        raise HTTPException(404, "unknown memory")
    if not can_viewer_read_memory(conn, dict(mem), requester, space=space):
        raise HTTPException(404, "unknown memory")

    if mem["status"] == "candidate" and mem.get("owner_id") == requester:
        act_as(conn, requester)
        conn.execute(
            "update memory set status = 'removed', updated_at = now(), updated_by = %s where memory_id = %s",
            (requester, memory_id),
        )
        conn.execute("delete from memory_embedding where memory_id = %s", (memory_id,))
        return {"removed_directly": True, "memory_id": memory_id, "status": "removed"}

    if mem["status"] != "active":
        raise HTTPException(409, f"memory is already {mem['status']}")

    cnt_row = conn.execute(
        """
        select count(*)::int as n
        from memory_change_request r
        join task t on t.task_id = r.source_task_id
        where t.root_task_id = %s and r.request_kind = 'remove_active'
        """,
        (task["root_task_id"],),
    ).fetchone()
    if cnt_row and int(cnt_row["n"]) >= MAX_AGENT_REMOVALS_PER_RUN:
        raise HTTPException(
            429,
            f"At most {MAX_AGENT_REMOVALS_PER_RUN} memory removal requests may be proposed per run.",
        )

    existing = conn.execute(
        """
        select * from memory_change_request
        where source_memory_id = %s and request_kind = 'remove_active' and status = 'pending'
        limit 1
        """,
        (memory_id,),
    ).fetchone()
    if existing:
        return {"removed_directly": False, "request": dict(existing), "duplicate": True}

    scope = mem["scope"]
    if scope in ("personal", "session"):
        if mem.get("owner_id") != requester:
            raise HTTPException(403, "cannot request removal of another person's personal or session memory")
        stages = [{"stage": 0, "kind": "user", "id": requester, "label": "Memory owner", "status": "pending"}]
        allow_self = True
        target_space_id = mem.get("space_id")
        target_div_id = None
    elif scope == "space":
        if mem["created_by"] == requester:
            stages = [
                {"stage": 0, "kind": "user", "id": requester, "label": "Note author", "status": "pending"}
            ]
            allow_self = True
        else:
            stages = [
                {
                    "stage": 0,
                    "kind": "user",
                    "id": mem["created_by"],
                    "label": "Note author",
                    "status": "pending",
                }
            ]
            allow_self = False
        target_space_id = mem.get("space_id")
        target_div_id = None
    elif scope == "division":
        stages = [
            {
                "stage": 0,
                "kind": "permission",
                "id": "memory.manage",
                "label": "Division memory manager",
                "status": "pending",
            }
        ]
        allow_self = False
        target_space_id = None
        target_div_id = mem.get("division_id")
    else:
        raise HTTPException(400, "unsupported scope")

    untrusted_src = task_has_untrusted_reads(conn, task["root_task_id"], exempt_history=True)
    req_id = new_id("mcr")
    act_as(conn, requester)
    row = conn.execute(
        """
        insert into memory_change_request (
          request_id, request_kind, source_memory_id, source_scope,
          target_space_id, target_division_id, target_authority, target_kind,
          snapshot_title, snapshot_body, snapshot_keywords, snapshot_subject_key,
          snapshot_sha256, snapshot_version, snapshot_label_ids, snapshot_epoch, snapshot_untrusted,
          rationale, requested_by,
          source_task_id, untrusted_source, stages, current_stage,
          allow_self_approve, reminder_hours, ttl_hours, status
        )
        values (
          %s, 'remove_active', %s, %s,
          %s, %s, %s, %s,
          %s, %s, %s, %s,
          %s, %s, %s, %s, %s,
          %s, %s,
          %s, %s, %s::jsonb, 0,
          %s, 24, 168, 'pending'
        )
        returning *
        """,
        (
            req_id,
            memory_id,
            scope,
            target_space_id,
            target_div_id,
            mem["authority"],
            mem["kind"],
            mem["title"],
            mem["body"],
            list(mem.get("keywords") or []),
            mem.get("subject_key") or "",
            mem["body_sha256"],
            int(mem.get("version") or 1),
            list(mem.get("label_ids") or []),
            mem.get("epoch"),
            bool(mem.get("untrusted", False)),
            (rationale or "").strip()[:500],
            requester,
            task["task_id"],
            untrusted_src,
            json.dumps(stages),
            allow_self,
        ),
    ).fetchone()
    req_dict = dict(row)
    notify_memory_change_stage(conn, req_dict, reminder=False)
    return {"removed_directly": False, "request": req_dict}


def create_publish_or_upgrade_request(
    conn,
    *,
    actor: str,
    memory_id: str,
    request_kind: str,
    target_space_id: str | None = None,
    target_division_id: str | None = None,
    target_authority: str = "data",
    rationale: str = "",
) -> dict[str, Any]:
    """Create a governed change request for:
    - `upgrade_room_directive` (Locked Decision #8): upgrading a shared-room note to a team-wide directive (4-eyes `room_peer`).
    - `publish_space`: publishing a personal/session memory into a room.
    - `publish_division` (Locked Decision #9): publishing an unlabelled memory to a division (`memory.manage`, separation of duties).
    """
    if request_kind not in ("upgrade_room_directive", "publish_space", "publish_division"):
        raise HTTPException(400, f"invalid request_kind: {request_kind!r}")
    if target_authority not in VALID_AUTHORITIES:
        raise HTTPException(400, f"invalid target_authority: {target_authority!r}")

    mem = conn.execute("select * from memory where memory_id = %s", (memory_id,)).fetchone()
    if not mem or mem["status"] != "active":
        raise HTTPException(404, "unknown or inactive memory")
    if not can_viewer_read_memory(conn, dict(mem), actor):
        raise HTTPException(404, "unknown memory")

    if mem["scope"] in ("personal", "session") and mem.get("owner_id") != actor:
        raise HTTPException(403, "only the memory owner can publish this memory")
    if mem["scope"] == "space" and mem["created_by"] != actor:
        sp = _space(conn, mem["space_id"], for_update=False)
        if not (sp["kind"] == "division" and can(conn, actor, "content.moderate", sp.get("division_id"))):
            raise HTTPException(403, "only the note author can request upgrading this room note")
    if mem["scope"] == "division" and not can(conn, actor, "memory.manage", mem.get("division_id")):
        raise HTTPException(403, "only division memory managers can republish division memories")

    assert_no_secrets(mem["title"], mem["body"], *list(mem.get("keywords") or []))
    mine = set(viewer_permitted(conn, actor))
    if mem.get("label_ids") and not label_set_readable(mem["label_ids"], mine):
        raise HTTPException(403, "actor lacks required label entitlements")

    t_scope: str | None = None
    t_space: str | None = None
    t_div: str | None = None
    stages: list[dict[str, Any]] = []
    allow_self = False
    snap_labels: list[int] = list(mem.get("label_ids") or [])
    snap_epoch: int | None = mem.get("epoch")
    snap_untrusted = bool(mem.get("untrusted", False))

    if request_kind == "upgrade_room_directive":
        if mem["scope"] != "space" or not mem.get("space_id"):
            raise HTTPException(400, "only room-scoped notes can be upgraded to a room directive")
        if snap_untrusted:
            raise HTTPException(
                403,
                "Untrusted room notes derived from external data cannot be upgraded to a directive. Rewrite and verify the content first.",
            )
        sp = _space(conn, mem["space_id"], for_update=False)
        if sp.get("closed_by"):
            raise HTTPException(409, "this room is closed")
        t_scope = "space"
        t_space = sp["space_id"]
        target_authority = "directive"
        peer_cnt = conn.execute(
            """select count(*)::int as n from space_member sm
               join principal p on p.principal_id = sm.principal_id
               where sm.space_id = %s and p.active and not p.is_service and sm.principal_id <> %s""",
            (sp["space_id"], actor),
        ).fetchone()["n"]
        if peer_cnt == 0:
            act_as(conn, actor)
            updated = conn.execute(
                """update memory set authority = 'directive', version = version + 1, updated_at = now(), updated_by = %s
                   where memory_id = %s returning *""",
                (actor, memory_id),
            ).fetchone()
            _record_version(
                conn, dict(updated), edited_by=actor, change_note="Upgraded to room directive (solo room)"
            )
            return {"applied_directly": True, "memory": dict(updated)}
        stages = [{"stage": 0, "kind": "room_peer", "label": "Second room member", "status": "pending"}]
        allow_self = False

    elif request_kind == "publish_space":
        if not target_space_id:
            raise HTTPException(400, "target_space_id is required")
        if target_authority == "directive" and snap_untrusted:
            raise HTTPException(
                403,
                "Untrusted memories derived from external data cannot be published as a room directive.",
            )
        sp = _space(conn, target_space_id, for_update=False)
        if sp.get("closed_by"):
            raise HTTPException(409, "target room is closed")
        is_member = conn.execute(
            "select 1 from space_member where space_id = %s and principal_id = %s",
            (target_space_id, actor),
        ).fetchone()
        if not is_member:
            raise HTTPException(403, "not a member of target room")
        labels = classify_and_check_room_content(
            conn,
            space=sp,
            actor=actor,
            texts=[mem["title"], mem["body"], *list(mem.get("keywords") or [])],
            existing_label_ids=list(mem.get("label_ids") or []),
            epoch=int(sp["current_epoch"]),
            enforce_actor=True,
            enforce_epoch=True,
            enforce_epoch_on_existing=True,
            include_space_admission=True,
        )
        ep = epoch_info(conn, target_space_id, int(sp["current_epoch"]))
        if not ep or not label_set_readable(labels, set(ep["permitted_label_ids"])):
            raise HTTPException(403, "memory labels exceed target room scope")
        snap_labels = list(labels)
        snap_epoch = int(sp["current_epoch"])
        t_scope = "space"
        t_space = target_space_id
        peer_cnt = conn.execute(
            """select count(*)::int as n from space_member sm
               join principal p on p.principal_id = sm.principal_id
               where sm.space_id = %s and p.active and not p.is_service and sm.principal_id <> %s""",
            (target_space_id, actor),
        ).fetchone()["n"]
        if target_authority == "directive" and peer_cnt > 0:
            stages = [{"stage": 0, "kind": "room_peer", "label": "Second room member", "status": "pending"}]
            allow_self = False
        elif peer_cnt == 0 or target_authority == "data":
            act_as(conn, actor)
            new_mid = new_id("mem")
            inserted = conn.execute(
                """
                insert into memory (
                  memory_id, space_id, epoch, label_ids, title, body, created_by, pinned, untrusted,
                  scope, owner_id, division_id, kind, authority, status, subject_key, keywords,
                  version, origin, updated_by
                )
                values (%s, %s, %s, %s, %s, %s, %s, true, %s, 'space', null, null, %s, %s, 'active', %s, %s, 1, 'published', %s)
                returning *
                """,
                (
                    new_mid,
                    target_space_id,
                    int(sp["current_epoch"]),
                    labels,
                    mem["title"],
                    mem["body"],
                    actor,
                    snap_untrusted,
                    mem["kind"],
                    target_authority,
                    mem.get("subject_key") or "",
                    list(mem.get("keywords") or []),
                    actor,
                ),
            ).fetchone()
            _record_version(conn, dict(inserted), edited_by=actor, change_note=f"Published from {memory_id}")
            _copy_source_evidence(conn, memory_id, new_mid)
            add_memory_evidence(
                conn,
                memory_id=new_mid,
                kind="publish",
                space_id=target_space_id,
                speaker_id=actor,
                quote=f"Published from {memory_id}",
                label_ids=labels,
            )
            hub.publish_space_event(
                target_space_id,
                "memory",
                epoch=int(sp["current_epoch"]),
                vis_epoch=int(sp["current_epoch"]),
                vis_labels=labels,
                conn=conn,
            )
            return {"applied_directly": True, "memory": dict(inserted)}

    elif request_kind == "publish_division":
        if not target_division_id:
            raise HTTPException(400, "target_division_id is required")
        div = conn.execute("select * from division where division_id = %s", (target_division_id,)).fetchone()
        if not div:
            raise HTTPException(404, "unknown division")
        if target_division_id not in member_divisions(conn, actor) and not can(
            conn, actor, "memory.manage", target_division_id
        ):
            raise HTTPException(403, "you do not belong to the target division")
        if mem.get("label_ids"):
            raise HTTPException(
                403,
                "Labelled or restricted memories cannot be published to a division. Create an unlabelled version first.",
            )
        if snap_untrusted:
            raise HTTPException(
                403,
                "Untrusted memories derived from external data cannot be published to a division.",
            )
        dlp_labels = classify_and_check_room_content(
            conn,
            space={
                "space_id": f"div_check_{target_division_id}",
                "kind": "division",
                "division_id": target_division_id,
                "admission": [],
            },
            actor=actor,
            texts=[mem["title"], mem["body"], *list(mem.get("keywords") or [])],
            existing_label_ids=[],
            epoch=0,
            enforce_actor=True,
            enforce_epoch=False,
            enforce_epoch_on_existing=False,
            include_space_admission=False,
        )
        if dlp_labels:
            raise HTTPException(
                403,
                "DLP classified restricted content in this memory; labelled memories cannot be published to a division.",
            )
        snap_labels = []
        snap_epoch = None
        t_scope = "division"
        t_div = target_division_id
        stages = [
            {
                "stage": 0,
                "kind": "permission",
                "id": "memory.manage",
                "label": f"{div['display_name']} memory manager",
                "status": "pending",
            }
        ]
        allow_self = False

    req_id = new_id("mcr")
    act_as(conn, actor)
    row = conn.execute(
        """
        insert into memory_change_request (
          request_id, request_kind, source_memory_id, source_scope,
          target_scope, target_space_id, target_division_id,
          target_authority, target_kind,
          snapshot_title, snapshot_body, snapshot_keywords, snapshot_subject_key,
          snapshot_sha256, snapshot_version, snapshot_label_ids, snapshot_epoch, snapshot_untrusted,
          rationale, requested_by,
          untrusted_source, stages, current_stage, allow_self_approve,
          reminder_hours, ttl_hours, status
        )
        values (
          %s, %s, %s, %s,
          %s, %s, %s,
          %s, %s,
          %s, %s, %s, %s,
          %s, %s, %s, %s, %s,
          %s, %s,
          %s, %s::jsonb, 0, %s,
          24, 168, 'pending'
        )
        returning *
        """,
        (
            req_id,
            request_kind,
            memory_id,
            mem["scope"],
            t_scope,
            t_space,
            t_div,
            target_authority,
            mem["kind"],
            mem["title"],
            mem["body"],
            list(mem.get("keywords") or []),
            mem.get("subject_key") or "",
            mem["body_sha256"],
            int(mem.get("version") or 1),
            snap_labels,
            snap_epoch,
            snap_untrusted,
            (rationale or "").strip()[:500],
            actor,
            snap_untrusted,
            json.dumps(stages),
            allow_self,
        ),
    ).fetchone()
    req_dict = dict(row)
    notify_memory_change_stage(conn, req_dict, reminder=False)
    return {"applied_directly": False, "request": req_dict}
