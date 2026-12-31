from __future__ import annotations

from typing import Any

from conclave_labels import label_set_readable
from conclave_service import new_id
from fastapi import HTTPException

from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.live.hub.live_hub import hub
from session_svc.memory.evidence_copies import _copy_source_evidence, _redact_snapshot
from session_svc.memory.versions import _record_version, add_memory_evidence
from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership.acting_for import act_as
from session_svc.spaces.membership.lookups import _space


def _cancel_on_apply_drift(conn, request_id: str, reason: str) -> dict[str, Any]:
    conn.execute(
        "update memory_change_request set status = 'cancelled', decision_reason = %s, updated_at = now() where request_id = %s",
        (reason, request_id),
    )
    return _redact_snapshot(conn, request_id)


def _room_labels(conn, cur, sp, merged_existing_labels):
    pub_labels = classify_and_check_room_content(
        conn,
        space=sp,
        actor=None,
        texts=[
            cur["snapshot_title"],
            cur["snapshot_body"],
            *list(cur.get("snapshot_keywords") or []),
        ],
        existing_label_ids=merged_existing_labels,
        epoch=int(sp["current_epoch"]),
        enforce_actor=False,
        enforce_epoch=True,
        enforce_epoch_on_existing=True,
        include_space_admission=True,
    )
    return pub_labels


def _publish_to_room(
    conn,
    request_id: str,
    actor: str,
    cur,
    applied_mid: str | None,
    snap_untrusted,
    sp,
    sp_id,
    src_untrusted,
    pub_labels,
) -> None:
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
            applied_mid,
            sp_id,
            int(sp["current_epoch"]),
            pub_labels,
            cur["snapshot_title"],
            cur["snapshot_body"],
            cur["requested_by"],
            bool(snap_untrusted or src_untrusted),
            cur["target_kind"],
            cur["target_authority"],
            cur["snapshot_subject_key"],
            list(cur.get("snapshot_keywords") or []),
            actor,
        ),
    ).fetchone()
    _record_version(conn, dict(inserted), edited_by=actor, change_note=f"Published to room ({request_id})")
    _copy_source_evidence(conn, cur.get("source_memory_id"), applied_mid)
    add_memory_evidence(
        conn,
        memory_id=applied_mid,
        kind="publish",
        space_id=sp_id,
        speaker_id=cur["requested_by"],
        quote=f"Published via {request_id}",
        label_ids=pub_labels,
    )
    hub.publish_space_event(
        sp_id,
        "memory",
        epoch=int(sp["current_epoch"]),
        vis_epoch=int(sp["current_epoch"]),
        vis_labels=pub_labels,
        conn=conn,
    )


def _division_dlp_labels(conn, cur, div_id):
    dlp = classify_and_check_room_content(
        conn,
        space={
            "space_id": f"div_check_{div_id}",
            "kind": "division",
            "division_id": div_id,
            "admission": [],
        },
        actor=None,
        texts=[cur["snapshot_title"], cur["snapshot_body"], *list(cur.get("snapshot_keywords") or [])],
        existing_label_ids=[],
        epoch=0,
        enforce_actor=False,
        enforce_epoch=False,
        enforce_epoch_on_existing=False,
        include_space_admission=False,
    )
    return dlp


def _publish_to_division(conn, request_id: str, actor: str, cur, applied_mid: str | None, div_id) -> None:
    inserted = conn.execute(
        """
            insert into memory (
              memory_id, space_id, epoch, label_ids, title, body, created_by, pinned, untrusted,
              scope, owner_id, division_id, kind, authority, status, subject_key, keywords,
              version, origin, updated_by
            )
            values (%s, null, null, '{}', %s, %s, %s, false, false, 'division', null, %s, %s, %s, 'active', %s, %s, 1, 'published', %s)
            returning *
            """,
        (
            applied_mid,
            cur["snapshot_title"],
            cur["snapshot_body"],
            cur["requested_by"],
            div_id,
            cur["target_kind"],
            cur["target_authority"],
            cur["snapshot_subject_key"],
            list(cur.get("snapshot_keywords") or []),
            actor,
        ),
    ).fetchone()
    _record_version(
        conn, dict(inserted), edited_by=actor, change_note=f"Published to division ({request_id})"
    )
    _copy_source_evidence(conn, cur.get("source_memory_id"), applied_mid)
    add_memory_evidence(
        conn,
        memory_id=applied_mid,
        kind="publish",
        speaker_id=cur["requested_by"],
        quote=f"Published to division {div_id} via {request_id}",
    )


def apply_memory_change_in_tx(conn, request_id: str, *, actor: str = "system") -> dict[str, Any]:
    row = conn.execute(
        "select * from memory_change_request where request_id = %s for update",
        (request_id,),
    ).fetchone()
    if not row:
        raise HTTPException(404, "unknown memory change request")
    cur = dict(row)
    if cur["status"] == "applied":
        return cur
    if cur["status"] != "approved":
        raise HTTPException(409, f"cannot apply request in status {cur['status']}")

    act_as(conn, actor)
    conn.execute("select set_config('conclave.system_memory_op', '1', true)")
    kind = cur["request_kind"]
    applied_mid: str | None = None
    snap_labels = sorted(set(cur.get("snapshot_label_ids") or []))
    snap_untrusted = bool(cur.get("snapshot_untrusted", False))

    if kind == "remove_active":
        mid = cur.get("source_memory_id")
        mem = (
            conn.execute("select * from memory where memory_id = %s for update", (mid,)).fetchone()
            if mid
            else None
        )
        if not mem or mem["status"] != "active" or mem["body_sha256"] != cur["snapshot_sha256"]:
            return _cancel_on_apply_drift(
                conn, request_id, "source memory changed or removed before removal approval"
            )
        conn.execute(
            "update memory set status = 'removed', updated_at = now(), updated_by = %s where memory_id = %s",
            (actor, mid),
        )
        conn.execute("delete from memory_embedding where memory_id = %s", (mid,))
        if mem["scope"] == "space" and mem.get("space_id"):
            hub.publish_space_event(
                mem["space_id"],
                "memory",
                epoch=int(mem.get("epoch") or 1),
                vis_epoch=int(mem.get("epoch") or 1),
                vis_labels=list(mem.get("label_ids") or []),
                conn=conn,
            )
        applied_mid = mid

    elif kind == "upgrade_room_directive":
        mid = cur.get("source_memory_id")
        mem = (
            conn.execute("select * from memory where memory_id = %s for update", (mid,)).fetchone()
            if mid
            else None
        )
        if (
            not mem
            or mem["status"] != "active"
            or mem["body_sha256"] != cur["snapshot_sha256"]
            or bool(mem.get("untrusted", False))
            or snap_untrusted
            or sorted(set(mem.get("label_ids") or [])) != snap_labels
        ):
            return _cancel_on_apply_drift(
                conn, request_id, "source memory changed, relabelled, or untrusted before approval"
            )
        sp = _space(conn, mem["space_id"], for_update=False) if mem.get("space_id") else None
        if not sp or sp.get("closed_by"):
            return _cancel_on_apply_drift(conn, request_id, "room unavailable or closed before approval")
        up = conn.execute(
            """update memory
               set authority = 'directive', version = version + 1, updated_at = now(), updated_by = %s
               where memory_id = %s returning *""",
            (actor, mid),
        ).fetchone()
        _record_version(
            conn, dict(up), edited_by=actor, change_note=f"Approved room directive ({request_id})"
        )
        if mem.get("space_id"):
            hub.publish_space_event(
                mem["space_id"],
                "memory",
                epoch=int(mem.get("epoch") or 1),
                vis_epoch=int(mem.get("epoch") or 1),
                vis_labels=list(mem.get("label_ids") or []),
                conn=conn,
            )
        applied_mid = mid

    elif kind == "publish_space":
        sp_id = cur.get("target_space_id")
        sp = _space(conn, sp_id, for_update=False) if sp_id else None
        if not sp or sp.get("closed_by"):
            return _cancel_on_apply_drift(conn, request_id, "target room unavailable or closed")
        src_row = (
            conn.execute(
                "select * from memory where memory_id = %s for update", (cur["source_memory_id"],)
            ).fetchone()
            if cur.get("source_memory_id")
            else None
        )
        if not src_row or src_row["status"] != "active" or src_row["body_sha256"] != cur["snapshot_sha256"]:
            return _cancel_on_apply_drift(
                conn, request_id, "source memory changed or removed before approval"
            )
        src_labels = sorted(set(src_row.get("label_ids") or []))
        src_untrusted = bool(src_row.get("untrusted", False))
        if cur["target_authority"] == "directive" and (src_untrusted or snap_untrusted):
            return _cancel_on_apply_drift(
                conn, request_id, "untrusted source cannot be published as a room directive"
            )
        if src_untrusted != snap_untrusted or (set(src_labels) - set(snap_labels)):
            return _cancel_on_apply_drift(
                conn, request_id, "source memory labels or trust changed before approval"
            )
        merged_existing_labels = sorted(set(snap_labels) | set(src_labels))
        try:
            pub_labels = _room_labels(conn, cur, sp, merged_existing_labels)
        except HTTPException:
            return _cancel_on_apply_drift(conn, request_id, "memory labels exceed target room scope on apply")
        ep = epoch_info(conn, sp_id, int(sp["current_epoch"]))
        if not ep or not label_set_readable(pub_labels, set(ep["permitted_label_ids"])):
            return _cancel_on_apply_drift(conn, request_id, "memory labels exceed target room scope on apply")
        applied_mid = new_id("mem")
        _publish_to_room(
            conn, request_id, actor, cur, applied_mid, snap_untrusted, sp, sp_id, src_untrusted, pub_labels
        )

    elif kind == "publish_division":
        div_id = cur.get("target_division_id")
        div = (
            conn.execute("select 1 from division where division_id = %s", (div_id,)).fetchone()
            if div_id
            else None
        )
        if not div:
            return _cancel_on_apply_drift(conn, request_id, "target division no longer exists")
        src_row = (
            conn.execute(
                "select * from memory where memory_id = %s for update", (cur["source_memory_id"],)
            ).fetchone()
            if cur.get("source_memory_id")
            else None
        )
        if not src_row or src_row["status"] != "active" or src_row["body_sha256"] != cur["snapshot_sha256"]:
            return _cancel_on_apply_drift(
                conn, request_id, "source memory changed or removed before approval"
            )
        if src_row.get("label_ids") or snap_labels or src_row.get("untrusted") or snap_untrusted:
            return _cancel_on_apply_drift(
                conn,
                request_id,
                "source memory is now labelled or untrusted and cannot be published to a division",
            )
        dlp = _division_dlp_labels(conn, cur, div_id)
        if dlp:
            return _cancel_on_apply_drift(conn, request_id, "DLP detected restricted content on apply")
        applied_mid = new_id("mem")
        _publish_to_division(conn, request_id, actor, cur, applied_mid, div_id)

    updated = conn.execute(
        """
        update memory_change_request
        set status = 'applied',
            applied_memory_id = %s,
            applied_at = now(),
            updated_at = now()
        where request_id = %s
        returning *
        """,
        (applied_mid, request_id),
    ).fetchone()
    if cur.get("source_scope") in ("personal", "session") or kind == "remove_active":
        return _redact_snapshot(conn, request_id)
    return dict(updated)
