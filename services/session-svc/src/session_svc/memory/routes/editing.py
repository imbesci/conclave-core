from __future__ import annotations

from typing import Any

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import can
from session_svc.access.viewer_access.rooms import require_active_principal
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings
from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.live.hub.live_hub import hub
from session_svc.memory.reading_rights import can_viewer_read_memory
from session_svc.memory.route_helpers import (
    _can_edit_memory,
    _division_barrier_ok,
    _enrich_memory_row,
    _require_memory_enabled,
)
from session_svc.memory.schemas import UserMemoryPatchIn
from session_svc.memory.text_safety import (
    assert_no_secrets,
    clean_keywords,
    clean_memory_body,
    clean_memory_title,
    normalize_subject_key,
)
from session_svc.memory.versions import _record_version, add_memory_evidence
from session_svc.spaces.membership.acting_for import act_as
from session_svc.spaces.membership.lookups import _space


def _load_editable_memory(memory_id: str, body: UserMemoryPatchIn, conn):
    person = require_active_principal(conn, body.actor)
    _require_memory_enabled(conn, body.actor)
    expire_wall_crossings(conn, principal_id=body.actor)
    row = conn.execute("select * from memory where memory_id = %s for update", (memory_id,)).fetchone()
    can_div_mgr = bool(
        row
        and row["scope"] == "division"
        and can(conn, body.actor, "memory.manage", division_id=row.get("division_id"))
        and _division_barrier_ok(conn, body.actor, str(row.get("division_id") or ""), person)
    )
    if not row or not (can_viewer_read_memory(conn, dict(row), body.actor) or can_div_mgr):
        raise HTTPException(404, "unknown memory")
    mem = dict(row)
    if not _can_edit_memory(conn, mem, body.actor):
        raise HTTPException(403, "not authorized to edit this memory")
    return mem


def _check_new_labels(body: UserMemoryPatchIn, conn, mem, new_title, new_body, new_authority, new_kws):
    new_labels = list(mem.get("label_ids") or [])
    if mem["scope"] == "division":
        dlp = classify_and_check_room_content(
            conn,
            space={
                "space_id": f"div_check_{mem['division_id']}",
                "kind": "division",
                "division_id": mem["division_id"],
                "admission": [],
            },
            actor=body.actor,
            texts=[new_title, new_body, *new_kws],
            existing_label_ids=[],
            epoch=0,
            enforce_actor=True,
            enforce_epoch=False,
            enforce_epoch_on_existing=False,
            include_space_admission=False,
        )
        if dlp:
            raise HTTPException(
                403, "DLP classified restricted content; division memories must stay unlabelled."
            )
        new_labels = []
    elif mem.get("space_id"):
        sp = _space(conn, mem["space_id"], for_update=False)
        new_labels = classify_and_check_room_content(
            conn,
            space=sp,
            actor=body.actor,
            texts=[new_title, new_body, *new_kws],
            existing_label_ids=new_labels,
            epoch=int(mem.get("epoch") or sp["current_epoch"]),
            enforce_actor=True,
            enforce_epoch=True,
            enforce_epoch_on_existing=False,
            include_space_admission=True,
        )
    else:
        new_labels = classify_and_check_room_content(
            conn,
            space={"space_id": f"personal_{body.actor}", "kind": "personal", "admission": []},
            actor=body.actor,
            texts=[new_title, new_body, *new_kws],
            existing_label_ids=new_labels,
            epoch=0,
            enforce_actor=True,
            enforce_epoch=False,
            enforce_epoch_on_existing=False,
            include_space_admission=False,
        )
    return new_authority, new_labels


def _check_new_content(
    memory_id: str,
    body: UserMemoryPatchIn,
    conn,
    mem,
    new_title,
    new_body,
    new_authority,
    new_subj,
    new_kws,
    new_status,
    content_changed,
):
    if (
        mem["scope"] == "division"
        and new_authority == "directive"
        and (mem["authority"] != "directive" or content_changed)
    ):
        raise HTTPException(
            409,
            "Division directives cannot be created or rewritten unilaterally. Submit an updated division publication request for peer approval.",
        )

    if mem["scope"] == "space" and mem.get("space_id"):
        sp = _space(conn, mem["space_id"], for_update=False)
        if sp["kind"] != "personal":
            peer_cnt = conn.execute(
                """select count(*)::int as n from space_member sm
                           join principal p on p.principal_id = sm.principal_id
                           where sm.space_id = %s and p.active and not p.is_service and sm.principal_id <> %s""",
                (sp["space_id"], body.actor),
            ).fetchone()["n"]
            if peer_cnt > 0:
                if new_authority == "directive" and mem["authority"] != "directive":
                    raise HTTPException(
                        409,
                        "Upgrading a shared-room note to a team-wide directive requires a second member's confirmation via /publish.",
                    )
                if mem["authority"] == "directive" and content_changed:
                    new_authority = "data"

    if new_status == "active" and new_subj and mem["scope"] in ("personal", "session"):
        if mem["scope"] == "personal":
            dup = conn.execute(
                "select 1 from memory where scope = 'personal' and owner_id = %s and subject_key = %s and status = 'active' and memory_id <> %s",
                (mem["owner_id"], new_subj, memory_id),
            ).fetchone()
        else:
            dup = conn.execute(
                """select 1 from memory where scope = 'session' and owner_id = %s and space_id = %s
                           and coalesce(thread_root_id, '') = coalesce(%s, '') and subject_key = %s
                           and status = 'active' and memory_id <> %s""",
                (mem["owner_id"], mem["space_id"], mem.get("thread_root_id"), new_subj, memory_id),
            ).fetchone()
        if dup:
            raise HTTPException(409, "Another active memory already uses this subject_key.")

    return _check_new_labels(body, conn, mem, new_title, new_body, new_authority, new_kws)


def _finish_memory_edit(
    memory_id: str, body: UserMemoryPatchIn, conn, new_status, new_labels, updated
) -> dict[str, Any]:
    um = dict(updated)
    if new_status not in ("active", "candidate"):
        conn.execute("delete from memory_embedding where memory_id = %s", (memory_id,))
    _record_version(conn, um, edited_by=body.actor, change_note=body.change_note or "Edited")
    add_memory_evidence(
        conn,
        memory_id=memory_id,
        kind="edit",
        space_id=um.get("space_id"),
        speaker_id=body.actor,
        quote=body.change_note or "User edited memory",
        label_ids=new_labels,
    )
    if um["scope"] == "space" and um.get("space_id"):
        hub.publish_space_event(
            um["space_id"],
            "memory",
            epoch=int(um.get("epoch") or 1),
            vis_epoch=int(um.get("epoch") or 1),
            vis_labels=new_labels,
            conn=conn,
        )
    return _enrich_memory_row(conn, um, body.actor)


def _get_memory_detail(memory_id: str, viewer: str, db: Database) -> dict[str, Any]:
    with db.tx() as conn:
        person = require_active_principal(conn, viewer)
        _require_memory_enabled(conn, viewer)
        expire_wall_crossings(conn, principal_id=viewer)
        row = conn.execute(
            """
                select m.*, coalesce(p.display_name, m.created_by) as created_by_name,
                       d.display_name as division_name, s.name as space_name,
                       coalesce(u.hit_count, 0) as hit_count, u.last_used_at
                from memory m
                left join principal p on p.principal_id = m.created_by
                left join division d on d.division_id = m.division_id
                left join space s on s.space_id = m.space_id
                left join memory_usage u on u.memory_id = m.memory_id
                where m.memory_id = %s
                """,
            (memory_id,),
        ).fetchone()
        can_div_mgr = bool(
            row
            and row["scope"] == "division"
            and can(conn, viewer, "memory.manage", division_id=row.get("division_id"))
            and _division_barrier_ok(conn, viewer, str(row.get("division_id") or ""), person)
        )
        if not row or not (can_viewer_read_memory(conn, dict(row), viewer) or can_div_mgr):
            raise HTTPException(404, "unknown memory")
        mem = dict(row)
        is_editor = _can_edit_memory(conn, mem, viewer)
        if mem["status"] not in ("active", "candidate") and not is_editor:
            raise HTTPException(404, "unknown memory")
        show_provenance = is_editor or (mem.get("owner_id") == viewer)
        evidence = (
            [
                dict(e)
                for e in conn.execute(
                    """select e.*, s.name as space_name, coalesce(p.display_name, e.speaker_id) as speaker_name
                           from memory_evidence e
                           left join space s on s.space_id = e.space_id
                           left join principal p on p.principal_id = e.speaker_id
                           where e.memory_id = %s
                           order by e.created_at desc limit 50""",
                    (memory_id,),
                ).fetchall()
            ]
            if show_provenance
            else []
        )
        versions = (
            [
                dict(v)
                for v in conn.execute(
                    """select v.*, coalesce(p.display_name, v.edited_by) as edited_by_name
                           from memory_version v
                           left join principal p on p.principal_id = v.edited_by
                           where v.memory_id = %s
                           order by v.version desc limit 20""",
                    (memory_id,),
                ).fetchall()
            ]
            if show_provenance
            else []
        )
        shares = []
        if mem.get("owner_id") == viewer:
            shares = [
                dict(sh)
                for sh in conn.execute(
                    """select sh.*, coalesce(p.display_name, sh.recipient_id) as recipient_name
                           from memory_share sh
                           left join principal p on p.principal_id = sh.recipient_id
                           where sh.memory_id = %s and sh.status <> 'revoked'
                           order by sh.updated_at desc""",
                    (memory_id,),
                ).fetchall()
            ]
        pending_reqs = (
            [
                dict(r)
                for r in conn.execute(
                    """select request_id, request_kind, status, target_scope, target_division_id, target_space_id,
                                  target_authority, untrusted_source, rationale, created_at
                           from memory_change_request
                           where source_memory_id = %s and status = 'pending'
                           order by created_at desc""",
                    (memory_id,),
                ).fetchall()
            ]
            if show_provenance
            else []
        )
        out = _enrich_memory_row(conn, mem, viewer)
        out["evidence"] = evidence
        out["versions"] = versions
        out["shares"] = shares
        out["pending_requests"] = pending_reqs
        return out


def _what_changes(body: UserMemoryPatchIn, mem, new_title, new_body, new_kind, new_subj, new_kws):
    new_valid_until = (
        None
        if body.clear_valid_until
        else (body.valid_until if body.valid_until is not None else mem.get("valid_until"))
    )

    content_changed = (
        (new_title != mem["title"])
        or (new_body != mem["body"])
        or (new_kind != mem["kind"])
        or (new_subj != mem["subject_key"])
        or (new_kws != list(mem.get("keywords") or []))
    )
    body_changed = (body.body is not None) and (new_body != mem["body"])
    return new_valid_until, content_changed, body_changed


def _lose_trusted_opt_in(body: UserMemoryPatchIn, mem, new_authority, new_opt_in, body_changed, new_labels):
    new_untrusted = (
        False
        if (body_changed and mem["scope"] in ("personal", "session", "space", "division"))
        else bool(mem.get("untrusted", False))
    )

    if new_opt_in and (
        mem["scope"] != "personal" or new_authority != "directive" or new_labels or new_untrusted
    ):
        if body.shared_room_opt_in is True:
            raise HTTPException(
                400,
                "Only unlabelled, trusted personal style directives may opt into shared rooms.",
            )
        new_opt_in = False
    return new_opt_in, new_untrusted


def _patch_user_memory(memory_id: str, body: UserMemoryPatchIn, db: Database) -> dict[str, Any]:
    with db.tx() as conn:
        mem = _load_editable_memory(memory_id, body, conn)

        new_title = clean_memory_title(body.title) if body.title is not None else mem["title"]
        new_body = clean_memory_body(body.body) if body.body is not None else mem["body"]
        if not new_body:
            raise HTTPException(400, "memory body cannot be empty")
        new_kind = body.kind or mem["kind"]
        new_authority = body.authority or mem["authority"]
        new_subj = (
            normalize_subject_key(body.subject_key) if body.subject_key is not None else mem["subject_key"]
        )
        new_kws = (
            clean_keywords(body.keywords) if body.keywords is not None else list(mem.get("keywords") or [])
        )
        assert_no_secrets(new_title, new_body, *new_kws)
        new_status = body.status or mem["status"]
        new_opt_in = (
            mem["shared_room_opt_in"] if body.shared_room_opt_in is None else bool(body.shared_room_opt_in)
        )
        new_valid_until, content_changed, body_changed = _what_changes(
            body, mem, new_title, new_body, new_kind, new_subj, new_kws
        )

        new_authority, new_labels = _check_new_content(
            memory_id,
            body,
            conn,
            mem,
            new_title,
            new_body,
            new_authority,
            new_subj,
            new_kws,
            new_status,
            content_changed,
        )

        new_opt_in, new_untrusted = _lose_trusted_opt_in(
            body, mem, new_authority, new_opt_in, body_changed, new_labels
        )

        act_as(conn, body.actor)
        updated = conn.execute(
            """
                    update memory
                    set title = %s,
                        body = %s,
                        kind = %s,
                        authority = %s,
                        subject_key = %s,
                        keywords = %s,
                        label_ids = %s,
                        shared_room_opt_in = %s,
                        valid_until = %s,
                        status = %s,
                        untrusted = %s,
                        version = version + 1,
                        updated_at = now(),
                        updated_by = %s
                    where memory_id = %s
                    returning *
                    """,
            (
                new_title,
                new_body,
                new_kind,
                new_authority,
                new_subj,
                new_kws,
                new_labels,
                new_opt_in,
                new_valid_until,
                new_status,
                new_untrusted,
                body.actor,
                memory_id,
            ),
        ).fetchone()
        return _finish_memory_edit(memory_id, body, conn, new_status, new_labels, updated)


def add_editing_routes(router: APIRouter, db: Database) -> None:
    @router.get("/v1/memories/{memory_id}")
    def get_memory_detail(memory_id: str, viewer: str, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Full memory record with provenance evidence ('Why Conclave saved this'), version history, shares, and usage."""
        return _get_memory_detail(memory_id, viewer, db)

    @router.patch("/v1/memories/{memory_id}")
    def patch_user_memory(memory_id: str, body: UserMemoryPatchIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Update a memory in place (with versioning, DLP, secret checks, and 4-eyes / SoD directive guards)."""
        return _patch_user_memory(memory_id, body, db)
