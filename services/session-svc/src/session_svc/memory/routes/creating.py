from __future__ import annotations

from typing import Any

from conclave_db import Database
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import can
from session_svc.access.viewer_access.rooms import require_active_principal, room_scope
from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.live.hub.live_hub import hub
from session_svc.memory.route_helpers import _enrich_memory_row, _require_memory_enabled
from session_svc.memory.schemas import UserMemoryCreateIn
from session_svc.memory.text_safety import (
    assert_no_secrets,
    clean_keywords,
    clean_memory_body,
    clean_memory_title,
    normalize_subject_key,
)
from session_svc.memory.versions import _record_version, add_memory_evidence
from session_svc.spaces.membership.acting_for import act_as


def add_creating_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/memories", status_code=201)
    def create_user_memory(body: UserMemoryCreateIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Human directly creates a personal, session, space, or division memory."""
        with db.tx() as conn:
            actor = require_active_principal(conn, body.actor)
            _require_memory_enabled(conn, body.actor, space_id=body.space_id)
            clean_title = clean_memory_title(body.title)
            clean_body = clean_memory_body(body.body)
            if not clean_body:
                raise HTTPException(400, "memory body cannot be empty")
            if not clean_title:
                clean_title = clean_memory_title(clean_body.splitlines()[0])[:90] or "Memory"
            subj = normalize_subject_key(body.subject_key)
            kws = clean_keywords(body.keywords)
            assert_no_secrets(clean_title, clean_body, *kws)

            scope = body.scope
            authority = body.authority
            space_id: str | None = None
            epoch_num: int | None = None
            owner_id: str | None = None
            division_id: str | None = None
            labels: list[int] = []
            shared_opt_in = False
            pinned = bool(body.pinned)

            if scope == "personal":
                owner_id = body.actor
                if subj:
                    dup = conn.execute(
                        "select 1 from memory where scope = 'personal' and owner_id = %s and subject_key = %s and status = 'active'",
                        (body.actor, subj),
                    ).fetchone()
                    if dup:
                        raise HTTPException(
                            409, "An active personal memory with this subject_key already exists."
                        )
                labels = classify_and_check_room_content(
                    conn,
                    space={"space_id": f"personal_{body.actor}", "kind": "personal", "admission": []},
                    actor=body.actor,
                    texts=[clean_title, clean_body, *kws],
                    existing_label_ids=[],
                    epoch=0,
                    enforce_actor=True,
                    enforce_epoch=False,
                    enforce_epoch_on_existing=False,
                    include_space_admission=False,
                )
                if body.shared_room_opt_in:
                    if authority != "directive" or labels:
                        raise HTTPException(
                            400,
                            "Only unlabelled personal directives may opt into shared rooms.",
                        )
                    shared_opt_in = True
                pinned = False
            elif scope == "session":
                if not body.space_id:
                    raise HTTPException(400, "space_id is required for session memory")
                sp, _min_ep, _mine = room_scope(conn, body.space_id, body.actor, not_member_status=403)
                if sp.get("closed_by"):
                    raise HTTPException(409, "this room is closed")
                if body.thread_root_id:
                    valid_tr = conn.execute(
                        "select 1 from message where message_id = %s and space_id = %s",
                        (body.thread_root_id, sp["space_id"]),
                    ).fetchone()
                    if not valid_tr:
                        raise HTTPException(400, "unknown thread_root_id for this space")
                if subj:
                    dup = conn.execute(
                        """select 1 from memory
                           where scope = 'session' and owner_id = %s and space_id = %s
                             and coalesce(thread_root_id, '') = coalesce(%s, '')
                             and subject_key = %s and status = 'active'""",
                        (body.actor, sp["space_id"], body.thread_root_id, subj),
                    ).fetchone()
                    if dup:
                        raise HTTPException(
                            409, "An active session memory with this subject_key already exists."
                        )
                space_id = sp["space_id"]
                epoch_num = int(sp["current_epoch"])
                owner_id = body.actor
                labels = classify_and_check_room_content(
                    conn,
                    space=sp,
                    actor=body.actor,
                    texts=[clean_title, clean_body, *kws],
                    existing_label_ids=[],
                    epoch=epoch_num,
                    enforce_actor=True,
                    enforce_epoch=True,
                    enforce_epoch_on_existing=False,
                    include_space_admission=True,
                )
                pinned = False
            elif scope == "space":
                if not body.space_id:
                    raise HTTPException(400, "space_id is required for space memory")
                sp, _min_ep, _mine = room_scope(conn, body.space_id, body.actor, not_member_status=403)
                if sp.get("closed_by"):
                    raise HTTPException(409, "this room is closed")
                space_id = sp["space_id"]
                epoch_num = int(sp["current_epoch"])
                if authority == "directive" and sp["kind"] != "personal":
                    peer_cnt = conn.execute(
                        """select count(*)::int as n from space_member sm
                           join principal p on p.principal_id = sm.principal_id
                           where sm.space_id = %s and p.active and not p.is_service and sm.principal_id <> %s""",
                        (space_id, body.actor),
                    ).fetchone()["n"]
                    if peer_cnt > 0:
                        raise HTTPException(
                            409,
                            "Creating a team-wide directive in a shared room requires a second member's confirmation. Save as a room note first, then request an upgrade to directive.",
                        )
                labels = classify_and_check_room_content(
                    conn,
                    space=sp,
                    actor=body.actor,
                    texts=[clean_title, clean_body, *kws],
                    existing_label_ids=[],
                    epoch=epoch_num,
                    enforce_actor=True,
                    enforce_epoch=True,
                    enforce_epoch_on_existing=False,
                    include_space_admission=True,
                )
                pinned = True
            elif scope == "division":
                if not body.division_id:
                    raise HTTPException(400, "division_id is required for division memory")
                div = conn.execute(
                    "select * from division where division_id = %s", (body.division_id,)
                ).fetchone()
                if not div:
                    raise HTTPException(404, "unknown division")
                if not can(conn, body.actor, "memory.manage", body.division_id):
                    raise HTTPException(
                        403,
                        "Only division memory managers can create division memories directly; submit a division publication request instead.",
                    )
                if authority == "directive":
                    raise HTTPException(
                        409,
                        "Division directives require governed publication with separation of duties and SHA-256 attestation. Create a personal or room memory and submit a division publication request.",
                    )
                dlp = classify_and_check_room_content(
                    conn,
                    space={
                        "space_id": f"div_check_{body.division_id}",
                        "kind": "division",
                        "division_id": body.division_id,
                        "admission": [],
                    },
                    actor=body.actor,
                    texts=[clean_title, clean_body, *kws],
                    existing_label_ids=[],
                    epoch=0,
                    enforce_actor=True,
                    enforce_epoch=False,
                    enforce_epoch_on_existing=False,
                    include_space_admission=False,
                )
                if dlp:
                    raise HTTPException(
                        403, "Labelled/DLP-classified content cannot be saved as a division memory."
                    )
                division_id = body.division_id
                pinned = False

            mid = new_id("mem")
            act_as(conn, body.actor)
            row = conn.execute(
                """
                insert into memory (
                  memory_id, space_id, epoch, label_ids, title, body, created_by, pinned, untrusted,
                  scope, owner_id, division_id, thread_root_id, kind, authority, status,
                  subject_key, keywords, version, shared_room_opt_in, origin, valid_until, updated_by
                )
                values (
                  %s, %s, %s, %s, %s, %s, %s, %s, false,
                  %s, %s, %s, %s, %s, %s, 'active',
                  %s, %s, 1, %s, 'human', %s, %s
                )
                returning *
                """,
                (
                    mid,
                    space_id,
                    epoch_num,
                    labels,
                    clean_title,
                    clean_body,
                    body.actor,
                    pinned,
                    scope,
                    owner_id,
                    division_id,
                    body.thread_root_id if scope == "session" else None,
                    body.kind,
                    authority,
                    subj,
                    kws,
                    shared_opt_in,
                    body.valid_until,
                    body.actor,
                ),
            ).fetchone()
            mem = dict(row)
            _record_version(conn, mem, edited_by=body.actor, change_note="Created")
            add_memory_evidence(
                conn,
                memory_id=mid,
                kind="edit",
                space_id=space_id,
                speaker_id=body.actor,
                quote=clean_body[:400],
                label_ids=labels,
            )
            if scope == "space" and space_id:
                hub.publish_space_event(
                    space_id,
                    "memory",
                    epoch=int(epoch_num or 1),
                    vis_epoch=int(epoch_num or 1),
                    vis_labels=labels,
                    conn=conn,
                )
            return {**_enrich_memory_row(conn, mem, body.actor), "created_by_name": actor["display_name"]}
