"""Spaces, personal sessions, epochs, room membership, and barrier-safe invite checks."""

from __future__ import annotations

import json
from typing import Any, Literal

from conclave_contracts import EpochInfo
from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import authorize_join, groups_of, meets_admission, viewer_permitted
from conclave_service import EdgeOrCoreCaller, ServiceCaller, ServiceIdentity, new_id
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .bridge import disable_bindings_for_removed_member
from .compliance import expire_wall_crossings, has_active_wall_crossing
from .config_common import barrier_conflicts, is_valid_barrier
from .content_guard import check_text_dlp_global, validate_admission_complexity
from .epochs import epoch_info, members, settle_entitlements, start_new_epoch
from .file_text import copy_text
from .helpers import (
    _admit,
    _advisory_lock_key,
    _event,
    _principal,
    _space,
    _space_barriers,
    check_cross_division_room_allowed,
)
from .room_closing import closing_state
from .uploads import _division_upload_labels
from .viewer_access import message_visible_in_scope, require_active_principal, room_scope


class SpaceIn(BaseModel):
    kind: Literal["personal", "private", "division"]
    name: str
    created_by: str
    members: list[str] = Field(default_factory=list)
    admission: list[list[str]] = Field(
        default_factory=list, description="division only: alternatives of required groups"
    )
    barriers: list[str] = Field(
        default_factory=list, description="optional declared barrier classes for the space"
    )
    division_id: str | None = None
    label_mode: Literal["per_person", "strict"] | None = None
    space_id: str | None = None


class SpaceUpdateIn(BaseModel):
    actor: str
    name: str | None = Field(default=None, max_length=120)
    archived: bool | None = None


class SpaceForkIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    up_to_message_id: str = Field(min_length=1, max_length=120)
    name: str | None = Field(default=None, max_length=120)


class MemberIn(BaseModel):
    principal_id: str
    added_by: str


class CheckInviteIn(BaseModel):
    inviter: str
    candidate: str
    existing_members: list[str] = Field(default_factory=list)
    space_id: str | None = None


def open_personal_session(
    conn, owner: str, name: str, *, space_id: str | None = None, customized: bool = True, title_source: str = "user"
) -> dict:
    """A new session that only ``owner`` is in."""
    space_id = space_id or new_id("ps")
    conn.execute(
        """insert into space (space_id, kind, name, created_by, title_customized, title_source)
           values (%s, 'personal', %s, %s, %s, %s)""",
        (space_id, name, owner, customized, title_source),
    )
    space = _space(conn, space_id, for_update=True)
    _admit(conn, space, owner)
    conn.execute("insert into space_member values (%s, %s, 1)", (space_id, owner))
    info = start_new_epoch(conn, space, None)
    return {"space_id": space_id, "epoch": info["epoch"], "kind": "personal", "name": name}


def build_spaces_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/spaces/check-invite")
    def check_invite(body: CheckInviteIn, _=EdgeOrCoreCaller) -> dict:
        """Check Cedar barrier rules, deal-room admission, and cross-division room policy for a specific invite."""
        with db.tx() as conn:
            require_active_principal(conn, body.inviter)
            candidate = _principal(conn, body.candidate)
            if body.space_id:
                expire_wall_crossings(conn, space_id=body.space_id, principal_id=body.candidate)
                space = _space(conn, body.space_id)
                current_mems = members(conn, body.space_id)
                if body.inviter not in current_mems:
                    raise HTTPException(403, "inviter is not a member of this space")
                barriers = _space_barriers(conn, body.space_id)
                crossed = has_active_wall_crossing(conn, body.candidate, body.space_id)
                proposed = [*current_mems, body.candidate]
                admission = space.get("admission") or []
                qualifies = (not admission) or meets_admission(groups_of(conn, body.candidate), admission)
            else:
                # When starting a new room, check ONLY against the inviter (never arbitrary caller-supplied pairs).
                space = {"space_id": "new-room", "kind": "private", "barriers": []}
                inv = _principal(conn, body.inviter)
                barriers = list(inv.get("barriers") or ([] if not inv.get("barrier") else [inv["barrier"]]))
                crossed = False
                proposed = [body.inviter, body.candidate]
                qualifies = True
            decision = authorize_join(
                candidate,
                space,
                barriers,
                qualifies,
                has_wall_crossing=crossed,
                conflict_pairs=barrier_conflicts(conn),
            )
            if decision.allowed and space["kind"] == "private":
                cross_ok, cross_reason = check_cross_division_room_allowed(
                    conn, proposed, space_id=body.space_id
                )
                if not cross_ok:
                    return {"allowed": False, "reason": cross_reason, "wall_crossed": crossed}
        return {"allowed": decision.allowed, "reason": decision.reason, "wall_crossed": crossed}


    @router.post("/v1/spaces")
    def create_space(body: SpaceIn, caller: ServiceIdentity = EdgeOrCoreCaller) -> dict:
        if body.kind == "division" and caller.name in ("edge", "conclave-edge-api"):
            # Only setup jobs name the creator and the rules freely. People go through the route that checks their role.
            raise HTTPException(403, "division spaces are created by the division's administrators")
        if body.space_id and body.space_id.startswith("personal_"):
            raise HTTPException(400, "space_id cannot use the reserved personal_ prefix")
        if body.kind == "personal":
            extra_members = [m for m in body.members if m != body.created_by]
            if extra_members:
                raise HTTPException(400, "personal sessions cannot include other members")
            if body.admission:
                raise HTTPException(400, "personal sessions cannot have an admission policy")
            clean_name = (body.name or "").strip()[:120] or "New session"
            title_custom = clean_name.lower() not in ("new session", "my workspace")
            title_source = "user" if title_custom else "default"
            space_id = body.space_id or new_id("ps")
            with db.tx() as conn:
                if body.space_id and conn.execute(
                    "select 1 from space where space_id = %s", (space_id,)
                ).fetchone():
                    raise HTTPException(409, "space_id already exists")
                return open_personal_session(
                    conn, body.created_by, clean_name, space_id=space_id, customized=title_custom, title_source=title_source
                )

        if body.kind == "division" and (not body.admission or any(not alt for alt in body.admission)):
            raise HTTPException(400, "division space admission alternatives cannot be empty")
        if body.kind == "private" and body.admission:
            if any(not alt or any(not str(g).strip() for g in alt) for alt in body.admission):
                raise HTTPException(400, "private room admission alternatives cannot be empty")
        if any(not is_valid_barrier(b) for b in body.barriers):
            raise HTTPException(400, "invalid barrier compartment identifier")
        clean_admission = [sorted({str(g).strip() for g in alt if str(g).strip()}) for alt in body.admission]
        if clean_admission:
            validate_admission_complexity(clean_admission)
        space_id = body.space_id or new_id("sp")
        with db.tx() as conn:
            if body.space_id and conn.execute(
                "select 1 from space where space_id = %s", (space_id,)
            ).fetchone():
                raise HTTPException(409, "space_id already exists")
            initial_members = list(dict.fromkeys([body.created_by, *body.members]))
            # B3: settle entitlements for creator & ALL initial members in ONE sorted list lock!
            settle_entitlements(conn, initial_members)
            if body.kind == "private" and clean_admission:
                # P1-H8 / M3: strict-mode (explicit OR inherited from division/platform) private rooms cannot support
                # multi-alternative DNF admission.
                from conclave_labels import Mode
                from conclave_policy import effective_label_mode

                eff_mode = effective_label_mode(
                    conn, {"division_id": body.division_id, "label_mode": body.label_mode}
                )
                if eff_mode == Mode.STRICT and len(clean_admission) > 1:
                    raise HTTPException(
                        400,
                        "strict-mode private rooms support a single admission group clause; multiple alternatives are not permitted",
                    )
                wanted_groups = sorted({g for alt in clean_admission for g in alt})
                known_groups = {
                    r["group_id"]
                    for r in conn.execute(
                        "select group_id from acg_group where group_id = any(%s)", (wanted_groups,)
                    ).fetchall()
                }
                from .permissions import can

                is_barrier_mgr = can(conn, body.created_by, "barriers.manage")
                creator_groups = groups_of(conn, body.created_by) if not is_barrier_mgr else known_groups
                # L1 & P1-H5: Return identical neutral 403 for BOTH unknown groups and unheld groups
                # so non-compliance creators cannot probe either group existence OR deal membership!
                if (set(wanted_groups) - known_groups) or (not is_barrier_mgr and not (set(wanted_groups) <= creator_groups)):
                    raise HTTPException(
                        403,
                        {"error": "admission_denied", "reason": "invalid or unauthorized admission policy"},
                    )
            if body.kind == "private":
                cross_ok, cross_reason = check_cross_division_room_allowed(conn, initial_members)
                if not cross_ok:
                    raise HTTPException(403, {"error": "admission_denied", "reason": cross_reason})
            conn.execute(
                """insert into space (space_id, kind, name, created_by, admission, barriers, division_id, label_mode, title_customized, title_source)
                   values (%s, %s, %s, %s, %s, %s, %s, %s, true, 'user')""",
                (
                    space_id,
                    body.kind,
                    body.name,
                    body.created_by,
                    json.dumps(clean_admission),
                    body.barriers,
                    body.division_id,
                    body.label_mode,
                ),
            )
            space = _space(conn, space_id, for_update=True)
            for pid in initial_members:
                _admit(conn, space, pid)
                conn.execute("insert into space_member values (%s, %s, 1)", (space_id, pid))
            info = start_new_epoch(conn, space, None)
            # P2-H4: screen room name against group DLP patterns (after epoch exists so deal-room names pass inside their own deal room!).
            check_text_dlp_global(conn, actor=body.created_by, texts=[body.name], allowed_space=space)
            _event(conn, space_id, info["epoch"], f"Space created by {body.created_by}")
        return {"space_id": space_id, "epoch": info["epoch"]}


    @router.post("/v1/spaces/{space_id}/fork", status_code=201)
    def fork_space(space_id: str, body: SpaceForkIn, _=EdgeOrCoreCaller) -> dict:
        """Fork visible top-level messages, files, and pinned context up to `up_to_message_id` into a new personal session.

        Security invariants:
        * Actor must be an active current member of `space_id` and permitted to read `up_to_message_id`.
        * Private-room newcomers cannot copy pre-join epoch messages, files, or memories.
        * Compliance-released `no_reshare` items are never copied.
        * All copied messages, artifacts, and memories preserve full IFC `label_ids` (plus division admission labels
          when forking out of a division space) so no label laundering is possible.
        """
        with db.tx() as conn:
            source, min_epoch, mine = room_scope(conn, space_id, body.actor)
            target = conn.execute(
                "select * from message where message_id = %s and space_id = %s and thread_root_id is null",
                (body.up_to_message_id, space_id),
            ).fetchone()
            if not message_visible_in_scope(conn, source, min_epoch, mine, target):
                raise HTTPException(404, "unknown message")
            target_body = target["body"] if isinstance(target.get("body"), dict) else {}
            if target_body.get("released") or target_body.get("no_reshare"):
                raise HTTPException(403, "Compliance-released items marked no-reshare cannot be forked.")

            div_labels = _division_upload_labels(conn, source)
            if div_labels and not label_set_readable(div_labels, mine):
                raise HTTPException(403, "insufficient entitlements to fork this space")

            custom_name = (body.name or "").strip()[:120]
            if custom_name:
                clean_name = custom_name
                title_custom = True
                title_source = "user"
            else:
                clean_name = f"Diverged · {source['name']}"[:120]
                title_custom = False
                title_source = "default"

            new_space_id = new_id("ps")
            conn.execute("select set_config('conclave.actor', %s, true)", (body.actor,))
            conn.execute(
                """insert into space (space_id, kind, name, created_by, title_customized, title_source)
                   values (%s, 'personal', %s, %s, %s, %s)""",
                (new_space_id, clean_name, body.actor, title_custom, title_source),
            )
            new_space = _space(conn, new_space_id, for_update=True)
            _admit(conn, new_space, body.actor)
            conn.execute("insert into space_member values (%s, %s, 1)", (new_space_id, body.actor))
            info = start_new_epoch(conn, new_space, None)
            new_permitted = set(info["permitted_label_ids"])

            # Inherit the source space's verification mode so forking a required room never drops verification.
            from .send_gate import message_provenance_summary
            from .verification import room_modes

            src_vmodes = room_modes(conn, space_id)
            if src_vmodes["mode"] != "off":
                conn.execute(
                    """update space set verification_mode = %s, verification_changed_by = %s, verification_changed_at = now()
                       where space_id = %s""",
                    (src_vmodes["mode"], body.actor, new_space_id),
                )

            # 1. Copy visible, classification-ready artifacts up to target timestamp (B5/N1: never fork pending/failed!).
            src_artifacts = conn.execute(
                """
                select * from artifact
                where space_id = %s and epoch >= %s and created_at <= %s and deleted_at is null
                  and classification_state = 'ready'
                order by created_at asc, version asc, artifact_id asc
                """,
                (space_id, min_epoch, target["created_at"]),
            ).fetchall()
            old_art_to_new: dict[str, str] = {}
            old_series_to_new: dict[str, str] = {}
            for art in src_artifacts:
                art_labels = sorted(set(art["label_ids"] or []) | set(div_labels))
                if not label_set_readable(art_labels, new_permitted):
                    continue
                new_art_id = new_id("art")
                old_art_to_new[art["artifact_id"]] = new_art_id
                new_series_id = old_series_to_new.setdefault(art["series_id"], new_art_id)
                new_parent_id = old_art_to_new.get(art["parent_artifact_id"]) if art.get("parent_artifact_id") else None
                conn.execute(
                    """
                    insert into artifact (
                        artifact_id, space_id, epoch, task_id, label_ids, uri, kind, name, size_bytes,
                        uploaded_by, page_count, meta, series_id, version, parent_artifact_id,
                        title, mime_type, content_sha256, render_mode, inline_content,
                        classification_state, text_sha256, created_at
                    )
                    values (%s, %s, 1, null, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        new_art_id,
                        new_space_id,
                        art_labels,
                        art["uri"],
                        art["kind"],
                        art["name"],
                        art["size_bytes"],
                        art.get("uploaded_by"),
                        art.get("page_count"),
                        json.dumps(art.get("meta") or {}),
                        new_series_id,
                        int(art.get("version") or 1),
                        new_parent_id,
                        art.get("title") or art["name"],
                        art.get("mime_type") or "",
                        art.get("content_sha256") or "",
                        art.get("render_mode") or "",
                        art.get("inline_content"),
                        art.get("classification_state") or "ready",
                        art.get("text_sha256"),
                        art["created_at"],
                    ),
                )
                copy_text(conn, art["artifact_id"], new_art_id, new_space_id, 1)

            def _rewrite_artifact_refs(raw_list: Any) -> list[dict[str, Any]]:
                if not isinstance(raw_list, list):
                    return []
                out: list[dict[str, Any]] = []
                for item in raw_list:
                    if not isinstance(item, dict):
                        continue
                    aid = item.get("artifact_id")
                    if isinstance(aid, str) and aid in old_art_to_new:
                        mapped = {**item, "artifact_id": old_art_to_new[aid]}
                        if isinstance(item.get("series_id"), str) and item["series_id"] in old_series_to_new:
                            mapped["series_id"] = old_series_to_new[item["series_id"]]
                        out.append(mapped)
                return out

            # 2. Copy visible top-level messages up to (and including) up_to_message_id.
            src_msgs = conn.execute(
                """
                select m.*, coalesce(p.display_name, m.author) as author_name
                from message m
                left join principal p on p.principal_id = m.author
                where m.space_id = %s
                  and m.thread_root_id is null
                  and m.epoch >= %s
                  and (
                    m.created_at < %s
                    or (m.created_at = %s and m.message_id <= %s)
                  )
                  and m.kind in ('chat', 'task', 'agent')
                order by m.created_at asc, m.message_id asc
                """,
                (space_id, min_epoch, target["created_at"], target["created_at"], target["message_id"]),
            ).fetchall()

            task_prompts: dict[str, str] = {}
            for m in src_msgs:
                if m["kind"] == "task" and m.get("task_id") and isinstance(m.get("body"), dict):
                    p_txt = str(m["body"].get("prompt") or "").strip()
                    if p_txt:
                        task_prompts[m["task_id"]] = p_txt

            old_msg_to_new: dict[str, str] = {}
            for m in src_msgs:
                m_body = m["body"] if isinstance(m["body"], dict) else {}
                if m_body.get("released") or m_body.get("no_reshare"):
                    continue
                needs_ver, check_labels = message_provenance_summary(conn, m) if m["kind"] == "agent" else (False, set())
                m_labels = sorted(set(m["label_ids"] or []) | set(div_labels) | check_labels)
                if not label_set_readable(m_labels, new_permitted):
                    continue

                new_msg_id = new_id("msg")
                old_msg_to_new[m["message_id"]] = new_msg_id

                if m["kind"] == "task":
                    # Store copied task prompts as regular chat turns so they render cleanly without
                    # cross-space task lookups and seamlessly feed multi-turn history in the forked session.
                    prompt_text = str(m_body.get("prompt") or m_body.get("text") or "").strip()
                    new_body: dict[str, Any] = {
                        "text": prompt_text,
                        "author_name": m["author_name"],
                        "forked_from_space_id": space_id,
                        "forked_from_message_id": m["message_id"],
                    }
                    if m_body.get("role"):
                        new_body["role"] = m_body["role"]
                    rewritten_atts = _rewrite_artifact_refs(m_body.get("attachments"))
                    if rewritten_atts:
                        new_body["attachments"] = rewritten_atts
                    new_kind = "chat"
                elif m["kind"] == "agent":
                    new_body = {
                        k: v
                        for k, v in m_body.items()
                        if k
                        not in {
                            "playbook_id",
                            "playbook_run_id",
                            "previous_run_id",
                            "playbook_slug",
                            "playbook_name",
                            "playbook_diff",
                            "material_change",
                        }
                    }
                    if "artifacts" in new_body:
                        new_body["artifacts"] = _rewrite_artifact_refs(new_body.get("artifacts"))
                    if m.get("task_id") and m["task_id"] in task_prompts and not new_body.get("origin_prompt"):
                        new_body["origin_prompt"] = task_prompts[m["task_id"]]
                    new_body["forked_from_space_id"] = space_id
                    new_body["forked_from_message_id"] = m["message_id"]
                    new_body["untrusted"] = True
                    if src_vmodes["effective"] == "required" or needs_ver:
                        new_body["verification_required"] = True
                    new_kind = "agent"
                else:
                    new_body = {**m_body}
                    if "attachments" in new_body:
                        new_body["attachments"] = _rewrite_artifact_refs(new_body.get("attachments"))
                    if isinstance(new_body.get("artifact_id"), str):
                        if new_body["artifact_id"] in old_art_to_new:
                            new_body["artifact_id"] = old_art_to_new[new_body["artifact_id"]]
                        else:
                            new_body.pop("artifact_id", None)
                    new_body["author_name"] = new_body.get("author_name") or m["author_name"]
                    new_body["forked_from_space_id"] = space_id
                    new_body["forked_from_message_id"] = m["message_id"]
                    new_kind = "chat"

                conn.execute(
                    """
                    insert into message (message_id, space_id, epoch, author, kind, body, label_ids, task_id, created_at)
                    values (%s, %s, 1, %s, %s, %s, %s, null, %s)
                    """,
                    (
                        new_msg_id,
                        new_space_id,
                        m["author"],
                        new_kind,
                        json.dumps(new_body),
                        m_labels,
                        m["created_at"],
                    ),
                )

            # 3. Copy visible pinned room memories anchored to any copied message OR standalone notes created up to cutoff.
            #    H7: Restrict strictly to active space-scoped notes (never copy session/removed/candidate rows).
            copied_src_msg_ids = list(old_msg_to_new.keys())
            src_mems = conn.execute(
                """
                select * from memory
                where space_id = %s
                  and scope = 'space'
                  and status = 'active'
                  and epoch >= %s
                  and (
                    (source_message_id is not null and source_message_id = any(%s))
                    or (source_message_id is null and created_at <= %s)
                  )
                order by created_at asc
                """,
                (space_id, min_epoch, copied_src_msg_ids, target["created_at"]),
            ).fetchall()
            copied_mem_count = 0
            for mem_row in src_mems:
                mem_labels = sorted(set(mem_row["label_ids"] or []) | set(div_labels))
                if not label_set_readable(mem_labels, new_permitted):
                    continue
                new_mem_id = new_id("mem")
                mapped_src_msg = (
                    old_msg_to_new.get(mem_row["source_message_id"]) if mem_row.get("source_message_id") else None
                )
                conn.execute(
                    """
                    insert into memory (
                        memory_id, space_id, epoch, scope, kind, authority, status, task_id, source_message_id,
                        label_ids, title, body, created_by, pinned, untrusted, truncated, created_at
                    )
                    values (%s, %s, 1, 'space', %s, 'data', 'active', null, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        new_mem_id,
                        new_space_id,
                        mem_row.get("kind") or "reference",
                        mapped_src_msg,
                        mem_labels,
                        mem_row["title"],
                        mem_row["body"],
                        mem_row["created_by"],
                        bool(mem_row.get("pinned", True)),
                        bool(mem_row.get("untrusted", False)),
                        bool(mem_row.get("truncated", False)),
                        mem_row["created_at"],
                    ),
                )
                copied_mem_count += 1

            _event(
                conn,
                new_space_id,
                info["epoch"],
                f"Diverged from {source['name']} · {len(old_msg_to_new)} message{'s' if len(old_msg_to_new) != 1 else ''} carried over",
                kind_detail="forked",
                source_space_id=space_id,
                up_to_message_id=body.up_to_message_id,
            )

        return {
            "space_id": new_space_id,
            "epoch": info["epoch"],
            "kind": "personal",
            "name": clean_name,
            "copied_messages": len(old_msg_to_new),
            "copied_artifacts": len(old_art_to_new),
            "copied_memories": copied_mem_count,
            "source_space_id": space_id,
            "up_to_message_id": body.up_to_message_id,
        }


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
                # Serialize concurrent archive calls for the same owner so >= 1 active personal session always remains.
                conn.execute("select pg_advisory_xact_lock(%s)", (_advisory_lock_key(f"personal_archive:{body.actor}"),))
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
                # Cancel any active tasks and their pending approvals when archiving a session.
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
                from .live import hub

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
                                   where t.space_id = s.space_id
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
                # A run that waits for a person keeps task.status='running', so waiting takes precedence over working!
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
            # Expire any overdue wall-crossings in this space in real time (M9).
            expire_wall_crossings(conn, space_id=space_id)
            info = epoch_info(conn, space_id, epoch)
        if not info:
            raise HTTPException(404, "unknown epoch")
        return info


    @router.post("/v1/spaces/{space_id}/members")
    def add_member(space_id: str, body: MemberIn, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            expire_wall_crossings(conn, space_id=space_id, principal_id=body.principal_id)
            space = _space(conn, space_id, for_update=True)
            if space["kind"] == "personal":
                raise HTTPException(400, "personal spaces have one member")
            if conn.execute(
                "select 1 from space_member where space_id=%s and principal_id=%s", (space_id, body.principal_id)
            ).fetchone():
                return {"space_id": space_id, "epoch": space["current_epoch"], "changed": False}
            settle_entitlements(conn, [body.principal_id])
            _admit(conn, space, body.principal_id)
            if space["kind"] == "private":
                cross_ok, cross_reason = check_cross_division_room_allowed(
                    conn, [*members(conn, space_id), body.principal_id], space_id=space_id
                )
                if not cross_ok:
                    raise HTTPException(
                        403,
                        {
                            "error": "admission_denied",
                            "principal_id": body.principal_id,
                            "reason": cross_reason,
                        },
                    )
            name = _principal(conn, body.principal_id)["display_name"]
            if space["kind"] == "division":
                conn.execute(
                    "insert into space_member values (%s, %s, %s)",
                    (space_id, body.principal_id, space["current_epoch"]),
                )
                return {"space_id": space_id, "epoch": space["current_epoch"], "changed": False}
            conn.execute(
                "insert into space_member values (%s, %s, %s)",
                (space_id, body.principal_id, space["current_epoch"] + 1),
            )
            info = start_new_epoch(conn, space, "member_joined")
            _event(
                conn,
                space_id,
                info["epoch"],
                f"{name} joined · agents restarted for the people now here",
                kind_detail="member_joined",
                principal_id=body.principal_id,
            )
        return {"space_id": space_id, "epoch": info["epoch"], "changed": True}


    @router.delete("/v1/spaces/{space_id}/members/{principal_id}")
    def remove_member(space_id: str, principal_id: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            space = _space(conn, space_id, for_update=True)
            if space["kind"] == "personal":
                raise HTTPException(400, "cannot remove the sole owner of a personal session")
            conn.execute(
                "delete from space_member where space_id = %s and principal_id = %s", (space_id, principal_id)
            )
            disable_bindings_for_removed_member(conn, space_id, principal_id)
            from .viewer_access import cancel_member_work_in_space

            cancel_member_work_in_space(conn, space_id, principal_id)
            if space["kind"] == "division":
                from .live import hub

                hub.publish_space_event(space_id, "epoch", epoch=int(space["current_epoch"]), conn=conn)
                return {"space_id": space_id, "epoch": space["current_epoch"], "changed": False}
            info = start_new_epoch(conn, space, "member_left")
            _event(
                conn,
                space_id,
                info["epoch"],
                "Someone left · agents restarted for the people now here",
                kind_detail="member_left",
            )
        return {"space_id": space_id, "epoch": info["epoch"], "changed": True}

    return router
