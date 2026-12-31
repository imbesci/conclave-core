from __future__ import annotations

import json
from typing import Any

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException

from session_svc.access.viewer_access.rooms import room_scope
from session_svc.access.viewer_access.threads import message_visible_in_scope
from session_svc.files.text.storage import copy_text
from session_svc.files.uploads.known_files import _division_upload_labels
from session_svc.spaces.epochs import start_new_epoch
from session_svc.spaces.membership.admission import _admit
from session_svc.spaces.membership.lookups import _space
from session_svc.spaces.membership.task_context import _event
from session_svc.spaces.schemas import SpaceForkIn


def add_forking_routes(router: APIRouter, db: Database) -> None:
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

            from session_svc.verification.checks.settings import room_modes
            from session_svc.verification.send_gate.provenance import message_provenance_summary

            src_vmodes = room_modes(conn, space_id)
            if src_vmodes["mode"] != "off":
                conn.execute(
                    """update space set verification_mode = %s, verification_changed_by = %s, verification_changed_at = now()
                       where space_id = %s""",
                    (src_vmodes["mode"], body.actor, new_space_id),
                )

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
                new_parent_id = (
                    old_art_to_new.get(art["parent_artifact_id"]) if art.get("parent_artifact_id") else None
                )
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
                needs_ver, check_labels = (
                    message_provenance_summary(conn, m) if m["kind"] == "agent" else (False, set())
                )
                m_labels = sorted(set(m["label_ids"] or []) | set(div_labels) | check_labels)
                if not label_set_readable(m_labels, new_permitted):
                    continue

                new_msg_id = new_id("msg")
                old_msg_to_new[m["message_id"]] = new_msg_id

                if m["kind"] == "task":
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
                    if (
                        m.get("task_id")
                        and m["task_id"] in task_prompts
                        and not new_body.get("origin_prompt")
                    ):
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
                    old_msg_to_new.get(mem_row["source_message_id"])
                    if mem_row.get("source_message_id")
                    else None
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
