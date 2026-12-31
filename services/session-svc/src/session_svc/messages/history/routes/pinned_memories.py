from __future__ import annotations

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException

from session_svc.access.permissions import can
from session_svc.access.viewer_access.rooms import room_scope
from session_svc.access.viewer_access.threads import message_visible_in_scope, thread_root_visible
from session_svc.calculators.house.delivery import text_with_notes
from session_svc.files.uploads.room_files import _room_file_min_epoch
from session_svc.governance.compliance.wall_crossings import expire_wall_crossings
from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.live.hub.live_hub import hub
from session_svc.messages.history.taint import MemoryIn, _clean_memory_title, _MemoryWriteCaller
from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership.lookups import _principal, _space
from session_svc.spaces.membership.task_context import _context_label_set, _task
from session_svc.spaces.membership.untrusted_reads import task_has_untrusted_reads


def add_pinned_memories_routes(router: APIRouter, db: Database) -> None:
    @router.post("/v1/spaces/{space_id}/memories")
    def create_memory(space_id: str, body: MemoryIn, _=_MemoryWriteCaller) -> dict:
        with db.tx() as conn:
            expire_wall_crossings(conn, space_id=space_id)
            space = _space(conn, space_id, for_update=False)
            creator = _principal(conn, body.created_by)
            if not creator.get("active", True):
                raise HTTPException(403, "account is inactive")
            from session_svc.features.evaluation import is_feature_enabled

            if not is_feature_enabled(conn, "memory", body.created_by, space_id=space_id):
                raise HTTPException(403, "Memory is disabled by feature flag policy.")
            mem = conn.execute(
                "select joined_epoch from space_member where space_id = %s and principal_id = %s",
                (space_id, body.created_by),
            ).fetchone()
            if not mem and not creator.get("is_service"):
                raise HTTPException(403, "not a member")
            mine = viewer_permitted(conn, body.created_by)
            labels = list(body.label_ids)
            task_id = body.task_id
            source_msg_id = body.source_message_id
            text_body = body.body.strip()
            title = _clean_memory_title(body.title)
            pin_untrusted = False
            pin_truncated = False

            if source_msg_id:
                src_msg = conn.execute(
                    "select * from message where message_id = %s and space_id = %s",
                    (source_msg_id, space_id),
                ).fetchone()
                min_ep = int(mem["joined_epoch"]) if (mem and space["kind"] == "private") else 0
                if not message_visible_in_scope(conn, space, min_ep, set(mine), src_msg):
                    raise HTTPException(404, "unknown message")
                src_body = src_msg.get("body") or {}
                if src_body.get("released") or src_body.get("no_reshare"):
                    raise HTTPException(
                        403,
                        "Compliance-released items marked no-reshare cannot be pinned into room context.",
                    )
                if task_id and src_msg.get("task_id") and task_id != src_msg["task_id"]:
                    raise HTTPException(400, "task_id does not match source_message_id")
                from session_svc.access.viewer_access.threads import effective_thread_visibility

                epoch, labels, _rid = effective_thread_visibility(
                    conn, space, epoch=int(src_msg["epoch"]), label_ids=labels, source_message=src_msg
                )
                task_id = src_msg.get("task_id")
                raw_text = text_with_notes(src_body).strip()
                pin_truncated = len(raw_text) > 4000
                text_body = raw_text[:4000]
                if not title:
                    said = str(src_body.get("text") or "").strip()
                    first_line = (said.splitlines()[0] if said else "Pinned answer").lstrip("#*•- ").strip()
                    title = _clean_memory_title(first_line)[:90] or "Pinned insight"
                if task_id:
                    st = conn.execute(
                        "select root_task_id from task where task_id = %s", (task_id,)
                    ).fetchone()
                    if st:
                        pin_untrusted = task_has_untrusted_reads(
                            conn, st["root_task_id"], exempt_history=True
                        )
                elif src_msg["kind"] == "agent":
                    pin_untrusted = True
            elif task_id:
                task = _task(conn, task_id)
                if task["space_id"] != space_id:
                    raise HTTPException(403, "task does not belong to this space")
                min_ep = int(mem["joined_epoch"]) if (mem and space["kind"] == "private") else 0
                if (mem and task["epoch"] < min_ep) or (
                    mem
                    and not thread_root_visible(conn, space, min_ep, set(mine), task.get("thread_root_id"))
                ):
                    raise HTTPException(404, "unknown task")
                from session_svc.access.viewer_access.threads import effective_thread_visibility

                prompt_lids: set[int] = set()
                for pm in conn.execute(
                    "select label_ids from message where task_id = %s and kind = 'task'",
                    (task["root_task_id"],),
                ).fetchall():
                    prompt_lids |= {int(x) for x in (pm.get("label_ids") or [])}
                epoch, labels, _rid = effective_thread_visibility(
                    conn,
                    space,
                    epoch=int(task["epoch"]),
                    label_ids=set(labels) | set(_context_label_set(conn, task)) | prompt_lids,
                    task=task,
                )
                pin_untrusted = task_has_untrusted_reads(conn, task["root_task_id"], exempt_history=True)
            else:
                epoch = int(space["current_epoch"])

            labels = classify_and_check_room_content(
                conn,
                space=space,
                actor=None if creator.get("is_service") else body.created_by,
                texts=[title, text_body],
                existing_label_ids=labels,
                epoch=epoch,
                enforce_actor=not creator.get("is_service"),
                enforce_epoch=True,
                enforce_epoch_on_existing=False,
                include_space_admission=True,
            )

            if not text_body:
                raise HTTPException(400, "memory body cannot be empty")
            from session_svc.memory.text_safety import assert_no_secrets
            from session_svc.memory.versions import _record_version, add_memory_evidence

            assert_no_secrets(title, text_body)
            if labels and not label_set_readable(labels, mine):
                raise HTTPException(403, "creator lacks required label entitlements")
            ep = epoch_info(conn, space_id, epoch)
            if not ep or not label_set_readable(labels, set(ep["permitted_label_ids"])):
                raise HTTPException(403, "memory labels exceed epoch scope")
            cur_ep = epoch_info(conn, space_id, int(space["current_epoch"]))
            if cur_ep and not label_set_readable(labels, set(cur_ep["permitted_label_ids"])):
                raise HTTPException(403, "memory labels exceed current room scope")

            memory_id = new_id("mem")
            conn.execute("select set_config('conclave.actor', %s, true)", (body.created_by,))
            row = conn.execute(
                """
                insert into memory (
                  memory_id, space_id, epoch, task_id, source_message_id, label_ids,
                  title, body, created_by, pinned, untrusted, truncated,
                  scope, kind, authority, status, origin, updated_by
                )
                values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'space', 'reference', 'data', 'active', 'human', %s)
                returning *
                """,
                (
                    memory_id,
                    space_id,
                    epoch,
                    task_id,
                    source_msg_id,
                    labels,
                    title,
                    text_body,
                    body.created_by,
                    body.pinned,
                    pin_untrusted,
                    pin_truncated,
                    body.created_by,
                ),
            ).fetchone()
            _record_version(conn, dict(row), edited_by=body.created_by, change_note="Pinned to room")
            add_memory_evidence(
                conn,
                memory_id=memory_id,
                kind="pin",
                space_id=space_id,
                message_id=source_msg_id,
                task_id=task_id,
                speaker_id=body.created_by,
                quote=text_body[:400],
                label_ids=labels,
            )
            hub.publish_space_event(
                space_id, "memory", epoch=epoch, vis_epoch=epoch, vis_labels=labels, conn=conn
            )
        out = {k: v for k, v in dict(row).items() if k != "tsv"}
        return {**out, "created_by_name": creator["display_name"]}

    @router.get("/v1/spaces/{space_id}/memories")
    def list_memories(
        space_id: str,
        viewer: str | None = None,
        epoch: int | None = None,
        limit: int = 50,
        _=EdgeOrCoreCaller,
    ) -> list[dict]:
        """Return only space memories whose label set is readable by the epoch (and active viewer if provided)."""
        with db.tx() as conn:
            if viewer:
                space, min_epoch, mine = room_scope(
                    conn, space_id, viewer, not_member_status=403, not_member_detail="not a member"
                )
                from session_svc.features.evaluation import is_feature_enabled

                if not is_feature_enabled(conn, "memory", viewer, space_id=space_id):
                    raise HTTPException(403, "Memory is disabled by feature flag policy.")
            else:
                expire_wall_crossings(conn, space_id=space_id)
                space = _space(conn, space_id, for_update=False)
                min_epoch = 0
                mine = None
            ep = epoch_info(conn, space_id, epoch if epoch is not None else space["current_epoch"])
            if not ep:
                raise HTTPException(404, "unknown epoch")
            permitted = set(ep["permitted_label_ids"])
            if mine is not None:
                permitted &= mine
            agent_min_epoch = _room_file_min_epoch(conn, space)
            rows = conn.execute(
                """
                select m.*, coalesce(p.display_name, m.created_by) as created_by_name
                from memory m
                left join principal p on p.principal_id = m.created_by
                where m.space_id = %s
                  and m.scope = 'space'
                  and m.status = 'active'
                  and m.epoch >= %s
                  and m.label_ids <@ %s::int[]
                order by m.created_at desc
                limit %s
                """,
                (space_id, min_epoch, sorted(permitted), max(1, min(limit, 200))),
            ).fetchall()
            return [
                {
                    **{k: v for k, v in dict(r).items() if k != "tsv"},
                    "agent_visible": (space["kind"] != "private" or int(r["epoch"]) >= agent_min_epoch),
                }
                for r in rows
                if label_set_readable(r["label_ids"], permitted)
            ]

    @router.delete("/v1/spaces/{space_id}/memories/{memory_id}")
    def delete_memory(space_id: str, memory_id: str, actor: str, _=EdgeOrCoreCaller) -> dict:
        with db.tx() as conn:
            space, min_epoch, mine = room_scope(
                conn, space_id, actor, not_member_status=404, not_member_detail="unknown memory"
            )
            from session_svc.features.evaluation import is_feature_enabled

            if not is_feature_enabled(conn, "memory", actor, space_id=space_id):
                raise HTTPException(403, "Memory is disabled by feature flag policy.")
            row = conn.execute(
                "select * from memory where memory_id = %s and space_id = %s and scope = 'space' and status = 'active'",
                (memory_id, space_id),
            ).fetchone()
            if not row or row["epoch"] < min_epoch or not label_set_readable(row["label_ids"], mine):
                raise HTTPException(404, "unknown memory")
            if space["kind"] == "division":
                div_id = space.get("division_id")
                can_unpin = row["created_by"] == actor or can(conn, actor, "content.moderate", div_id)
                if not can_unpin:
                    raise HTTPException(403, "only the author or a division admin can unpin this item")
            elif space["kind"] == "private" and row["created_by"] != actor:
                raise HTTPException(403, "only the author of this pin can unpin it in a private room")
            conn.execute("select set_config('conclave.actor', %s, true)", (actor,))
            conn.execute("delete from memory where memory_id = %s", (memory_id,))
            hub.publish_space_event(
                space_id,
                "memory",
                epoch=int(row["epoch"]),
                vis_epoch=int(row["epoch"]),
                vis_labels=list(row["label_ids"] or []),
                conn=conn,
            )
        return {"deleted": True, "memory_id": memory_id}
