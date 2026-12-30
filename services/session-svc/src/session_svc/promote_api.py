"""Governed same-room promotion of pre-join private-room items into the current epoch.

When a new person joins a private room, prior messages, files, grids, diagrams, calculators, and memories
stay behind the newcomer's ``joined_epoch`` boundary. Instead of forcing members to download and re-upload
files (which breaks provenance and risks stripping labels), an existing member who can see an item may
explicitly promote it into ``space.current_epoch``.

Security invariants:
* Private rooms only; the space row is locked ``FOR UPDATE`` before checking the current epoch so no one
  can join concurrently during the flow check (zero TOCTOU).
* Every promoted item undergoes full transitive label collection, compliance ``no_reshare`` checks,
  verification checks (for agent answers), and live deal/group content classification before being checked
  against ``space.current_epoch``'s ``permitted_label_ids``.
* Blocked promotions return a neutral 403 that never reveals which member, group, or deal caused the block.
* Every promotion writes an immutable WORM ``audit_event`` (``stream = 'room_promote'``) and preserves
  append-only ``grid_answer`` immutability by inserting promoted copies rather than updating answers.
"""

from __future__ import annotations

import json
from typing import Any, Literal

from conclave_db import Database
from conclave_labels import label_set_readable
from conclave_service import EdgeOrCoreCaller, new_id
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .content_guard import classify_and_check_room_content, extract_text_values
from .epochs import epoch_info
from .grid_read import open_grid
from .grid_runs import stop as stop_grid_runs
from .helpers import _context_label_set, _principal
from .live import hub
from .send_gate import message_provenance_details, require_verified_message
from .uploads import _room_file_min_epoch
from .viewer_access import effective_thread_visibility, room_scope, visible_artifact, visible_message

PROMOTE_BLOCKED_REASON = "Not everyone in this room can access everything this item uses."


class PromoteIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    kind: Literal["artifact", "message", "thread", "grid", "memory"]
    item_id: str = Field(min_length=1, max_length=120)


def _raise_promote_blocked() -> None:
    raise HTTPException(
        403,
        {
            "error": "promote_blocked",
            "reason": PROMOTE_BLOCKED_REASON,
        },
    )


def _check_labels_for_promote(
    conn,
    *,
    space: dict,
    actor: str,
    cur_ep: int,
    permitted: set[int],
    texts: list[str],
    sensitivity_labels: list[str],
    existing_label_ids: set[int],
) -> list[int]:
    try:
        labels = classify_and_check_room_content(
            conn,
            space=space,
            actor=actor,
            texts=texts,
            sensitivity_labels=sensitivity_labels,
            existing_label_ids=existing_label_ids,
            epoch=cur_ep,
            enforce_actor=True,
            enforce_epoch=True,
            include_space_admission=bool(space.get("admission")),
        )
    except HTTPException as exc:
        if exc.status_code == 403:
            _raise_promote_blocked()
        raise
    if not label_set_readable(labels, permitted):
        _raise_promote_blocked()
    return labels


def _collect_artifact_data(
    conn, art: dict, *, space_id: str, lock: bool = True, check_screened: bool = True
) -> tuple[dict, set[int], list[str], list[str], dict | None]:
    """Lock and re-read artifact (and any diagram live state) so concurrent reclassification or live edits cannot race (P1-C4, P1-H3, P1-H4)."""
    if lock:
        locked = conn.execute(
            "select * from artifact where artifact_id = %s for update", (art["artifact_id"],)
        ).fetchone()
        if not locked or locked.get("deleted_at") is not None:
            raise HTTPException(404, "unknown artifact")
        art = dict(locked)
    if check_screened:
        if (art.get("classification_state") or "ready") != "ready":
            raise HTTPException(
                409,
                "This file has not finished security screening and cannot be promoted yet.",
            )
        if not art.get("inline_content") and art.get("kind") not in ("diagram", "scenario"):
            ft = conn.execute(
                "select state from file_text where artifact_id = %s", (art["artifact_id"],)
            ).fetchone()
            if ft and ft["state"] in ("waiting", "reading"):
                raise HTTPException(
                    409,
                    "This file is still being read and cannot be promoted yet.",
                )
            if ft and ft["state"] in ("failed", "no_text"):
                raise HTTPException(
                    409,
                    "This file could not be fully screened for text and cannot be promoted.",
                )
            # L2: Agent-written binary files without any completed text extraction cannot be promoted unread.
            if ft is None:
                has_chunks = conn.execute(
                    "select 1 from space_file_chunk where artifact_id = %s limit 1", (art["artifact_id"],)
                ).fetchone()
                if not has_chunks:
                    raise HTTPException(
                        409,
                        "This binary file has not been extracted and screened for text and cannot be promoted.",
                    )
    labels: set[int] = {int(x) for x in (art.get("label_ids") or [])}
    meta = art.get("meta") if isinstance(art.get("meta"), dict) else {}
    if meta.get("released") or meta.get("no_reshare"):
        raise HTTPException(
            403,
            {
                "error": "promote_blocked",
                "reason": "Compliance-released items cannot be promoted to new members.",
            },
        )
    if art.get("task_id"):
        t = conn.execute("select * from task where task_id = %s", (art["task_id"],)).fetchone()
        root_tid = t["root_task_id"] if t else art["task_id"]
        if t:
            labels |= set(_context_label_set(conn, t))
        # P1-M / M5: Agent-authored artifacts (including subagent files!) must satisfy the verification gate
        # of their root task's delivered answer; refuse if verification is required and no verified answer exists.
        src_agent_msg = conn.execute(
            """select * from message
               where space_id = %s and kind = 'agent' and task_id = %s
               order by created_at desc limit 1""",
            (space_id, root_tid),
        ).fetchone()
        if src_agent_msg:
            require_verified_message(conn, src_agent_msg, target_space_id=space_id)
        else:
            from .verification import room_modes

            if room_modes(conn, space_id)["effective"] == "required":
                raise HTTPException(
                    409,
                    "Verification is required in this room before promoting agent-created files.",
                )
    texts: list[str] = [str(art.get("title") or ""), str(art.get("name") or "")]
    if art.get("inline_content"):
        texts.append(str(art["inline_content"]))
    # P1-H1: Scan ALL chunks with no 200-chunk cap.
    chunks = conn.execute(
        "select heading, text from space_file_chunk where artifact_id = %s order by ord",
        (art["artifact_id"],),
    ).fetchall()
    for ch in chunks:
        if ch.get("heading"):
            texts.append(ch["heading"])
        if ch.get("text"):
            texts.append(ch["text"])
    # P1-C4: If promoting a diagram, lock its live state, union live vis_labels, and scan ALL live element text!
    live_row: dict | None = None
    if art.get("kind") == "diagram" and art.get("series_id"):
        live = conn.execute(
            "select * from diagram_live_state where series_id = %s for update",
            (art["series_id"],),
        ).fetchone()
        if live:
            live_row = dict(live)
            labels |= {int(x) for x in (live_row.get("vis_labels") or [])}
            texts.extend(extract_text_values(live_row.get("elements")))
    raw_mips = meta.get("sensitivity_labels")
    mips = [str(x) for x in raw_mips if isinstance(x, str)] if isinstance(raw_mips, list) else []
    return art, labels, texts, mips, live_row


def _promote_artifact_row(conn, art: dict, *, cur_ep: int, labels: list[int], live_row: dict | None = None) -> None:
    aid = art["artifact_id"]
    # P1-H3: Monotonic SQL array union so concurrent label additions can never be overwritten.
    conn.execute(
        """update artifact
              set epoch = greatest(epoch, %s),
                  label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1)
            where artifact_id = %s""",
        (cur_ep, labels, aid),
    )
    conn.execute(
        "update space_file_chunk set epoch = %s where artifact_id = %s and epoch < %s",
        (cur_ep, aid, cur_ep),
    )
    if art.get("kind") == "diagram" and art.get("series_id"):
        conn.execute(
            """update diagram_live_state
                  set vis_epoch = greatest(vis_epoch, %s),
                      vis_labels = array(select distinct unnest(vis_labels || %s::int[]) order by 1),
                      updated_at = now()
                where series_id = %s and base_artifact_id = %s""",
            (cur_ep, labels, art["series_id"], aid),
        )


def _collect_message_data(
    conn, space: dict, msg: dict, actor: str
) -> tuple[dict, set[int], list[str], list[str], list[dict], set[str]]:
    # M2: Lock referenced attachment artifacts in ascending artifact_id order BEFORE locking `message`
    # so promote matches reclassify_artifact_content's lock order (artifact -> message) and never deadlocks!
    peek_body = msg.get("body") if isinstance(msg.get("body"), dict) else {}
    peek_aids = sorted(
        {
            str(att["artifact_id"])
            for att in (peek_body.get("attachments") or [])
            if isinstance(att, dict) and att.get("artifact_id")
        }
    )
    if peek_aids:
        conn.execute(
            "select artifact_id from artifact where artifact_id = any(%s) and space_id = %s order by artifact_id for update",
            (peek_aids, space["space_id"]),
        ).fetchall()
    # P1-H3: Lock and re-read message row after space & artifact locks.
    locked_msg = conn.execute(
        "select * from message where message_id = %s for update", (msg["message_id"],)
    ).fetchone()
    if not locked_msg:
        raise HTTPException(404, "unknown message")
    msg = dict(locked_msg)
    body = msg.get("body") if isinstance(msg.get("body"), dict) else {}
    if body.get("released") or body.get("no_reshare"):
        raise HTTPException(
            403,
            {
                "error": "promote_blocked",
                "reason": "Compliance-released items cannot be promoted to new members.",
            },
        )
    if msg["kind"] == "agent":
        require_verified_message(conn, msg, target_space_id=space["space_id"])
    _eff_ep, eff_labels, _rid = effective_thread_visibility(
        conn,
        space,
        epoch=int(msg["epoch"]),
        label_ids=msg.get("label_ids") or [],
        source_message=msg,
    )
    labels: set[int] = set(eff_labels)
    if msg["kind"] == "agent":
        _needs, _check_l, inherited = message_provenance_details(conn, msg)
        labels |= set(inherited)
    elif msg.get("task_id"):
        t = conn.execute("select * from task where task_id = %s", (msg["task_id"],)).fetchone()
        if t:
            labels |= set(_context_label_set(conn, t))
    # P1-M: Scan the ENTIRE message body JSON recursively (covers artifacts[].name, sources[].title, prompt, text, etc.).
    texts: list[str] = extract_text_values(body)
    mips: list[str] = []
    attached_arts: list[dict] = []
    removed_att_ids: set[str] = set()
    for att in body.get("attachments") or []:
        if not isinstance(att, dict) or not att.get("artifact_id"):
            continue
        aid = str(att["artifact_id"])
        raw_art = conn.execute(
            "select * from artifact where artifact_id = %s and space_id = %s for update",
            (aid, space["space_id"]),
        ).fetchone()
        if raw_art and raw_art.get("deleted_at") is not None:
            # Keep the removed attachment's labels so promotion flow-checking never weakens,
            # but do not promote the removed artifact and strip its stale card from the promoted message.
            _a_row, a_labels, _a_texts, _a_mips, _live = _collect_artifact_data(
                conn, dict(raw_art), space_id=space["space_id"], lock=False, check_screened=False
            )
            labels |= a_labels
            removed_att_ids.add(aid)
            continue
        art, _sp, _mine = visible_artifact(conn, aid, actor, space_id=space["space_id"])
        locked_art, a_labels, a_texts, a_mips, _live = _collect_artifact_data(
            conn, art, space_id=space["space_id"], lock=True, check_screened=True
        )
        labels |= a_labels
        texts.extend(a_texts)
        mips.extend(a_mips)
        attached_arts.append(locked_art)
    return msg, labels, texts, mips, attached_arts, removed_att_ids


def _strip_removed_attachments(body: Any, removed_ids: set[str]) -> dict[str, Any] | None:
    if not removed_ids or not isinstance(body, dict):
        return None
    atts = body.get("attachments")
    if not isinstance(atts, list):
        return None
    removed_atts = [a for a in atts if isinstance(a, dict) and str(a.get("artifact_id") or "") in removed_ids]
    kept = [a for a in atts if not (isinstance(a, dict) and str(a.get("artifact_id") or "") in removed_ids)]
    if len(kept) == len(atts):
        return None
    next_body = dict(body)
    if kept:
        next_body["attachments"] = kept
    else:
        next_body.pop("attachments", None)
        if removed_atts and all(a.get("kind") == "scenario" for a in removed_atts):
            next_body["removed_scenario_card"] = True
    return next_body


def build_promote_router(db: Database) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/spaces/{space_id}/promote")
    def promote_item(space_id: str, body: PromoteIn, _=EdgeOrCoreCaller) -> dict[str, Any]:
        """Promote a pre-join item in a private room into the current epoch after full IFC flow-checking."""
        import psycopg

        for attempt in range(3):
            try:
                return _promote_item_once(space_id, body)
            except psycopg.errors.DeadlockDetected:
                if attempt == 2:
                    raise

    def _promote_item_once(space_id: str, body: PromoteIn) -> dict[str, Any]:
        with db.tx() as conn:
            # P1-C5: Lock space FOR NO KEY UPDATE (never FOR UPDATE) so concurrent grid/diagram edits never deadlock!
            space = conn.execute(
                "select * from space where space_id = %s for no key update", (space_id,)
            ).fetchone()
            if not space:
                raise HTTPException(404, "unknown space")
            if space["kind"] != "private":
                raise HTTPException(400, "only private rooms have pre-join items to promote")
            if space.get("archived_at") is not None:
                raise HTTPException(409, "this room is closed or archived")
            # P1-H11: Check room_scope AFTER acquiring the space lock so a concurrently removed member cannot promote!
            _sp_ro, min_ep, mine = room_scope(
                conn, space_id, body.actor, not_member_status=403, not_member_detail="not a member"
            )

            cur_ep = int(space["current_epoch"])
            room_floor = _room_file_min_epoch(conn, space)
            cur_info = epoch_info(conn, space_id, cur_ep)
            permitted = set(cur_info["permitted_label_ids"]) if cur_info else set()
            conn.execute("select set_config('conclave.actor', %s, true)", (body.actor,))
            actor_row = _principal(conn, body.actor)

            promoted_ids: list[str] = []
            from_epoch = cur_ep
            final_labels: list[int] = []

            if body.kind == "artifact":
                art, _sp, _m = visible_artifact(conn, body.item_id, body.actor, space_id=space_id)
                art, labels, texts, mips, live_row = _collect_artifact_data(
                    conn, art, space_id=space_id, lock=True, check_screened=True
                )
                from_epoch = int(art["epoch"])
                if from_epoch >= cur_ep and from_epoch >= room_floor:
                    return {
                        "promoted": False,
                        "already_current": True,
                        "space_id": space_id,
                        "kind": body.kind,
                        "item_id": body.item_id,
                        "epoch": cur_ep,
                        "label_ids": sorted(art["label_ids"] or []),
                    }
                final_labels = _check_labels_for_promote(
                    conn,
                    space=space,
                    actor=body.actor,
                    cur_ep=cur_ep,
                    permitted=permitted,
                    texts=texts,
                    sensitivity_labels=mips,
                    existing_label_ids=labels,
                )
                _promote_artifact_row(conn, art, cur_ep=cur_ep, labels=final_labels, live_row=live_row)
                promoted_ids.append(art["artifact_id"])
                hub.publish_space_event(
                    space_id, "artifact", epoch=cur_ep, vis_epoch=cur_ep, vis_labels=final_labels, conn=conn
                )

            elif body.kind == "message":
                msg, msg_space, _m = visible_message(conn, body.item_id, body.actor)
                if msg_space["space_id"] != space_id:
                    raise HTTPException(404, "unknown message")
                if msg["kind"] not in ("chat", "agent", "task"):
                    raise HTTPException(400, "only chat, task, or agent messages can be promoted")
                if msg.get("thread_root_id"):
                    root = conn.execute(
                        "select epoch from message where message_id = %s and space_id = %s",
                        (msg["thread_root_id"], space_id),
                    ).fetchone()
                    if root and int(root["epoch"]) < room_floor:
                        raise HTTPException(
                            409,
                            "Promote the thread instead so replies remain attached to their conversation.",
                        )
                msg, labels, texts, mips, attached_arts, removed_att_ids = _collect_message_data(
                    conn, space, msg, body.actor
                )
                from_epoch = int(msg["epoch"])
                if from_epoch >= cur_ep and from_epoch >= room_floor:
                    return {
                        "promoted": False,
                        "already_current": True,
                        "space_id": space_id,
                        "kind": body.kind,
                        "item_id": body.item_id,
                        "epoch": cur_ep,
                        "label_ids": sorted(msg["label_ids"] or []),
                    }
                final_labels = _check_labels_for_promote(
                    conn,
                    space=space,
                    actor=body.actor,
                    cur_ep=cur_ep,
                    permitted=permitted,
                    texts=texts,
                    sensitivity_labels=mips,
                    existing_label_ids=labels,
                )
                for art in attached_arts:
                    if int(art["epoch"]) < cur_ep:
                        art_labels = sorted(set(art["label_ids"] or []) | set(final_labels))
                        _promote_artifact_row(conn, art, cur_ep=cur_ep, labels=art_labels)
                        promoted_ids.append(art["artifact_id"])
                cleaned_body = _strip_removed_attachments(msg.get("body"), removed_att_ids)
                if cleaned_body is not None:
                    conn.execute(
                        """update message
                              set epoch = greatest(epoch, %s),
                                  label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1),
                                  body = %s::jsonb
                            where message_id = %s""",
                        (cur_ep, final_labels, json.dumps(cleaned_body), msg["message_id"]),
                    )
                else:
                    conn.execute(
                        """update message
                              set epoch = greatest(epoch, %s),
                                  label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1)
                            where message_id = %s""",
                        (cur_ep, final_labels, msg["message_id"]),
                    )
                promoted_ids.append(msg["message_id"])

            elif body.kind == "thread":
                root, root_space, _m = visible_message(conn, body.item_id, body.actor)
                if root_space["space_id"] != space_id or root.get("thread_root_id") is not None:
                    raise HTTPException(404, "unknown thread")
                # R3-M-b: Lock ALL referenced attachment artifacts across the thread in ascending artifact_id
                # order BEFORE locking message rows, matching reclassify_artifact_content's lock order!
                peek_thread = conn.execute(
                    """select message_id, body from message
                       where space_id = %s and (message_id = %s or thread_root_id = %s)""",
                    (space_id, root["message_id"], root["message_id"]),
                ).fetchall()
                thread_aids = sorted(
                    {
                        str(att["artifact_id"])
                        for pm in peek_thread
                        if isinstance(pm.get("body"), dict)
                        for att in (pm["body"].get("attachments") or [])
                        if isinstance(att, dict) and att.get("artifact_id")
                    }
                )
                if thread_aids:
                    conn.execute(
                        "select artifact_id from artifact where artifact_id = any(%s) and space_id = %s order by artifact_id for update",
                        (thread_aids, space_id),
                    ).fetchall()
                all_msgs = conn.execute(
                    """select * from message
                       where space_id = %s and (message_id = %s or thread_root_id = %s)
                       order by created_at asc, message_id asc
                       for update""",
                    (space_id, root["message_id"], root["message_id"]),
                ).fetchall()
                from_epoch = min(int(m["epoch"]) for m in all_msgs)
                if from_epoch >= cur_ep and from_epoch >= room_floor:
                    return {
                        "promoted": False,
                        "already_current": True,
                        "space_id": space_id,
                        "kind": body.kind,
                        "item_id": body.item_id,
                        "epoch": cur_ep,
                        "label_ids": sorted({int(x) for m in all_msgs for x in (m["label_ids"] or [])}),
                    }
                combined_labels: set[int] = set()
                combined_texts: list[str] = []
                combined_mips: list[str] = []
                attached_by_id: dict[str, dict] = {}
                removed_by_msg: dict[str, set[str]] = {}
                locked_msgs: list[dict] = []
                for m in all_msgs:
                    # Every message in the thread must be visible to the promoter (never silently leak hidden replies).
                    if int(m["epoch"]) < min_ep or not label_set_readable(m["label_ids"], mine):
                        _raise_promote_blocked()
                    if m["kind"] in ("chat", "agent", "task"):
                        lm, ml, mt, mm, arts, rm_ids = _collect_message_data(conn, space, m, body.actor)
                        locked_msgs.append(lm)
                        combined_labels |= ml
                        combined_texts.extend(mt)
                        combined_mips.extend(mm)
                        if rm_ids:
                            removed_by_msg[lm["message_id"]] = rm_ids
                        for art in arts:
                            attached_by_id[art["artifact_id"]] = art
                    else:
                        locked_msgs.append(dict(m))
                        combined_labels |= set(m["label_ids"] or [])
                final_labels = _check_labels_for_promote(
                    conn,
                    space=space,
                    actor=body.actor,
                    cur_ep=cur_ep,
                    permitted=permitted,
                    texts=combined_texts,
                    sensitivity_labels=combined_mips,
                    existing_label_ids=combined_labels,
                )
                for art in attached_by_id.values():
                    if int(art["epoch"]) < cur_ep:
                        art_labels = sorted(set(art["label_ids"] or []) | set(final_labels))
                        _promote_artifact_row(conn, art, cur_ep=cur_ep, labels=art_labels)
                        promoted_ids.append(art["artifact_id"])
                for m in locked_msgs:
                    m_labels = sorted(set(m["label_ids"] or []) | set(final_labels))
                    cleaned_body = _strip_removed_attachments(m.get("body"), removed_by_msg.get(m["message_id"], set()))
                    if cleaned_body is not None:
                        conn.execute(
                            """update message
                                  set epoch = greatest(epoch, %s),
                                      label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1),
                                      body = %s::jsonb
                                where message_id = %s""",
                            (cur_ep, m_labels, json.dumps(cleaned_body), m["message_id"]),
                        )
                    else:
                        conn.execute(
                            """update message
                                  set epoch = greatest(epoch, %s),
                                      label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1)
                                where message_id = %s""",
                            (cur_ep, m_labels, m["message_id"]),
                        )
                    promoted_ids.append(m["message_id"])

            elif body.kind == "grid":
                # M2: Lock referenced grid artifacts in ascending artifact_id order BEFORE locking grid/grid_row
                # so promote matches reclassify_artifact_content's lock order (artifact -> grid_row) and never deadlocks!
                conn.execute(
                    """select artifact_id from artifact
                       where space_id = %s and artifact_id in (
                         select artifact_id from grid_row where grid_id = %s
                       )
                       order by artifact_id for update""",
                    (space_id, body.item_id),
                ).fetchall()
                grid, g_space, reader = open_grid(conn, body.item_id, body.actor, lock=True)
                if g_space["space_id"] != space_id:
                    raise HTTPException(404, "unknown grid")
                cols = conn.execute("select * from grid_column where grid_id = %s for update", (grid["grid_id"],)).fetchall()
                rows = conn.execute("select * from grid_row where grid_id = %s for update", (grid["grid_id"],)).fetchall()
                cells = conn.execute("select * from grid_cell where grid_id = %s for update", (grid["grid_id"],)).fetchall()
                all_epochs = [int(grid["epoch"]), *(int(c["epoch"]) for c in cols), *(int(r["epoch"]) for r in rows)]
                from_epoch = min(all_epochs)
                if from_epoch >= cur_ep and from_epoch >= room_floor:
                    return {
                        "promoted": False,
                        "already_current": True,
                        "space_id": space_id,
                        "kind": body.kind,
                        "item_id": body.item_id,
                        "epoch": cur_ep,
                        "label_ids": sorted(grid["label_ids"] or []),
                    }
                combined_labels = {int(x) for x in (grid["label_ids"] or [])}
                combined_texts: list[str] = [str(grid.get("title") or "")]
                combined_mips: list[str] = []
                row_arts: list[dict] = []
                for c in cols:
                    if int(c["epoch"]) < reader.floor or not label_set_readable(c["label_ids"], mine):
                        _raise_promote_blocked()
                    combined_labels |= set(c["label_ids"] or [])
                    combined_texts.extend(
                        [
                            str(c.get("title") or ""),
                            str(c.get("question") or ""),
                            str(c.get("guidance") or ""),
                            *extract_text_values(c.get("options")),
                            *extract_text_values(c.get("flag_rule")),
                        ]
                    )
                for r in rows:
                    if int(r["epoch"]) < reader.floor or not label_set_readable(r["label_ids"], mine):
                        _raise_promote_blocked()
                    combined_labels |= set(r["label_ids"] or [])
                    art = conn.execute(
                        "select * from artifact where artifact_id = %s and deleted_at is null for update",
                        (r["artifact_id"],),
                    ).fetchone()
                    if not art or int(art["epoch"]) < reader.floor or not label_set_readable(art["label_ids"], mine):
                        _raise_promote_blocked()
                    locked_art, a_labels, a_texts, a_mips, _live = _collect_artifact_data(
                        conn, dict(art), space_id=space_id, lock=False, check_screened=True
                    )
                    combined_labels |= a_labels
                    combined_texts.extend(a_texts)
                    combined_mips.extend(a_mips)
                    row_arts.append(locked_art)
                active_ans_ids = {
                    aid
                    for ce in cells
                    for aid in (ce.get("answer_id"), ce.get("correction_id"))
                    if aid
                }
                answers_by_id: dict[str, dict] = {}
                if active_ans_ids:
                    ans_rows = conn.execute(
                        "select * from grid_answer where answer_id = any(%s)", (sorted(active_ans_ids),)
                    ).fetchall()
                    for a in ans_rows:
                        if int(a["epoch"]) < reader.floor or not label_set_readable(a["label_ids"], mine):
                            _raise_promote_blocked()
                        combined_labels |= set(a["label_ids"] or [])
                        combined_texts.extend(
                            [
                                str(a.get("display") or ""),
                                str(a.get("reason") or ""),
                                str(a.get("question") or ""),
                                str(a.get("stated") or ""),
                                *extract_text_values(a.get("value")),
                                *extract_text_values(a.get("reasons")),
                            ]
                        )
                        combined_texts.extend(extract_text_values(a.get("evidence")))
                        answers_by_id[a["answer_id"]] = a
                for ce in cells:
                    combined_labels |= set(ce["label_ids"] or [])

                final_labels = _check_labels_for_promote(
                    conn,
                    space=space,
                    actor=body.actor,
                    cur_ep=cur_ep,
                    permitted=permitted,
                    texts=combined_texts,
                    sensitivity_labels=combined_mips,
                    existing_label_ids=combined_labels,
                )
                # P1-M (grid_runs.py:420): Cancel any in-flight grid runs started in an earlier epoch so they cannot
                # commit unchecked answers into the promoted grid's new epoch.
                stop_grid_runs(conn, db, grid)
                for art in row_arts:
                    if int(art["epoch"]) < cur_ep:
                        art_labels = sorted(set(art["label_ids"] or []) | set(final_labels))
                        _promote_artifact_row(conn, art, cur_ep=cur_ep, labels=art_labels)
                        promoted_ids.append(art["artifact_id"])
                conn.execute(
                    """update grid
                          set epoch = greatest(epoch, %s),
                              label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1),
                              updated_at = now()
                        where grid_id = %s""",
                    (cur_ep, final_labels, grid["grid_id"]),
                )
                conn.execute(
                    """update grid_column
                          set epoch = greatest(epoch, %s),
                              label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1),
                              updated_at = now()
                        where grid_id = %s""",
                    (cur_ep, final_labels, grid["grid_id"]),
                )
                conn.execute(
                    """update grid_row
                          set epoch = greatest(epoch, %s),
                              label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1),
                              changed_txid = pg_current_xact_id()
                        where grid_id = %s""",
                    (cur_ep, final_labels, grid["grid_id"]),
                )
                # Preserve append-only immutability on grid_answer while keeping original created_at,
                # standard `gan` ID prefix, and `promoted_from` lineage (P1-M).
                new_ans_id_map: dict[str, str] = {}
                for old_id, a in answers_by_id.items():
                    if int(a["epoch"]) >= cur_ep:
                        new_ans_id_map[old_id] = old_id
                        continue
                    promoted_ans_id = new_id("gan")
                    ans_labels = sorted(set(a["label_ids"] or []) | set(final_labels))
                    conn.execute(
                        """insert into grid_answer (
                             answer_id, grid_id, row_id, column_id, space_id, epoch, label_ids, attempt, kind,
                             question, stated, value, display, confidence, reasons, agent_flag, check_flag,
                             evidence, created_by, reason, task_id, created_at, promoted_from
                           ) values (
                             %s, %s, %s, %s, %s, %s, %s, %s, %s,
                             %s, %s, %s, %s, %s, %s, %s, %s,
                             %s, %s, %s, %s, %s, %s
                           )""",
                        (
                            promoted_ans_id,
                            a["grid_id"],
                            a["row_id"],
                            a["column_id"],
                            a["space_id"],
                            cur_ep,
                            ans_labels,
                            a["attempt"],
                            a["kind"],
                            a["question"],
                            a["stated"],
                            json.dumps(a["value"]) if a["value"] is not None else None,
                            a["display"],
                            a["confidence"],
                            a["reasons"] or [],
                            a["agent_flag"],
                            a["check_flag"],
                            json.dumps(a["evidence"] or []),
                            a["created_by"],
                            a["reason"],
                            a["task_id"],
                            a["created_at"],
                            old_id,
                        ),
                    )
                    new_ans_id_map[old_id] = promoted_ans_id
                for ce in cells:
                    next_ans = new_ans_id_map.get(ce["answer_id"], ce["answer_id"]) if ce.get("answer_id") else None
                    next_corr = (
                        new_ans_id_map.get(ce["correction_id"], ce["correction_id"])
                        if ce.get("correction_id")
                        else None
                    )
                    conn.execute(
                        """update grid_cell
                              set epoch = greatest(epoch, %s),
                                  label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1),
                                  answer_id = %s,
                                  correction_id = %s,
                                  changed_txid = pg_current_xact_id()
                            where row_id = %s and column_id = %s""",
                        (cur_ep, final_labels, next_ans, next_corr, ce["row_id"], ce["column_id"]),
                    )
                promoted_ids.append(grid["grid_id"])
                hub.publish_space_event(
                    space_id, "grid", epoch=cur_ep, vis_epoch=cur_ep, vis_labels=final_labels, conn=conn
                )

            elif body.kind == "memory":
                # R3-M-b: Lock source message (and its attachments) BEFORE locking memory, matching reclassify's
                # exact lock order (artifact -> message -> memory) so promote and screening never deadlock!
                peek_mem = conn.execute(
                    "select source_message_id from memory where memory_id = %s and space_id = %s",
                    (body.item_id, space_id),
                ).fetchone()
                if not peek_mem:
                    raise HTTPException(404, "unknown memory")
                src_m = None
                if peek_mem.get("source_message_id"):
                    peek_sm = conn.execute(
                        "select body from message where message_id = %s",
                        (peek_mem["source_message_id"],),
                    ).fetchone()
                    if peek_sm and isinstance(peek_sm.get("body"), dict):
                        sm_aids = sorted(
                            {
                                str(att["artifact_id"])
                                for att in (peek_sm["body"].get("attachments") or [])
                                if isinstance(att, dict) and att.get("artifact_id")
                            }
                        )
                        if sm_aids:
                            conn.execute(
                                "select artifact_id from artifact where artifact_id = any(%s) and space_id = %s order by artifact_id for update",
                                (sm_aids, space_id),
                            ).fetchall()
                    src_m = conn.execute(
                        "select * from message where message_id = %s for update", (peek_mem["source_message_id"],)
                    ).fetchone()
                mem_row = conn.execute(
                    "select * from memory where memory_id = %s and space_id = %s and scope = 'space' and status = 'active' for update",
                    (body.item_id, space_id),
                ).fetchone()
                if (
                    not mem_row
                    or int(mem_row["epoch"]) < min_ep
                    or not label_set_readable(mem_row["label_ids"], mine)
                ):
                    raise HTTPException(404, "unknown memory")
                mem_labels = set(mem_row["label_ids"] or [])
                if src_m:
                    if isinstance(src_m.get("body"), dict) and (
                        src_m["body"].get("released") or src_m["body"].get("no_reshare")
                    ):
                        raise HTTPException(
                            403,
                            {
                                "error": "promote_blocked",
                                "reason": "Compliance-released items cannot be promoted to new members.",
                            },
                        )
                    # P1-M: Re-check source message's current labels and verification state!
                    mem_labels |= set(src_m.get("label_ids") or [])
                    if src_m.get("kind") == "agent":
                        require_verified_message(conn, src_m, target_space_id=space_id)
                from_epoch = int(mem_row["epoch"])
                if from_epoch >= cur_ep and from_epoch >= room_floor:
                    return {
                        "promoted": False,
                        "already_current": True,
                        "space_id": space_id,
                        "kind": body.kind,
                        "item_id": body.item_id,
                        "epoch": cur_ep,
                        "label_ids": sorted(mem_row["label_ids"] or []),
                    }
                final_labels = _check_labels_for_promote(
                    conn,
                    space=space,
                    actor=body.actor,
                    cur_ep=cur_ep,
                    permitted=permitted,
                    texts=[str(mem_row.get("title") or ""), str(mem_row.get("body") or "")],
                    sensitivity_labels=[],
                    existing_label_ids=mem_labels,
                )
                conn.execute(
                    """update memory
                          set epoch = greatest(epoch, %s),
                              authority = 'data',
                              label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1)
                        where memory_id = %s""",
                    (cur_ep, final_labels, mem_row["memory_id"]),
                )
                promoted_ids.append(mem_row["memory_id"])
                hub.publish_space_event(
                    space_id, "memory", epoch=cur_ep, vis_epoch=cur_ep, vis_labels=final_labels, conn=conn
                )

            # WORM audit event + system notice in the room's current epoch.
            conn.execute(
                """insert into audit_event (stream, record_id, op, record)
                   values ('room_promote', %s, 'promote', %s)""",
                (
                    body.item_id,
                    json.dumps(
                        {
                            "space_id": space_id,
                            "kind": body.kind,
                            "item_id": body.item_id,
                            "actor": body.actor,
                            "from_epoch": from_epoch,
                            "to_epoch": cur_ep,
                            "label_ids": final_labels,
                            "promoted_ids": promoted_ids,
                        }
                    ),
                ),
            )
            notice_id = new_id("msg")
            actor_name = actor_row.get("display_name") or body.actor
            notice_body = {
                "text": f"{actor_name} promoted a {body.kind} into the current room.",
                "promoted_kind": body.kind,
                "promoted_id": body.item_id,
                "promoted_by": body.actor,
            }
            conn.execute(
                """insert into message (message_id, space_id, epoch, author, kind, body, label_ids)
                   values (%s, %s, %s, 'system', 'event', %s, %s)""",
                (notice_id, space_id, cur_ep, json.dumps(notice_body), final_labels),
            )
            hub.publish_space_event(
                space_id, "message", epoch=cur_ep, vis_epoch=cur_ep, vis_labels=final_labels, conn=conn
            )
            return {
                "promoted": True,
                "already_current": False,
                "space_id": space_id,
                "kind": body.kind,
                "item_id": body.item_id,
                "from_epoch": from_epoch,
                "epoch": cur_ep,
                "label_ids": final_labels,
                "promoted_count": len(promoted_ids),
                "notice_message_id": notice_id,
            }

    return router
