from __future__ import annotations

from typing import Any

from fastapi import HTTPException

from session_svc.access.viewer_access.messages import visible_artifact
from session_svc.access.viewer_access.threads import effective_thread_visibility
from session_svc.governance.content_guard.normalizing import extract_text_values
from session_svc.spaces.membership.task_context import _context_label_set
from session_svc.verification.send_gate.provenance import message_provenance_details, require_verified_message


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
        src_agent_msg = conn.execute(
            """select * from message
               where space_id = %s and kind = 'agent' and task_id = %s
               order by created_at desc limit 1""",
            (space_id, root_tid),
        ).fetchone()
        if src_agent_msg:
            require_verified_message(conn, src_agent_msg, target_space_id=space_id)
        else:
            from session_svc.verification.checks.settings import room_modes

            if room_modes(conn, space_id)["effective"] == "required":
                raise HTTPException(
                    409,
                    "Verification is required in this room before promoting agent-created files.",
                )
    texts: list[str] = [str(art.get("title") or ""), str(art.get("name") or "")]
    if art.get("inline_content"):
        texts.append(str(art["inline_content"]))
    chunks = conn.execute(
        "select heading, text from space_file_chunk where artifact_id = %s order by ord",
        (art["artifact_id"],),
    ).fetchall()
    for ch in chunks:
        if ch.get("heading"):
            texts.append(ch["heading"])
        if ch.get("text"):
            texts.append(ch["text"])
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


def _promote_artifact_row(
    conn, art: dict, *, cur_ep: int, labels: list[int], live_row: dict | None = None
) -> None:
    aid = art["artifact_id"]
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
