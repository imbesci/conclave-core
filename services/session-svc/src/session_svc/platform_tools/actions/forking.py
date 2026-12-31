from __future__ import annotations

import json
from typing import Annotated, Any

from conclave_labels import label_set_readable
from conclave_service import new_id
from fastapi import HTTPException
from pydantic import BeforeValidator, StringConstraints

from session_svc.access.viewer_access.rooms import room_scope
from session_svc.access.viewer_access.threads import message_visible_in_scope
from session_svc.files.text.storage import copy_text
from session_svc.files.uploads.known_files import _division_upload_labels
from session_svc.platform_tools.actions.common import ShortStr
from session_svc.platform_tools.making.audience import _target
from session_svc.platform_tools.making.inputs import Input, Named, one_line
from session_svc.platform_tools.making.proposals import Ask, Proposal
from session_svc.spaces.epochs import start_new_epoch
from session_svc.spaces.membership.admission import _admit
from session_svc.spaces.membership.lookups import _space
from session_svc.spaces.membership.task_context import _event
from session_svc.verification.checks.settings import room_modes
from session_svc.verification.send_gate.provenance import message_provenance_summary


class ForkRoomIn(Input):
    up_to_message_id: ShortStr
    room: Named = ""
    name: Annotated[str, BeforeValidator(one_line), StringConstraints(max_length=120)] = ""


def _fork_find(conn, ask: Ask) -> dict:
    room = _target(conn, ask, ask.args.room)
    return {"space_id": room["space_id"], "up_to_message_id": ask.args.up_to_message_id}


def _fork_card(conn, ask: Ask, plan: dict) -> Proposal:
    person = ask.who.principal_id
    source, min_epoch, mine = room_scope(conn, plan["space_id"], person)
    target = conn.execute(
        "select * from message where message_id = %s and space_id = %s and thread_root_id is null",
        (plan["up_to_message_id"], plan["space_id"]),
    ).fetchone()
    if not message_visible_in_scope(conn, source, min_epoch, mine, target):
        raise HTTPException(404, "unknown message")
    tbody = target["body"] if isinstance(target.get("body"), dict) else {}
    if tbody.get("released") or tbody.get("no_reshare"):
        raise HTTPException(403, "Compliance-released items marked no-reshare cannot be forked.")
    div_labels = _division_upload_labels(conn, source)
    if div_labels and not label_set_readable(div_labels, mine):
        raise HTTPException(403, "insufficient entitlements to fork this space")
    new_name = ask.args.name or f"Diverged · {source['name']}"[:120]
    return Proposal(
        [
            ("From room", source["name"]),
            ("Up to message", plan["up_to_message_id"]),
            ("New session", new_name),
        ],
        f"Fork conversation from '{source['name']}' into personal session '{new_name}'.",
        plan,
        elsewhere=True,
        labels=sorted({*ask.labels, *(target.get("label_ids") or []), *div_labels}),
    )


def _copy_artifacts(
    conn,
    div_labels,
    new_space_id,
    new_permitted,
    src_artifacts,
    old_art_to_new: dict[str, str],
    old_series_to_new: dict[str, str],
) -> None:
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
            """insert into artifact (
                   artifact_id, space_id, epoch, task_id, label_ids, uri, kind, name, size_bytes,
                   uploaded_by, page_count, meta, series_id, version, parent_artifact_id,
                   title, mime_type, content_sha256, render_mode, inline_content,
                   classification_state, text_sha256, created_at
               )
               values (%s, %s, 1, null, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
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


def _copy_room_content(conn, person, space_id, min_epoch, target, div_labels, new_space_id, info):
    new_permitted = set(info["permitted_label_ids"])
    src_vmodes = room_modes(conn, space_id)
    if src_vmodes["mode"] != "off":
        conn.execute(
            "update space set verification_mode = %s, verification_changed_by = %s, verification_changed_at = now() where space_id = %s",
            (src_vmodes["mode"], person, new_space_id),
        )
    src_artifacts = conn.execute(
        """select * from artifact
           where space_id = %s and epoch >= %s and created_at <= %s and deleted_at is null
             and classification_state = 'ready'
           order by created_at asc, version asc, artifact_id asc""",
        (space_id, min_epoch, target["created_at"]),
    ).fetchall()
    old_art_to_new: dict[str, str] = {}
    old_series_to_new: dict[str, str] = {}
    _copy_artifacts(
        conn, div_labels, new_space_id, new_permitted, src_artifacts, old_art_to_new, old_series_to_new
    )

    src_msgs = conn.execute(
        """select m.*, coalesce(p.display_name, m.author) as author_name
           from message m left join principal p on p.principal_id = m.author
           where m.space_id = %s and m.thread_root_id is null and m.epoch >= %s
             and (m.created_at < %s or (m.created_at = %s and m.message_id <= %s))
             and m.kind in ('chat', 'task', 'agent')
           order by m.created_at asc, m.message_id asc""",
        (space_id, min_epoch, target["created_at"], target["created_at"], target["message_id"]),
    ).fetchall()
    copied_msgs = 0
    for m in src_msgs:
        m_body = m["body"] if isinstance(m.get("body"), dict) else {}
        if m_body.get("released") or m_body.get("no_reshare"):
            continue
        needs_ver, check_labels = (
            message_provenance_summary(conn, m) if m["kind"] == "agent" else (False, set())
        )
        m_labels = sorted(set(m["label_ids"] or []) | set(div_labels) | check_labels)
        if not label_set_readable(m_labels, new_permitted):
            continue
        new_kind = "agent" if m["kind"] == "agent" else "chat"
        new_body = {**m_body, "forked_from_space_id": space_id, "forked_from_message_id": m["message_id"]}
        if m["kind"] == "task":
            new_body = {
                "text": str(m_body.get("prompt") or m_body.get("text") or "").strip(),
                "author_name": m["author_name"],
                "forked_from_space_id": space_id,
                "forked_from_message_id": m["message_id"],
            }
        elif m["kind"] == "agent":
            new_body["untrusted"] = True
            if src_vmodes["effective"] == "required" or needs_ver:
                new_body["verification_required"] = True
        conn.execute(
            """insert into message (message_id, space_id, epoch, author, kind, body, label_ids, task_id, created_at)
               values (%s, %s, 1, %s, %s, %s, %s, null, %s)""",
            (
                new_id("msg"),
                new_space_id,
                m["author"],
                new_kind,
                json.dumps(new_body),
                m_labels,
                m["created_at"],
            ),
        )
        copied_msgs += 1
    return old_art_to_new, copied_msgs


def _fork_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    person = ask.who.principal_id
    space_id, up_to_id = plan["space_id"], plan["up_to_message_id"]
    source, min_epoch, mine = room_scope(conn, space_id, person)
    target = conn.execute(
        "select * from message where message_id = %s and space_id = %s and thread_root_id is null",
        (up_to_id, space_id),
    ).fetchone()
    if not message_visible_in_scope(conn, source, min_epoch, mine, target):
        raise HTTPException(404, "unknown message")
    tbody = target["body"] if isinstance(target.get("body"), dict) else {}
    if tbody.get("released") or tbody.get("no_reshare"):
        raise HTTPException(403, "Compliance-released items marked no-reshare cannot be forked.")
    div_labels = _division_upload_labels(conn, source)
    if div_labels and not label_set_readable(div_labels, mine):
        raise HTTPException(403, "insufficient entitlements to fork this space")
    custom_name = (ask.args.name or "").strip()[:120]
    clean_name = custom_name or f"Diverged · {source['name']}"[:120]
    new_space_id = new_id("ps")
    conn.execute(
        """insert into space (space_id, kind, name, created_by, title_customized, title_source)
           values (%s, 'personal', %s, %s, %s, %s)""",
        (new_space_id, clean_name, person, bool(custom_name), "user" if custom_name else "default"),
    )
    new_space = _space(conn, new_space_id, for_update=True)
    _admit(conn, new_space, person)
    conn.execute("insert into space_member values (%s, %s, 1)", (new_space_id, person))
    info = start_new_epoch(conn, new_space, None)
    old_art_to_new, copied_msgs = _copy_room_content(
        conn, person, space_id, min_epoch, target, div_labels, new_space_id, info
    )
    _event(
        conn,
        new_space_id,
        info["epoch"],
        f"Diverged from {source['name']} · {copied_msgs} messages carried over",
        kind_detail="forked",
    )
    return (
        "space",
        new_space_id,
        {
            "space_id": new_space_id,
            "name": clean_name,
            "copied_messages": copied_msgs,
            "copied_artifacts": len(old_art_to_new),
        },
    )
