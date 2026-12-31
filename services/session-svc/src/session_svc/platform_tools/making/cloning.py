from __future__ import annotations

import json
from typing import Any

from conclave_service import new_id
from fastapi import HTTPException

from session_svc.calculators.scenarios.storage import SCENARIO_KIND
from session_svc.diagrams.access import DIAGRAM_KIND
from session_svc.files.text.storage import _announce as announce_file_text
from session_svc.files.text.storage import copy_text
from session_svc.files.uploads.known_files import _division_upload_labels
from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.platform_tools.making.sharing_checks import (
    _CLONE_META_ALLOWLIST,
    _check_agent_artifact_verification,
    _check_no_reshare,
)


def _check_copyable_artifact(
    conn,
    art: dict,
    source_space: dict,
    target_space: dict | None,
    actor: str,
    extra_labels: list[int],
    *,
    check_target: bool = True,
    allow_unscreened_solo: bool = False,
) -> tuple[list[int], bool]:
    """Validate that an uploaded file, sandbox export, or inline artifact can be safely cloned.

    Returns ``(classified_labels, is_unscreened_binary)``. Enforces H2 (verification gate + task context labels),
    H3 (screening/no_text/missing file_text blocked for multi-person destinations), and M7 (no-reshare hash check).
    """
    if art.get("deleted_at") is not None:
        raise HTTPException(404, "no calculator or diagram, or file, of this person has that id")
    if (art.get("classification_state") or "ready") != "ready":
        raise HTTPException(409, "This file has not finished security screening and cannot be copied yet.")
    _check_no_reshare(conn, art)
    is_unscreened = False
    if art.get("inline_content") is None and art["kind"] not in (SCENARIO_KIND, DIAGRAM_KIND):
        ft = conn.execute(
            "select state from file_text where artifact_id = %s", (art["artifact_id"],)
        ).fetchone()
        if ft and ft["state"] in ("waiting", "reading"):
            raise HTTPException(409, "This file is still being read and cannot be copied yet.")
        if ft and ft["state"] == "failed":
            raise HTTPException(
                409, "This file could not be read for security screening and cannot be copied."
            )
        has_chunks = bool(
            conn.execute(
                "select 1 from space_file_chunk where artifact_id = %s limit 1", (art["artifact_id"],)
            ).fetchone()
        )
        is_unscreened = (
            bool(art.get("unscreened_copy"))
            or (bool(ft) and ft["state"] == "no_text")
            or (ft is None and not has_chunks)
        )
        if is_unscreened and not allow_unscreened_solo:
            raise HTTPException(
                409,
                "This binary file has not been extracted and screened for text and cannot be copied to another room.",
            )
    task_ctx_labels = _check_agent_artifact_verification(conn, art, source_space, target_space)
    div_labels = _division_upload_labels(conn, source_space)
    base_labels = sorted({*(art.get("label_ids") or []), *div_labels, *extra_labels, *task_ctx_labels})
    meta = art.get("meta") if isinstance(art.get("meta"), dict) else {}
    raw_mips = meta.get("sensitivity_labels")
    mips = [str(x) for x in raw_mips if isinstance(x, str)] if isinstance(raw_mips, list) else []
    texts: list[str] = [str(art.get("title") or ""), str(art.get("name") or "")]
    if art.get("inline_content") is not None:
        texts.append(str(art["inline_content"]))
    for ch in conn.execute(
        "select heading, text from space_file_chunk where artifact_id = %s order by ord",
        (art["artifact_id"],),
    ).fetchall():
        if ch.get("heading"):
            texts.append(ch["heading"])
        if ch.get("text"):
            texts.append(ch["text"])
    if check_target and target_space is not None:
        include_adm = target_space["kind"] == "division" or (
            target_space["kind"] == "private" and bool(target_space.get("admission"))
        )
        labels = classify_and_check_room_content(
            conn,
            space=target_space,
            actor=actor,
            texts=texts,
            sensitivity_labels=mips,
            existing_label_ids=base_labels,
            enforce_actor=True,
            enforce_epoch=False,
            include_space_admission=include_adm,
        )
        return labels, is_unscreened
    labels = classify_and_check_room_content(
        conn,
        space=source_space,
        actor=actor,
        texts=texts,
        sensitivity_labels=mips,
        existing_label_ids=base_labels,
        enforce_actor=True,
        enforce_epoch=False,
        include_space_admission=False,
    )
    return labels, is_unscreened


def _clone_artifact_to_room(
    conn,
    art: dict,
    *,
    target_space: dict,
    actor: str,
    label_ids: list[int],
    source_space_id: str,
    unscreened_copy: bool = False,
) -> dict[str, Any]:
    """Clone an artifact and its extracted text/chunks into ``target_space`` at its current epoch.

    Preserves agent origin without masquerading as a human upload (H2), stores provenance on dedicated DB columns
    outside public ``meta`` (H1/L3), marks unscreened solo copies (H3), and emits ``file.text_ready`` for monitors (M2).
    """
    new_art_id = new_id("art")
    target_space_id = target_space["space_id"]
    target_epoch = int(target_space.get("current_epoch") or target_space.get("epoch") or 1)
    clean_labels = sorted({int(x) for x in label_ids})
    raw_meta = art.get("meta") if isinstance(art.get("meta"), dict) else {}
    safe_meta = {k: v for k, v in raw_meta.items() if k in _CLONE_META_ALLOWLIST}
    origin_is_agent = bool(art.get("task_id") or art.get("origin_is_agent"))
    uploaded_by = actor if (art.get("uploaded_by") is not None and not origin_is_agent) else None
    conn.execute(
        """insert into artifact (
               artifact_id, space_id, epoch, task_id, label_ids, uri, kind, name, size_bytes,
               uploaded_by, page_count, meta, series_id, version, parent_artifact_id,
               title, mime_type, content_sha256, render_mode, inline_content,
               classification_state, text_sha256,
               copied_from_artifact_id, copied_from_space_id, origin_is_agent, unscreened_copy
           )
           values (%s, %s, %s, null, %s, %s, %s, %s, %s, %s, %s, %s, %s, 1, null, %s, %s, %s, %s, %s, 'ready', %s, %s, %s, %s, %s)""",
        (
            new_art_id,
            target_space_id,
            target_epoch,
            clean_labels,
            art["uri"],
            art["kind"],
            art["name"],
            art["size_bytes"],
            uploaded_by,
            art.get("page_count"),
            json.dumps(safe_meta),
            new_art_id,
            art.get("title") or art["name"],
            art.get("mime_type") or "",
            art.get("content_sha256") or "",
            art.get("render_mode") or "",
            art.get("inline_content"),
            art.get("text_sha256"),
            art["artifact_id"],
            source_space_id,
            origin_is_agent,
            bool(unscreened_copy),
        ),
    )
    copy_text(conn, art["artifact_id"], new_art_id, target_space_id, target_epoch)
    ft_new = conn.execute("select state from file_text where artifact_id = %s", (new_art_id,)).fetchone()
    if (ft_new and ft_new["state"] in ("ready", "no_text")) or (ft_new is None and not unscreened_copy):
        announce_file_text(
            conn,
            {
                "artifact_id": new_art_id,
                "space_id": target_space_id,
                "epoch": target_epoch,
                "label_ids": clean_labels,
                "kind": art["kind"],
                "uploaded_by": uploaded_by,
            },
            ft_new["state"] if ft_new else "ready",
        )
    return {
        "artifact_id": new_art_id,
        "source_artifact_id": art["artifact_id"],
        "name": art["name"],
        "title": art.get("title") or art["name"],
        "kind": art["kind"],
        "size_bytes": art.get("size_bytes"),
        "space_id": target_space_id,
    }
