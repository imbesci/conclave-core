from __future__ import annotations

import hashlib
import mimetypes
import os
import tempfile
from pathlib import Path
from typing import Annotated, Any

from conclave_labels import Label
from conclave_policy import intern_label
from conclave_service import new_id
from fastapi import HTTPException
from pydantic import StringConstraints

from session_svc.files.file_sources_router import _usable as usable_file_source
from session_svc.files.stored_files import StoredFile, save_artifact
from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.live.hub.live_hub import hub
from session_svc.platform_tools.actions.common import _MAX_FOLDER_IMPORT_BYTES, ShortStr
from session_svc.platform_tools.making.audience import _in_room, _target
from session_svc.platform_tools.making.inputs import Input, Named
from session_svc.platform_tools.making.proposals import Ask, Proposal
from session_svc.spaces.membership.lookups import _space


class FileSourceImportIn(Input):
    source_id: ShortStr
    at: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1000)]
    room: Named = ""


def _fs_import_find(conn, ask: Ask) -> dict:
    room = _target(conn, ask, ask.args.room)
    src = usable_file_source(conn, ask.args.source_id, ask.who.principal_id)
    return {"source_id": src["source_id"], "space_id": room["space_id"], "at": ask.args.at}


def _fs_import_card(conn, ask: Ask, plan: dict) -> Proposal:
    src = usable_file_source(conn, plan["source_id"], ask.who.principal_id)
    src_lids = (
        [intern_label(conn, Label.of(any_of=list(src["allowed_groups"])))]
        if src.get("allowed_groups")
        else []
    )
    needed_labels = sorted({*ask.labels, *src_lids})
    room, seen_by = _in_room(conn, ask, plan, needed_labels)
    return Proposal(
        [
            ("Source", src["name"]),
            ("File", plan["at"]),
            ("Target room", room["name"]),
            ("Who can see it", seen_by),
        ],
        f"Import '{plan['at']}' from {src['name']} into '{room['name']}'.",
        plan,
        elsewhere=(room["space_id"] != ask.space["space_id"]),
        labels=needed_labels,
    )


def _fs_import_make(conn, ask: Ask, plan: dict) -> tuple[str, str, dict[str, Any]]:
    """Standalone local-folder fallback when ``CONCLAVE_EDGE_URL`` is unset (edge path runs outside DB tx in router)."""
    from session_svc.platform_tools.reading.shared_folders import _safe_folder_path

    person = ask.who.principal_id
    src = usable_file_source(conn, plan["source_id"], person)
    space = _space(conn, plan["space_id"], for_update=False)
    if space.get("archived_at") is not None:
        raise HTTPException(409, "target room is archived")
    if src["kind"] != "folder":
        raise HTTPException(502, "Microsoft 365 import requires CONCLAVE_EDGE_URL to be configured")
    target = _safe_folder_path(str((src.get("settings") or {}).get("path") or ""), plan["at"])
    if not target.is_file():
        raise HTTPException(404, "file not found in folder source")
    data = target.read_bytes()
    if len(data) > _MAX_FOLDER_IMPORT_BYTES:
        raise HTTPException(413, "file exceeds maximum import size (25 MB)")
    sha = hashlib.sha256(data).hexdigest()
    mime = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
    text_sample = ""
    if mime.startswith("text/") or target.suffix.lower() in (".md", ".txt", ".csv", ".json"):
        text_sample = data.decode("utf-8", errors="replace")[:200_000]
    src_lids = (
        [intern_label(conn, Label.of(any_of=list(src["allowed_groups"])))]
        if src.get("allowed_groups")
        else []
    )
    labels = classify_and_check_room_content(
        conn,
        space=space,
        actor=person,
        texts=[target.name, text_sample] if text_sample else [target.name],
        existing_label_ids=sorted({*ask.labels, *src_lids}),
        epoch=int(space["current_epoch"]),
        enforce_actor=True,
        enforce_epoch=True,
        enforce_epoch_on_existing=True,
        include_space_admission=True,
    )
    base = os.environ.get("CONCLAVE_ARTIFACT_BASE", "").strip()
    if base.startswith("file://"):
        copy_dir = Path(base.removeprefix("file://")) / space["space_id"] / f"epoch-{space['current_epoch']}"
    else:
        copy_dir = Path(tempfile.gettempdir()) / "conclave-folder-imports" / space["space_id"]
    copy_dir.mkdir(parents=True, exist_ok=True)
    copy_path = copy_dir / f"{new_id('imp')}_{target.name}"
    copy_path.write_bytes(data)
    stored = StoredFile(
        uri=f"file://{copy_path}",
        name=target.name,
        kind="file",
        size_bytes=len(data),
        meta={
            "mime_type": mime,
            "content_sha256": sha,
            "imported_from_source_id": src["source_id"],
            "imported_path": plan["at"].lstrip("/"),
        },
    )
    saved = save_artifact(
        conn,
        stored,
        space=space,
        saved_by=person,
        label_ids=labels,
        inline_content=text_sample if (text_sample and len(data) <= 512_000) else None,
    )
    hub.publish_space_event(
        space["space_id"],
        "artifact",
        epoch=int(space["current_epoch"]),
        vis_epoch=int(space["current_epoch"]),
        vis_labels=labels,
        conn=conn,
    )
    return (
        "artifact",
        saved["artifact_id"],
        {"artifact_id": saved["artifact_id"], "name": target.name, "space_id": space["space_id"]},
    )
