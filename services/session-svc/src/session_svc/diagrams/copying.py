from __future__ import annotations

import json
from collections.abc import Iterable
from typing import Any

from fastapi import HTTPException

from session_svc.diagrams.access import _require_viewer_space, _scan_diagram_dlp
from session_svc.diagrams.model import describing, limits, merging
from session_svc.diagrams.versions import _insert_diagram_version
from session_svc.files.uploads.known_files import _division_upload_labels
from session_svc.governance.content_guard.checking import classify_and_check_room_content


def room_for_new_diagram(
    conn,
    space_id: str,
    person: str,
    doc: dict[str, Any],
    *,
    label_ids: Iterable[int] = (),
    raw_input: Any = None,
    extra: tuple[str, ...] = (),
) -> tuple[dict, dict, set[int], list[int]]:
    """``(room, membership, labels they may read, the new diagram's labels)`` where ``person`` may make this one, or 4xx."""
    from session_svc.features.evaluation import is_feature_enabled

    space, mem, mine = _require_viewer_space(conn, space_id, person)
    if not is_feature_enabled(conn, "diagrams", person, space_id=space_id):
        raise HTTPException(403, "Diagrams are disabled by feature flag policy.")
    if space.get("archived_at") is not None:
        raise HTTPException(409, "this session is archived")
    _scan_diagram_dlp(conn, raw_input=raw_input, doc=doc, extra=extra)
    corpus = describing.dlp_scan_corpus(raw_input=raw_input, canonical_doc=doc, extra=extra)
    lids = classify_and_check_room_content(
        conn,
        space=space,
        actor=person,
        texts=corpus,
        existing_label_ids={*_division_upload_labels(conn, space), *label_ids},
        enforce_actor=True,
        enforce_epoch=True,
        enforce_epoch_on_existing=False,
        include_space_admission=False,
    )
    return space, mem, mine, lids


def room_for_diagram_copy(
    conn, art: dict, space_id: str, person: str
) -> tuple[dict, list[int], dict[str, Any]]:
    """``(room, labels, document)`` of a copy of one saved version, or 4xx when it can't be made there."""
    try:
        doc, _warnings = merging.normalize_document(
            json.loads(art["inline_content"]),
            fallback_title=art["title"] or "Untitled diagram",
            strip_deleted=True,
        )
    except limits.DiagramProblems:
        raise HTTPException(
            422, "this diagram has problems, so it can't be copied until it is opened and corrected"
        ) from None
    space, _mem, _mine, lids = room_for_new_diagram(
        conn, space_id, person, doc, label_ids=art["label_ids"] or []
    )
    return space, lids, doc


def copy_diagram(conn, art: dict, space_id: str, person: str, *, saved_by_name: str) -> dict:
    """A copy of one saved version in another room, as the person's own new diagram, without its comments."""
    space, lids, doc = room_for_diagram_copy(conn, art, space_id, person)
    return _insert_diagram_version(
        conn,
        space=space,
        epoch=int(space["current_epoch"]),
        doc=doc,
        label_ids=lids,
        actor_id=person,
        actor_name=saved_by_name,
        uploaded_by=person,
    )
