from __future__ import annotations

import json
from collections.abc import Iterable
from typing import Any

from fastapi import HTTPException

from session_svc.calculators.model import formats, normalising
from session_svc.calculators.scenarios.access import _require_viewer_space
from session_svc.calculators.scenarios.stamps import _server_stamp, _strip_client_stamps
from session_svc.calculators.scenarios.storage import (
    _collect_strings,
    _insert_scenario_version,
    _scan_doc_dlp,
)
from session_svc.files.uploads.known_files import _division_upload_labels
from session_svc.governance.content_guard.checking import classify_and_check_room_content
from session_svc.spaces.membership.lookups import _principal


def room_for_new_calculator(
    conn,
    space_id: str,
    person: str,
    doc: dict[str, Any],
    *,
    own_document: bool,
    label_ids: Iterable[int] = (),
) -> tuple[dict, dict, set[int], list[int]]:
    """``(room, membership, labels they may read, the new calculator's labels)`` where ``person`` may make this one, or 4xx.
    ``own_document`` is one that doesn't come from an approved template, ``label_ids`` what it is itself based on."""
    from session_svc.calculators.library.feature_checks import (
        require_calculators_enabled,
        require_user_authoring_enabled,
    )

    space, mem, mine = _require_viewer_space(conn, space_id, person)
    require_calculators_enabled(conn, person, space_id=space_id)
    if space.get("archived_at") is not None:
        raise HTTPException(409, "this session is archived")
    if own_document:
        require_user_authoring_enabled(conn, person, space_id=space_id)
    _scan_doc_dlp(conn, doc)
    texts: list[str] = []
    _collect_strings(doc, texts)
    lids = classify_and_check_room_content(
        conn,
        space=space,
        actor=person,
        texts=texts,
        existing_label_ids={*_division_upload_labels(conn, space), *label_ids},
        enforce_actor=True,
        enforce_epoch=True,
        enforce_epoch_on_existing=False,
        include_space_admission=False,
    )
    return space, mem, mine, lids


def room_for_calculator_copy(
    conn, art: dict, space_id: str, person: str
) -> tuple[dict, list[int], dict[str, Any]]:
    """``(room, labels, document)`` of a copy of one saved version, or 4xx when it can't be made there. Its figures'
    sources belong to the room it comes from and stay behind."""
    raw = json.loads(art["inline_content"])
    _strip_client_stamps(raw, strip_sources=True)
    try:
        doc, _warnings = normalising.normalise(raw, saved=True)
        normalising.load(doc)
    except formats.ScenarioProblems:
        raise HTTPException(
            422, "this calculator has problems, so it can't be copied until it is opened and corrected"
        ) from None
    space, _mem, _mine, lids = room_for_new_calculator(
        conn, space_id, person, doc, own_document=True, label_ids=art["label_ids"] or []
    )
    return space, lids, doc


def copy_calculator(conn, art: dict, space_id: str, person: str, *, saved_by_name: str) -> dict:
    """A copy of one saved version in another room, as the person's own new calculator."""
    space, lids, doc = room_for_calculator_copy(conn, art, space_id, person)
    stamp = _server_stamp(_principal(conn, person))
    for inp in doc.get("inputs") or []:
        inp["set_by"] = dict(stamp)
    for case in doc.get("cases") or []:
        case["by"] = dict(stamp)
    return _insert_scenario_version(
        conn,
        space=space,
        epoch=int(space["current_epoch"]),
        doc=doc,
        model=normalising.load(doc),
        label_ids=lids,
        actor_id=person,
        actor_name=saved_by_name,
        uploaded_by=person,
    )
