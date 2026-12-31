from __future__ import annotations

from typing import Any

from conclave_labels import label_set_readable
from fastapi import HTTPException

from session_svc.memory.applying.drift import Drifted, lock_source
from session_svc.memory.classification import classify_for_division, classify_for_room
from session_svc.memory.published_copies import (
    PublishedMemory,
    publish_copy_to_division,
    publish_copy_to_room,
)
from session_svc.spaces.epochs import epoch_info
from session_svc.spaces.membership.lookups import _space

_SOURCE_CHANGED = "source memory changed or removed before approval"


def publish_to_room(conn, request: dict[str, Any], actor: str) -> str:
    space_id = request.get("target_space_id")
    space = _space(conn, space_id, for_update=False) if space_id else None
    if not space or space.get("closed_by"):
        raise Drifted("target room unavailable or closed")
    source = lock_source(conn, request, reason=_SOURCE_CHANGED)
    approved_labels = _check_trust_and_labels(request, source)
    label_ids = _labels_in_room(conn, request, space, approved_labels)
    copied = publish_copy_to_room(
        conn,
        _approved_memory(request, actor, untrusted=bool(source.get("untrusted"))),
        space,
        label_ids,
        change_note=f"Published to room ({request['request_id']})",
        quote=f"Published via {request['request_id']}",
    )
    return copied["memory_id"]


def publish_to_division(conn, request: dict[str, Any], actor: str) -> str:
    division_id = request.get("target_division_id")
    if (
        not division_id
        or not conn.execute("select 1 from division where division_id = %s", (division_id,)).fetchone()
    ):
        raise Drifted("target division no longer exists")
    source = lock_source(conn, request, reason=_SOURCE_CHANGED)
    if any(
        (
            source.get("label_ids"),
            source.get("untrusted"),
            request.get("snapshot_label_ids"),
            request.get("snapshot_untrusted"),
        )
    ):
        raise Drifted("source memory is now labelled or untrusted and cannot be published to a division")
    if classify_for_division(conn, division_id, _approved_texts(request), actor=None):
        raise Drifted("DLP detected restricted content on apply")
    copied = publish_copy_to_division(
        conn,
        _approved_memory(request, actor),
        division_id,
        change_note=f"Published to division ({request['request_id']})",
        quote=f"Published to division {division_id} via {request['request_id']}",
    )
    return copied["memory_id"]


def _check_trust_and_labels(request: dict[str, Any], source: dict[str, Any]) -> list[int]:
    """The labels that were approved, if the source is still as trusted and has no labels beyond them."""
    approved = set(request.get("snapshot_label_ids") or [])
    was_untrusted, is_untrusted = bool(request.get("snapshot_untrusted")), bool(source.get("untrusted"))
    if request["target_authority"] == "directive" and (was_untrusted or is_untrusted):
        raise Drifted("untrusted source cannot be published as a room directive")
    if was_untrusted != is_untrusted or set(source.get("label_ids") or []) - approved:
        raise Drifted("source memory labels or trust changed before approval")
    return sorted(approved)


def _labels_in_room(conn, request: dict[str, Any], space, approved_labels: list[int]) -> list[int]:
    try:
        label_ids = classify_for_room(
            conn,
            space,
            _approved_texts(request),
            actor=None,
            existing_label_ids=approved_labels,
            existing_must_fit_epoch=True,
        )
    except HTTPException as error:
        raise Drifted("memory labels exceed target room scope on apply") from error
    epoch = epoch_info(conn, space["space_id"], int(space["current_epoch"]))
    if not epoch or not label_set_readable(label_ids, set(epoch["permitted_label_ids"])):
        raise Drifted("memory labels exceed target room scope on apply")
    return label_ids


def _approved_texts(request: dict[str, Any]) -> list[str]:
    return [
        request["snapshot_title"],
        request["snapshot_body"],
        *(request.get("snapshot_keywords") or []),
    ]


def _approved_memory(request: dict[str, Any], actor: str, *, untrusted: bool = False) -> PublishedMemory:
    return PublishedMemory(
        source_memory_id=request.get("source_memory_id"),
        title=request["snapshot_title"],
        body=request["snapshot_body"],
        kind=request["target_kind"],
        authority=request["target_authority"],
        subject_key=request["snapshot_subject_key"],
        keywords=list(request.get("snapshot_keywords") or []),
        created_by=request["requested_by"],
        published_by=actor,
        untrusted=untrusted,
    )
