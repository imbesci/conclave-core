from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from fastapi import HTTPException

from session_svc.verification.citations.cited_answer import NOT_FOUND, Citation

IN_ROOM_SERVERS = frozenset(
    {
        "room_files",
        "memory",
        "grids",
        "conclave",
        "history",
        "artifacts",
        "diagrams",
        "scenarios",
        "monitors",
    }
)

_KIND_BY_PREFIX = {
    "art_": "artifact",
    "chk_": "chunk",
    "mem_": "memory",
    "msg_": "message",
    "grd_": "grid",
    "mon_": "monitor",
}

_KIND_BY_SERVER = {
    "room_files": "artifact",
    "artifacts": "artifact",
    "diagrams": "artifact",
    "scenarios": "artifact",
    "memory": "memory",
    "grids": "grid",
}


@dataclass
class References:
    """The things in a room that a citation points to, by kind."""

    ids: dict[str, set[str]] = field(default_factory=dict)

    def of(self, kind: str) -> list[str]:
        return sorted(self.ids.get(kind, ()))

    def add(self, kind: str | None, item_id: str) -> None:
        if kind and item_id:
            self.ids.setdefault(kind, set()).add(item_id)

    def __bool__(self) -> bool:
        return any(self.ids.values())


def collect_references(conn, citation: Citation, evidence: dict[str, Any]) -> References:
    """Everything named by the citation's own reference or by what was logged when it was read."""
    references = References()
    _add_own_reference(references, citation)
    for kind in _KIND_BY_PREFIX.values():
        if kind == "chunk" and citation.server not in IN_ROOM_SERVERS:
            continue
        item_id = evidence.get(f"{kind}_id")
        if isinstance(item_id, str):
            references.add(kind, item_id.strip())
    if citation.server in ("conclave", "history"):
        for word in re.split(r"[:/#\s]+", citation.object_ref):
            references.add(_kind_of(word), word)
    _replace_chunks_with_files(conn, references)
    return references


def _add_own_reference(references: References, citation: Citation) -> None:
    item_id = citation.object_ref.split("#", 1)[0].split(":", 1)[0].strip()
    if citation.server not in IN_ROOM_SERVERS:
        return
    kind, usual_kind = _kind_of(item_id), _KIND_BY_SERVER.get(citation.server)
    references.add(kind, item_id)
    if not (kind == "chunk" and usual_kind == "artifact"):
        references.add(usual_kind, item_id)


def _kind_of(item_id: str) -> str | None:
    return _KIND_BY_PREFIX.get(item_id[:4])


def _replace_chunks_with_files(conn, references: References) -> None:
    chunk_ids = references.of("chunk")
    if not chunk_ids:
        return
    rows = conn.execute(
        "select chunk_id, artifact_id from space_file_chunk where chunk_id = any(%s)",
        (chunk_ids,),
    ).fetchall()
    file_by_chunk = {row["chunk_id"]: row["artifact_id"] for row in rows}
    if any(chunk_id not in file_by_chunk for chunk_id in chunk_ids):
        raise HTTPException(404, NOT_FOUND)
    for chunk_id in chunk_ids:
        references.add("artifact", file_by_chunk[chunk_id])
    del references.ids["chunk"]
