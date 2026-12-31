from __future__ import annotations

from typing import Any

from conclave_db import Database
from fastapi import HTTPException

from session_svc.spaces.membership.task_context import _context_label_set
from session_svc.verification.citations.cited_answer import (
    NOT_FOUND,
    Citation,
    CitedAnswer,
    Reader,
    open_answer,
    read_citation,
)
from session_svc.verification.citations.memory_wording import with_current_wording
from session_svc.verification.citations.reference_checks import (
    check_files,
    check_memories,
    check_other_references,
    find_source_room,
)
from session_svc.verification.citations.references import collect_references
from session_svc.verification.citations.related_files import files_of_run


def load_citation_evidence(
    db: Database,
    server: str,
    object_ref: str,
    viewer: str,
    message_id: str | None = None,
    task_id: str | None = None,
) -> dict:
    """Click-to-Verify Citation Drawer: return exact passage, SQL row, CRM note, or sandbox cell + inputs,
    re-checked LIVE against `viewer_permitted`, space membership, message label set, same-space task binding,
    and strict zero private-room god-mode (`joined_epoch`)."""
    citation = read_citation(server, object_ref, message_id, task_id)
    with db.tx() as conn:
        answer, reader = open_answer(conn, citation, viewer)
        reads = _load_reads(conn, citation, answer, reader)
        evidence = next((dict(r["evidence"]) for r in reads if _has_details(r)), {})
        if not reader.by_oversight:
            evidence = _check_source(conn, citation, answer, reader, evidence)
        related = []
        if citation.server == "sandbox" or evidence.get("artifact_id"):
            related = files_of_run(conn, answer, reader, evidence.get("artifact_id"))
        usual_kind = "sandbox_cell" if citation.server == "sandbox" else "record"
        return {
            "server": citation.server,
            "object_ref": citation.object_ref,
            "kind": evidence.get("kind") or usual_kind,
            "title": evidence.get("title") or citation.object_ref,
            "verified_live": True,
            "space_id": answer.space_id,
            "space_name": reader.space["name"],
            "epoch": answer.epoch,
            "task_id": reads[0]["task_id"],
            "root_task_id": answer.root_task_id,
            "read_at": reads[0]["read_at"],
            "evidence": evidence,
            "related_artifacts": related,
        }


def _has_details(read: dict[str, Any]) -> bool:
    return isinstance(read.get("evidence"), dict) and bool(read["evidence"])


def _load_reads(conn, citation: Citation, answer: CitedAnswer, reader: Reader) -> list[dict[str, Any]]:
    """The times the run read this source, the ones with details first."""
    reads = conn.execute(
        """
        select id, task_id, label_id, server, object_ref, evidence, read_at
        from read_log
        where root_task_id = %s and server = %s and object_ref = %s
        order by (evidence <> '{}'::jsonb) desc, read_at desc
        """,
        (answer.root_task_id, citation.server, citation.object_ref),
    ).fetchall()
    if not reads:
        raise HTTPException(404, NOT_FOUND)
    label_ids = {read["label_id"] for read in reads}
    if citation.server == "sandbox":
        label_ids |= set(_context_label_set(conn, {"root_task_id": answer.root_task_id}))
    if not reader.can_read(sorted(label_ids)):
        raise HTTPException(404, NOT_FOUND)
    return reads


def _check_source(
    conn, citation: Citation, answer: CitedAnswer, reader: Reader, evidence: dict[str, Any]
) -> dict[str, Any]:
    """Refuse if the reader can no longer open what is cited; a memory is shown with its current text."""
    room = find_source_room(conn, reader, evidence)
    references = collect_references(conn, citation, evidence)
    check_files(conn, reader, room, references.of("artifact"))
    memories = check_memories(conn, reader, room, references.of("memory"), evidence)
    if citation.server == "memory" and citation.object_ref in memories:
        memory = memories[citation.object_ref]
        evidence = with_current_wording(conn, evidence, memory, reader.principal_id)
    check_other_references(conn, citation, answer, reader, room, references)
    return evidence
