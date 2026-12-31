from __future__ import annotations

import hashlib
from typing import Any

from conclave_service import new_id

from session_svc.memory.text_safety import compute_memory_sha256


def _record_version(
    conn,
    mem: dict[str, Any],
    *,
    edited_by: str,
    change_note: str = "",
) -> None:
    conn.execute(
        """
        insert into memory_version (
          version_id, memory_id, version, title, body, body_sha256,
          authority, kind, keywords, label_ids, edited_by, change_note
        )
        values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        on conflict (memory_id, version) do nothing
        """,
        (
            new_id("mv"),
            mem["memory_id"],
            int(mem.get("version") or 1),
            mem.get("title") or "",
            mem.get("body") or "",
            mem.get("body_sha256") or compute_memory_sha256(mem.get("title") or "", mem.get("body") or ""),
            mem.get("authority") or "data",
            mem.get("kind") or "reference",
            list(mem.get("keywords") or []),
            list(mem.get("label_ids") or []),
            edited_by,
            change_note[:240],
        ),
    )


def add_memory_evidence(
    conn,
    *,
    memory_id: str,
    kind: str,
    space_id: str | None = None,
    message_id: str | None = None,
    task_id: str | None = None,
    artifact_id: str | None = None,
    steer_id: str | None = None,
    speaker_id: str | None = None,
    quote: str = "",
    label_ids: list[int] | None = None,
) -> dict[str, Any]:
    q_clean = (quote or "").strip()[:1000]
    q_sha = hashlib.sha256(q_clean.encode("utf-8")).hexdigest() if q_clean else ""
    row = conn.execute(
        """
        insert into memory_evidence (
          evidence_id, memory_id, kind, space_id, message_id, task_id, artifact_id,
          steer_id, speaker_id, quote, quote_sha256, label_ids
        )
        values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        returning *
        """,
        (
            new_id("mev"),
            memory_id,
            kind,
            space_id,
            message_id,
            task_id,
            artifact_id,
            steer_id,
            speaker_id,
            q_clean,
            q_sha,
            list(label_ids or []),
        ),
    ).fetchone()
    return dict(row)


def count_distinct_evidence_sessions(conn, memory_id: str) -> int:
    row = conn.execute(
        "select count(distinct space_id)::int as n from memory_evidence where memory_id = %s and space_id is not null",
        (memory_id,),
    ).fetchone()
    return int(row["n"] or 0) if row else 0
