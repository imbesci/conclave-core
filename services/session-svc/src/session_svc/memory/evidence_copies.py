from __future__ import annotations

from typing import Any

from conclave_service import new_id


def _copy_source_evidence(conn, source_memory_id: str | None, target_memory_id: str) -> None:
    """Propagate provenance evidence (artifact_id/message_id/task_id) onto published copies so retroactive
    reclassification reaches them (H8)."""
    if not source_memory_id:
        return
    rows = conn.execute(
        """
        select kind, space_id, message_id, task_id, artifact_id, steer_id, speaker_id, quote, quote_sha256, label_ids
        from memory_evidence
        where memory_id = %s
        order by created_at asc
        limit 50
        """,
        (source_memory_id,),
    ).fetchall()
    for r in rows:
        conn.execute(
            """
            insert into memory_evidence (
              evidence_id, memory_id, kind, space_id, message_id, task_id, artifact_id,
              steer_id, speaker_id, quote, quote_sha256, label_ids
            )
            values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                new_id("mev"),
                target_memory_id,
                r["kind"],
                r["space_id"],
                r["message_id"],
                r["task_id"],
                r["artifact_id"],
                r["steer_id"],
                r["speaker_id"],
                r["quote"],
                r["quote_sha256"],
                list(r.get("label_ids") or []),
            ),
        )


def _redact_snapshot(conn, request_id: str) -> dict[str, Any]:
    """Erase frozen memory body/keywords/subject/rationale while keeping snapshot_sha256 for audit (M13, N-M2).

    For ``personal``/``session`` sources or ``remove_active`` requests, ALSO blank ``decision_reason`` and
    every stage's ``reason`` (Decision #4); for ``space``/``division`` publications, preserve the reviewer's
    decline/cancel reason so the requester can see why their team publication was declined.
    """
    row = conn.execute(
        """
        update memory_change_request
        set snapshot_title = '',
            snapshot_body = '',
            snapshot_keywords = '{}'::text[],
            snapshot_subject_key = '',
            rationale = '',
            decision_reason = case
              when source_scope in ('personal', 'session') or request_kind = 'remove_active' then ''
              else decision_reason
            end,
            stages = case
              when source_scope in ('personal', 'session') or request_kind = 'remove_active' then coalesce(
                (select jsonb_agg(elem - 'reason') from jsonb_array_elements(coalesce(stages, '[]'::jsonb)) as elem),
                '[]'::jsonb
              )
              else stages
            end,
            updated_at = now()
        where request_id = %s
        returning *
        """,
        (request_id,),
    ).fetchone()
    return dict(row)
