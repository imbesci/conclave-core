from __future__ import annotations

from typing import Any

from session_svc.spaces.membership.child_tasks import LEFT_BY_UNFINISHED_CHILD
from session_svc.verification.citations.cited_answer import CitedAnswer, Reader


def files_of_run(conn, answer: CitedAnswer, reader: Reader, artifact_id: Any) -> list[dict[str, Any]]:
    """The files that the run made, after the one the evidence names, as far as the reader may open them."""
    tasks = conn.execute(
        "select task_id from task where root_task_id = %s", (answer.root_task_id,)
    ).fetchall()
    rows = conn.execute(
        f"""select a.artifact_id, a.name, a.kind, a.size_bytes, a.label_ids, a.epoch, a.space_id, a.created_at
            from artifact a join task t on t.task_id = a.task_id
            where a.task_id = any(%s) and (%s or (a.deleted_at is null and not {LEFT_BY_UNFINISHED_CHILD}))
            order by a.created_at desc""",
        ([task["task_id"] for task in tasks], reader.by_oversight),
    ).fetchall()
    if isinstance(artifact_id, str) and artifact_id:
        named = _named_file(conn, answer, reader, artifact_id)
        rows = [named, *rows] if named else rows
    files: dict[str, dict[str, Any]] = {}
    for row in rows:
        if _may_open(reader, row):
            shown = {key: row[key] for key in ("artifact_id", "name", "kind", "size_bytes")}
            files.setdefault(row["artifact_id"], shown)
    return list(files.values())


def _named_file(conn, answer: CitedAnswer, reader: Reader, artifact_id: str) -> dict[str, Any] | None:
    return conn.execute(
        f"""select a.artifact_id, a.name, a.kind, a.size_bytes, a.label_ids, a.epoch, a.space_id, a.created_at
            from artifact a left join task t on t.task_id = a.task_id
            where a.artifact_id = %s and a.space_id = %s
              and (%s or (a.deleted_at is null and not {LEFT_BY_UNFINISHED_CHILD}))""",
        (artifact_id, answer.space_id, reader.by_oversight),
    ).fetchone()


def _may_open(reader: Reader, row: dict[str, Any]) -> bool:
    return row["epoch"] >= reader.first_epoch and reader.can_read(row["label_ids"])
