from __future__ import annotations

import hashlib
from typing import Any

from conclave_labels import label_set_readable

from session_svc.approvals.gate.evidence import _attachment_bytes
from session_svc.approvals.gate.refusing import Refused


def _first_shared_epoch(conn, space: dict) -> int:
    """The epoch from which everybody in a private room can see its files."""
    if space["kind"] != "private":
        return 0
    row = conn.execute(
        "select coalesce(max(joined_epoch), 0) as m from space_member where space_id = %s",
        (space["space_id"],),
    ).fetchone()
    return int(row["m"]) if row else 0


class EmailAttachments:
    """Checks the files that an email would send out: that the room may use them and that nothing in them is blocked."""

    def __init__(self, conn, space: dict, task: dict, label_ids: list[int]) -> None:
        self.label_ids = label_ids
        self.details: list[dict[str, Any]] = []
        self._conn = conn
        self._space = space
        self._task_epoch = int(task["epoch"])

    def check(self, artifact_ids: list) -> None:
        from session_svc.spaces.epochs import epoch_info

        epoch = epoch_info(self._conn, self._space["space_id"], self._task_epoch)
        if not epoch or epoch.get("end_reason") == "revocation":
            raise Refused("originating epoch is no longer active")
        self._permitted = set(epoch.get("permitted_label_ids") or [])
        self._first_epoch = _first_shared_epoch(self._conn, self._space)
        for artifact_id in artifact_ids:
            self._check_file(artifact_id)

    def _check_file(self, artifact_id: str) -> None:
        file = self._usable_file(artifact_id)
        try:
            data = _attachment_bytes(file, str(file.get("uri") or "").strip())
        except Exception:
            raise Refused(f"attachment {artifact_id} bytes are not available for outbound delivery") from None
        name = str(file.get("title") or file.get("name") or artifact_id)
        self._check_content(file, name, data)
        self.label_ids = sorted({*self.label_ids, *(int(x) for x in (file.get("label_ids") or []))})
        self.details.append(
            {
                "artifact_id": str(file["artifact_id"]),
                "name": name,
                "size_bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        )

    def _usable_file(self, artifact_id: str) -> dict:
        file = self._conn.execute(
            "select * from artifact where artifact_id = %s and space_id = %s and deleted_at is null",
            (artifact_id, self._space["space_id"]),
        ).fetchone()
        if not file or not self._first_epoch <= int(file["epoch"]) <= self._task_epoch:
            raise Refused(f"attachment {artifact_id} is not accessible in this room")
        if file.get("classification_state", "ready") != "ready":
            raise Refused(f"attachment {artifact_id} is not ready for outbound delivery")
        if not label_set_readable(file.get("label_ids") or [], self._permitted):
            raise Refused(f"attachment {artifact_id} is outside this room's permitted scope")
        return file

    def _check_content(self, file: dict, name: str, data: bytes) -> None:
        from conclave_contracts.attachment_text import Unreadable, attachment_texts

        from session_svc.documents.artifacts.content_scan import _scan_inline_dlp

        try:
            texts = attachment_texts(name, data)
        except Unreadable as exc:
            raise Refused(
                f"{name} can't be checked for sensitive content, so it can't be sent: {exc}."
            ) from exc
        stored = self._conn.execute(
            "select heading, text from space_file_chunk where artifact_id = %s order by ord",
            (file["artifact_id"],),
        ).fetchall()
        as_read = "\n".join(f"{chunk['heading']}\n{chunk['text']}" for chunk in stored)
        blocked_by = _scan_inline_dlp(self._conn, name, *texts, as_read)
        if blocked_by:
            raise Refused(f"attachment {name} blocked by DLP policy ({blocked_by})")
