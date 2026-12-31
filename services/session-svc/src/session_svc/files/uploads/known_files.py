from __future__ import annotations

from conclave_labels import label_set_readable
from conclave_policy import viewer_permitted

from session_svc.files.uploads.room_files import _room_file_min_epoch
from session_svc.governance.content_guard.admission import space_admission_labels


def _division_upload_labels(conn, space: dict) -> list[int]:
    """Attach declared admission label(s) to uploads in division spaces and deal-bound private rooms."""
    return space_admission_labels(conn, space)


def known_files(conn, space: dict, viewer: str, sha256s: list[str]) -> dict[str, dict]:
    """Files with these contents that ``viewer`` and the room's agents can use now, by hash.

    A copy from before the newest member joined doesn't count: uploading it again is how a private room shares it with
    them. One whose text couldn't be read doesn't count either, so it can be tried again.
    """
    rows = conn.execute(
        """select a.artifact_id, a.name, a.label_ids, a.content_sha256 from artifact a left join file_text f using (artifact_id)
           where a.space_id = %s and a.content_sha256 = any(%s) and a.content_sha256 <> '' and a.epoch >= %s
             and a.uploaded_by is not null and a.deleted_at is null
             and (a.classification_state = 'ready' or a.uploaded_by = %s)
             and coalesce(f.state, 'ready') <> 'failed'
           order by a.created_at""",
        (space["space_id"], sha256s, _room_file_min_epoch(conn, space), viewer),
    ).fetchall()
    mine = viewer_permitted(conn, viewer) if rows else set()
    out: dict[str, dict] = {}
    for r in rows:
        if label_set_readable(r["label_ids"], mine):
            out.setdefault(r["content_sha256"], {"artifact_id": r["artifact_id"], "name": r["name"]})
    return out
