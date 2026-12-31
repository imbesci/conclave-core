from __future__ import annotations

from conclave_policy import viewer_permitted

from session_svc.access.viewer_access.messages import visible_artifact, visible_message
from session_svc.verification.checks.settings import text_digest
from session_svc.verification.checks.starting import message_text
from session_svc.verification.signoff.schemas import Kind


def _subject(conn, kind: Kind, subject_id: str, viewer: str) -> tuple[dict, dict, set[int], str]:
    if kind == "message":
        row, space, mine = visible_message(conn, subject_id, viewer)
        return row, space, mine, text_digest(message_text(row))
    row, space, mine = visible_artifact(conn, subject_id, viewer)
    return row, space, mine, str(row.get("content_sha256") or "")


def _min_epoch(conn, space: dict, viewer: str) -> int:
    if space["kind"] != "private":
        return 0
    mem = conn.execute(
        "select joined_epoch from space_member where space_id = %s and principal_id = %s",
        (space["space_id"], viewer),
    ).fetchone()
    return int(mem["joined_epoch"]) if mem else 0


def why_not_approve(
    conn, kind: Kind, row: dict, viewer: str, *, space: dict, mine: set[int] | None = None
) -> str | None:
    """Why ``viewer`` can't sign this off, or ``None``. Nobody signs off their own work; asking an agent for something
    doesn't make it yours."""
    if space.get("closed_by") is not None:
        return "This room is closed."
    from session_svc.features.evaluation import is_feature_enabled

    if not is_feature_enabled(conn, "desk_signoff", viewer, space_id=space["space_id"]):
        return "Desk approval sign-off is disabled by feature flag policy."
    if kind == "message":
        if row["kind"] != "agent":
            return "Only an agent's answer can be marked as desk-approved."
        if viewer in (row["author"], row["body"].get("edited_by")):
            return "You edited this answer, so someone else has to approve it."
        return None
    permitted = sorted(mine if mine is not None else viewer_permitted(conn, viewer))
    min_ep = _min_epoch(conn, space, viewer)
    newer = conn.execute(
        """select 1 from artifact
           where series_id = %s and space_id = %s and version > %s
             and deleted_at is null
             and epoch >= %s and label_ids <@ %s::int[]
           limit 1""",
        (row["series_id"], row["space_id"], row["version"], min_ep, permitted),
    ).fetchone()
    if newer:
        return "There is a newer version of this file."
    mine_edit = conn.execute(
        "select 1 from artifact where series_id = %s and version <= %s and uploaded_by = %s limit 1",
        (row["series_id"], row["version"], viewer),
    ).fetchone()
    return "You added or edited this file, so someone else has to approve it." if mine_edit else None


def viewer_can_see_verification_sources(
    conn, space: dict, check: dict | None, viewer: str, *, task: dict | None = None
) -> bool:
    """True only if ``viewer`` may see underlying source quotes/refs for ``check`` in ``space`` (R3-H3, R4-N2)."""
    if not check:
        return False
    if space["kind"] != "private":
        return True
    mem = conn.execute(
        "select joined_epoch from space_member where space_id = %s and principal_id = %s",
        (space["space_id"], viewer),
    ).fetchone()
    if not mem:
        return False
    min_ep = int(mem["joined_epoch"])
    if int(check["epoch"]) < min_ep:
        return False
    if task and int(task["epoch"]) < min_ep:
        return False
    if check.get("root_task_id"):
        rt = conn.execute("select epoch from task where task_id = %s", (check["root_task_id"],)).fetchone()
        if rt and int(rt["epoch"]) < min_ep:
            return False
    return True
