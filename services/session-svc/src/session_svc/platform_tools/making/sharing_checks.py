from __future__ import annotations

from fastapi import HTTPException

from session_svc.spaces.membership.task_context import _context_label_set

_CLONE_META_ALLOWLIST = frozenset(
    {
        "sheets",
        "raw_sha256",
        "sensitivity_labels",
        "page_count",
        "mime_type",
        "width",
        "height",
        "columns",
        "row_count",
    }
)


def _artifact_no_reshare(art: dict) -> bool:
    meta = art.get("meta") if isinstance(art.get("meta"), dict) else {}
    return bool(meta.get("released") or meta.get("no_reshare"))


def _check_no_reshare(conn, art: dict, *, neutral_404: bool = False) -> None:
    """Block copying any no-reshare/released artifact or one whose bytes/text match a no-reshare artifact (M7/L4)."""
    blocked = _artifact_no_reshare(art)
    if not blocked and (sha := str(art.get("content_sha256") or "")):
        blocked = bool(
            conn.execute(
                """select 1 from artifact
                   where content_sha256 = %s and content_sha256 <> ''
                     and (meta ->> 'no_reshare' = 'true' or meta ->> 'released' = 'true')
                   limit 1""",
                (sha,),
            ).fetchone()
        )
    if not blocked and (tsha := str(art.get("text_sha256") or "")):
        blocked = bool(
            conn.execute(
                """select 1 from artifact
                   where text_sha256 = %s
                     and (meta ->> 'no_reshare' = 'true' or meta ->> 'released' = 'true')
                   limit 1""",
                (tsha,),
            ).fetchone()
        )
    if blocked:
        if neutral_404:
            raise HTTPException(404, "no calculator or diagram, or file, of this person has that id")
        raise HTTPException(
            403, "Compliance-released items marked no-reshare cannot be copied to another room."
        )


def _check_agent_artifact_verification(
    conn,
    art: dict,
    source_space: dict,
    target_space: dict | None,
) -> set[int]:
    """Enforce verification gate on agent-authored artifacts leaving their room and return extra task context labels (H2)."""
    from session_svc.verification.checks.settings import room_modes
    from session_svc.verification.send_gate.provenance import require_verified_message

    is_agent = bool(art.get("task_id") or art.get("origin_is_agent"))
    if not is_agent:
        return set()
    orig_task_id = art.get("task_id")
    orig_space_id = source_space["space_id"]
    cur = art
    seen: set[str] = {art["artifact_id"]}
    for _ in range(10):
        if orig_task_id:
            break
        parent_id = cur.get("copied_from_artifact_id")
        if not parent_id or parent_id in seen:
            break
        seen.add(parent_id)
        parent = conn.execute("select * from artifact where artifact_id = %s", (parent_id,)).fetchone()
        if not parent:
            break
        cur = parent
        orig_space_id = parent["space_id"]
        orig_task_id = parent.get("task_id")

    extra_labels: set[int] = set()
    check_spaces = {source_space["space_id"], orig_space_id}
    if target_space is not None:
        check_spaces.add(target_space["space_id"])
    ver_required = any(room_modes(conn, sid)["effective"] == "required" for sid in check_spaces)

    if orig_task_id:
        t = conn.execute("select * from task where task_id = %s", (orig_task_id,)).fetchone()
        root_tid = t["root_task_id"] if t else orig_task_id
        if t:
            extra_labels |= set(_context_label_set(conn, t))
        src_agent_msg = conn.execute(
            """select * from message
               where space_id = %s and kind = 'agent' and task_id = %s
               order by created_at desc limit 1""",
            (orig_space_id, root_tid),
        ).fetchone()
        if src_agent_msg:
            require_verified_message(
                conn,
                src_agent_msg,
                target_space_id=target_space["space_id"]
                if target_space is not None
                else source_space["space_id"],
            )
        elif ver_required:
            raise HTTPException(409, "Verification is required before copying agent-created files.")
    elif ver_required:
        raise HTTPException(409, "Verification is required before copying agent-created files.")
    return extra_labels
