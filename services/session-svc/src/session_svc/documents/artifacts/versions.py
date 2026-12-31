from __future__ import annotations

import re

from conclave_labels import label_set_readable
from fastapi import HTTPException


def _default_filename(title: str, render_mode: str) -> str:
    ext = {"chart": ".chart.json", "html": ".html", "svg": ".svg", "mermaid": ".mmd", "markdown": ".md"}[
        render_mode
    ]
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "-", title.strip()).strip("-.").lower()[:64] or "artifact"
    return slug if slug.endswith(ext) else f"{slug}{ext}"


def viewer_artifact(conn, space_id: str, artifact_id: str, viewer: str) -> tuple[dict, dict, dict, set[int]]:
    """``(space, membership, artifact, labels the person may read)``, or 404 if they can't see this version."""
    from session_svc.access.viewer_access.messages import visible_artifact_scope

    art, space, min_epoch, mine = visible_artifact_scope(conn, artifact_id, viewer, space_id=space_id)
    return space, {"joined_epoch": min_epoch}, art, mine


def latest_version(conn, space: dict, mem: dict, series_id: str, mine: set[int]) -> dict:
    """The newest version of a document that the person can see."""
    since = mem["joined_epoch"] if space["kind"] == "private" else 0
    rows = conn.execute(
        """select a.*, coalesce(p.display_name, a.uploaded_by) as saved_by_name from artifact a
           left join principal p on p.principal_id = a.uploaded_by
           where a.space_id = %s and a.series_id = %s and a.epoch >= %s and a.deleted_at is null order by a.version desc""",
        (space["space_id"], series_id, since),
    ).fetchall()
    return next(r for r in rows if label_set_readable(r["label_ids"], mine))


def newer_version(conn, space: dict, mem: dict, art: dict, mine: set[int]) -> HTTPException | None:
    """The refusal to send when somebody saved a version after ``art``, or None. Takes the lock that saving takes."""
    conn.execute("select artifact_id from artifact where series_id = %s for update", (art["series_id"],))
    top = latest_version(conn, space, mem, art["series_id"], mine)
    if top["version"] <= art["version"]:
        return None
    return HTTPException(
        409,
        {
            "error": "newer_version",
            "reason": f"{top['saved_by_name'] or 'The agent'} saved version {top['version']} while you were working.",
            "artifact_id": top["artifact_id"],
            "version": top["version"],
        },
    )


def refuse_if_newer(
    conn, task: dict, space: dict, art: dict, min_ep: int, permitted: set[int], *, stored_file: bool = False
) -> None:
    """409 when ``art`` isn't the newest version of its document: an agent's version built on it would drop what was
    saved since. Takes the lock that saving takes. The message is what the agent reads; for a ``stored_file`` (Word, Excel,
    PowerPoint) it names the sandbox's tools."""
    conn.execute("select artifact_id from artifact where series_id = %s for update", (art["series_id"],))
    top = conn.execute(
        """select a.artifact_id, a.version, a.epoch, a.label_ids, t.root_task_id from artifact a
           left join task t on t.task_id = a.task_id
           where a.series_id = %s and a.deleted_at is null order by a.version desc, a.created_at desc limit 1""",
        (art["series_id"],),
    ).fetchone()
    if not top or top["version"] <= art["version"]:
        return
    in_reach = space["kind"] != "private" or min_ep <= top["epoch"] <= task["epoch"]
    if not in_reach or not label_set_readable(top["label_ids"], permitted):
        raise HTTPException(
            409,
            {
                "code": "newer_version",
                "message": "Nothing was saved: this document has a newer version that this run can't open. Don't try again. "
                + (
                    "Copy the version you named into the sandbox with sandbox__load_data, change that copy with "
                    "sandbox__office_mutate by its path, and say in your answer that it is a separate document."
                    if stored_file
                    else "Save your text as a new document with artifacts__create, without a parent, and say so in your answer."
                ),
            },
        )
    newest = f"version {top['version']} of this document (artifact_id {top['artifact_id']})"
    own = top["root_task_id"] is not None and top["root_task_id"] == task["root_task_id"]
    raise HTTPException(
        409,
        {
            "code": "newer_version",
            "message": (
                f"This run already saved {newest}"
                if own
                else f"Somebody saved {newest} after the one you named"
            )
            + ", so nothing was saved now: it would have dropped those changes. "
            + (
                f"Call sandbox__office_inspect with artifact_id='{top['artifact_id']}', then make your change to that version "
                "with sandbox__office_mutate and the same artifact_id."
                if stored_file
                else f"Call artifacts__read with artifact_id='{top['artifact_id']}', then make your change to that version. "
                "To go back to older text on purpose, revise that version with the older text as its content."
            ),
            "artifact_id": top["artifact_id"],
            "version": top["version"],
        },
    )
