from __future__ import annotations

from collections.abc import Iterable
from typing import Any, Literal

from pydantic import BaseModel, Field

from session_svc.automation.events.emitting import emit

MAX_FILE_BYTES = 128 * 1024 * 1024


MAX_PAGES = 20_000


MAX_INLINE_SECTIONS = 2_000


MAX_SECTIONS = 60_000


MAX_SECTION_CHARS = 8_000


MAX_ATTEMPTS = 3


STALE_SECONDS = 180


TextState = Literal["waiting", "reading", "ready", "no_text", "failed"]


INSERT_SECTION = """
    insert into space_file_chunk (chunk_id, artifact_id, space_id, epoch, page, ord, heading, text)
    values (%s, %s, %s, %s, %s, %s, %s, %s) on conflict (chunk_id) do nothing
"""


class SectionIn(BaseModel):
    page: int | None = Field(default=None, ge=1, le=MAX_PAGES)
    ord: int | None = Field(default=None, ge=0, le=MAX_SECTIONS)
    heading: str = Field(default="", max_length=240)
    text: str = Field(min_length=1, max_length=MAX_SECTION_CHARS)


def _clean(value: Any) -> str:
    return str(value or "").replace("\x00", "")


def _insert_sections(conn, art: dict, sections: Iterable[dict[str, Any]], *, start: int = 0) -> int:
    rows = []
    for i, s in enumerate(sections):
        text = _clean(s.get("text")).strip("\r\n")
        if text.strip():
            rows.append(
                (
                    f"{art['artifact_id']}#{start + i}",
                    art["artifact_id"],
                    art["space_id"],
                    art["epoch"],
                    s.get("page"),
                    start + i,
                    _clean(s.get("heading"))[:240],
                    text[:MAX_SECTION_CHARS],
                )
            )
    if rows:
        with conn.cursor() as cur:
            cur.executemany(INSERT_SECTION, rows)
    return len(rows)


def _announce(conn, art: dict, state: str) -> None:
    emit(
        conn,
        "file.text_failed" if state == "failed" else "file.text_ready",
        ref_id=art["artifact_id"],
        space_id=art["space_id"],
        epoch=art["epoch"],
        actor=art.get("uploaded_by"),
        label_ids=art["label_ids"],
        payload={"state": state, "kind": art["kind"]},
    )


def store_text(
    conn, art: dict, sections: list[dict[str, Any]], *, pending: bool = False, notice: str = ""
) -> str:
    """Record the text that came with a new file, or queue the file to be read. Returns its state.

    ``art`` needs artifact_id, space_id, epoch, label_ids, kind and uploaded_by.
    """
    if pending:
        state, count = "waiting", 0
    else:
        count = _insert_sections(conn, art, sections)
        state = "ready" if count else "no_text"
    conn.execute(
        """insert into file_text (artifact_id, space_id, state, notice, sections, finished_at)
           values (%s, %s, %s, %s, %s, case when %s then null else now() end)""",
        (
            art["artifact_id"],
            art["space_id"],
            state,
            _clean(notice)[:600],
            len(sections) if count else 0,
            pending,
        ),
    )
    if not pending:
        _announce(conn, art, state)
    return state


def copy_text(conn, artifact_id: str, new_artifact_id: str, new_space_id: str, epoch: int) -> None:
    """Give a copied file the same text as the original, for a diverged session."""
    conn.execute(
        """insert into space_file_chunk (chunk_id, artifact_id, space_id, epoch, page, ord, heading, text)
           select %s || '#' || ord, %s, %s, %s, page, ord, heading, text
           from space_file_chunk where artifact_id = %s""",
        (new_artifact_id, new_artifact_id, new_space_id, epoch, artifact_id),
    )
    conn.execute(
        "insert into file_page_layout (artifact_id, page, lines) select %s, page, lines from file_page_layout where artifact_id = %s",
        (new_artifact_id, artifact_id),
    )
    conn.execute(
        """insert into file_text (artifact_id, space_id, state, error, notice, sections, pages_read, finished_at)
           select %s, %s, case when state = 'reading' then 'waiting' else state end, error, notice, sections, pages_read, finished_at
           from file_text where artifact_id = %s on conflict (artifact_id) do nothing""",
        (new_artifact_id, new_space_id, artifact_id),
    )


def text_status(conn, artifact_id: str) -> dict:
    """Where reading has got to. A file without a record was made inside Conclave and has no text to wait for."""
    row = conn.execute(
        "select state, error, notice, sections, pages_read from file_text where artifact_id = %s",
        (artifact_id,),
    ).fetchone()
    return dict(row) if row else {"state": "ready", "error": "", "notice": "", "sections": 0, "pages_read": 0}


def readable_file(conn, space: dict, artifact_id: str, viewer: str) -> dict:
    """The file's row if ``viewer`` may read it now; otherwise 404, whatever the reason."""
    from session_svc.access.viewer_access.messages import visible_artifact

    art, _space_row, _mine = visible_artifact(conn, artifact_id, viewer, space_id=space["space_id"])
    return art
