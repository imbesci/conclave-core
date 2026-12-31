from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from conclave_contracts import EvidenceRef

from session_svc.claims.evidence.quotes import match_quote
from session_svc.claims.evidence.scales import QuoteMatch


@dataclass
class Source:
    """One thing a run read: a warehouse row, a passage, a note, or the output of a sandbox step."""

    server: str
    object_ref: str
    task_id: str
    title: str
    text: str
    label_id: int
    kind: str = ""
    artifact_id: str | None = None
    doc: str = ""
    page: int | None = None
    pages: int = 1
    sheet: str | None = None
    code: str = ""
    inputs: list[Any] = field(default_factory=list)
    written_by_agent: bool = False


def run_sources(
    conn,
    root_task_id: str,
    *,
    server: str | None = None,
    object_ref: str | None = None,
    artifact_id: str | None = None,
    limit: int = 600,
) -> list[Source]:
    """Everything a run read, with the text it saw. Passages of room files come from the stored file, which doesn't
    change, because the log keeps only the first part of a long one."""
    rows = conn.execute(
        """select r.task_id, r.server, r.object_ref, r.label_id, r.evidence, c.text as chunk_text, c.heading, c.page as chunk_page
           from read_log r
           left join space_file_chunk c on r.server = 'room_files' and c.chunk_id = r.object_ref
           where r.root_task_id = %s and r.evidence <> '{}'::jsonb
             and (%s::text is null or r.server = %s)
             and (%s::text is null or r.object_ref = %s or (%s::text is not null and r.evidence->>'artifact_id' = %s))
           order by r.id limit %s""",
        (root_task_id, server, server, object_ref, object_ref, artifact_id, artifact_id, limit),
    ).fetchall()
    out: list[Source] = []
    for r in rows:
        ev = r["evidence"] if isinstance(r["evidence"], dict) else {}
        art = ev.get("artifact_id") if isinstance(ev.get("artifact_id"), str) else None
        if r["server"] == "artifacts":
            out.extend(_file_sources(conn, r))
            continue
        ref = r["object_ref"] or ""
        text = _flatten({**ev, "text": r["chunk_text"]} if r["chunk_text"] else ev)
        page = ev.get("page") if ev.get("page") is not None else r["chunk_page"]
        heading = str(ev.get("heading") or r["heading"] or "")
        out.append(
            Source(
                server=r["server"],
                object_ref=ref,
                task_id=r["task_id"],
                title=str(ev.get("title") or ref),
                text=text,
                label_id=r["label_id"],
                kind=str(ev.get("kind") or ""),
                artifact_id=art,
                doc=f"{r['server']}:{art or ev.get('doc_id') or ref}",
                page=int(page) if page is not None else None,
                pages=max(1, int(ev.get("pages") or 1)),
                sheet=heading.split(":", 1)[1].strip()[:200]
                if heading.lower().startswith("sheet:")
                else None,
                code=str(ev.get("code") or ""),
                inputs=ev["inputs"] if isinstance(ev.get("inputs"), list) else [],
            )
        )
    return out


def _file_sources(conn, r: dict) -> list[Source]:
    """``artifacts.read`` logs only a title, but a version of a file never changes, so read what the run was given."""
    art = conn.execute(
        """select artifact_id, coalesce(title, name) as title, inline_content, task_id, uploaded_by from artifact
           where artifact_id = %s""",
        (r["object_ref"],),
    ).fetchone()
    if not art:
        return []
    chunks = (
        [{"page": None, "heading": "", "text": art["inline_content"]}]
        if art["inline_content"] is not None
        else conn.execute(
            "select page, heading, text from space_file_chunk where artifact_id = %s order by ord limit 40",
            (art["artifact_id"],),
        ).fetchall()
    )
    return [
        Source(
            server="artifacts",
            object_ref=art["artifact_id"],
            task_id=r["task_id"],
            title=art["title"],
            text=c["text"],
            label_id=r["label_id"],
            kind="artifact",
            artifact_id=art["artifact_id"],
            doc=f"room_files:{art['artifact_id']}",
            page=c["page"],
            sheet=c["heading"].split(":", 1)[1].strip()[:200]
            if str(c["heading"] or "").lower().startswith("sheet:")
            else None,
            written_by_agent=art["task_id"] is not None,
        )
        for c in chunks
        if c["text"]
    ]


def source_text(conn, root_task_id: str, ref: EvidenceRef) -> str:
    """What the run actually read from this source. Only sources in the run's own read log count: a citation to
    something it never opened has no text here, and so can never be confirmed."""
    found = run_sources(
        conn,
        root_task_id,
        server=ref.server,
        object_ref=ref.object_ref,
        artifact_id=ref.artifact_id,
        limit=400,
    )
    exact = [s for s in found if s.object_ref == ref.object_ref]
    return "\n".join(s.text for s in exact or found if s.text and _covers_page(s, ref.page))


def _covers_page(s: Source, page: int | None) -> bool:
    """A document read whole is logged once, with its first page and how many pages it has."""
    return page is None or s.page is None or s.page <= page < s.page + s.pages


_NOT_CONTENT = {
    "kind", "doc_id", "artifact_id", "chunk_id", "uploaded_by", "page", "pages", "passage", "score", "code", "cell", "sql",
    "exit_code", "inputs", "task_sources", "session_id",
}  # fmt: skip


_PROSE = {"text", "stdout", "stderr"}


def _flatten(value: Any) -> str:
    if isinstance(value, dict):
        return "\n".join(
            _flatten(v) if isinstance(v, (dict, list)) else str(v) if k in _PROSE else f"{k}: {v}"
            for k, v in value.items()
            if k not in _NOT_CONTENT and v not in (None, "")
        )
    if isinstance(value, list):
        return "\n".join(_flatten(v) for v in value)
    return str(value)


def check_evidence(conn, root_task_id: str, ref: EvidenceRef) -> QuoteMatch:
    """Whether the cited source, as this run read it, contains the quote."""
    return match_quote(ref.quote, source_text(conn, root_task_id, ref))
