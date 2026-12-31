from __future__ import annotations

import hashlib
import logging

from session_svc.memory.embeddings.circuit_breaker import MAX_EMBED_TEXT_CHARS, QUERY_EMBED_TIMEOUT_SECONDS
from session_svc.memory.embeddings.providers import resolve_memory_embedder
from session_svc.memory.embeddings.vectors import _validate_and_normalize_vector

log = logging.getLogger("conclave.memory_embedder")


def memory_embedding_text(
    title: str, body: str, keywords: list[str] | None = None, subject_key: str = ""
) -> str:
    parts = [p.strip() for p in (title, subject_key, " ".join(keywords or []), body) if p and p.strip()]
    return "\n".join(parts)[:MAX_EMBED_TEXT_CHARS]


def embedding_content_hash(
    title: str, body: str, keywords: list[str] | None = None, subject_key: str = ""
) -> str:
    """Deterministic SHA-256 over every field fed into the embedder (L12: includes keywords & subject_key)."""
    txt = memory_embedding_text(title, body, keywords, subject_key)
    return hashlib.sha256(txt.encode("utf-8")).hexdigest()


def embed_query_outside_tx(
    db,
    query: str,
    *,
    allow_external_egress: bool = True,
) -> tuple[list[float] | None, str | None]:
    """Resolve the active embedder in a short read tx, then embed ``query`` OUTSIDE any Postgres tx (M7).

    Returns ``(vector, model_id)`` or ``(None, None)`` on disabled/egress-blocked/circuit-open/timeout.
    """
    q = (query or "").strip()
    if not q:
        return None, None
    with db.tx() as conn:
        emb = resolve_memory_embedder(conn)
    if emb is None:
        return None, None
    if emb.is_external_egress and not allow_external_egress:
        return None, None
    try:
        vecs = emb.embed([q], timeout_seconds=QUERY_EMBED_TIMEOUT_SECONDS)
        if vecs:
            return vecs[0], emb.model_id
    except Exception as exc:
        log.debug("query embedding skipped (%s): %s", emb.model_id, exc)
    return None, None


def upsert_memory_embedding(
    conn, memory_id: str, *, model_id: str, content_sha256: str, vector: list[float]
) -> None:
    normed = _validate_and_normalize_vector(vector)
    conn.execute(
        """
        insert into memory_embedding (memory_id, model_id, dims, content_sha256, embedding, updated_at)
        values (%s, %s, %s, %s, %s::vector, now())
        on conflict (memory_id, model_id) do update
          set dims = excluded.dims,
              content_sha256 = excluded.content_sha256,
              embedding = excluded.embedding,
              updated_at = now()
        """,
        (memory_id, model_id, len(normed), content_sha256, "[" + ",".join(f"{v:.6f}" for v in normed) + "]"),
    )


def delete_stale_memory_embeddings(conn) -> int:
    """Remove embeddings belonging to non-active/non-candidate memories (L12)."""
    res = conn.execute(
        """
        delete from memory_embedding e
        using memory m
        where e.memory_id = m.memory_id
          and m.status not in ('active', 'candidate')
        returning e.memory_id
        """
    ).fetchall()
    return len(res)
