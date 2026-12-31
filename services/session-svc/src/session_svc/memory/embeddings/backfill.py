from __future__ import annotations

import logging
import threading
import zlib
from typing import Any

from session_svc.memory.embeddings.circuit_breaker import (
    BATCH_EMBED_TIMEOUT_SECONDS,
    _clear_backoff,
    _mark_backoff_failure,
    _should_skip_backoff,
)
from session_svc.memory.embeddings.providers import resolve_memory_embedder
from session_svc.memory.embeddings.queries import (
    delete_stale_memory_embeddings,
    embedding_content_hash,
    memory_embedding_text,
    upsert_memory_embedding,
)
from session_svc.memory.embeddings.vectors import MemoryEmbedder

log = logging.getLogger("conclave.memory_embedder")

_BACKFILL_LOCK = threading.Lock()


def _select_pending_rows(conn, emb: MemoryEmbedder, batch_size: int) -> list[dict[str, Any]]:
    egress_filter = (
        "and coalesce(cardinality(m.label_ids), 0) = 0 and not m.untrusted" if emb.is_external_egress else ""
    )
    rows = conn.execute(
        f"""
        select m.memory_id, m.title, m.body, m.keywords, m.subject_key, m.updated_at as mem_updated_at,
               e.content_sha256 as existing_hash
        from memory m
        left join memory_embedding e
          on e.memory_id = m.memory_id and e.model_id = %s
        where m.status in ('active', 'candidate')
          and (e.memory_id is null or e.updated_at < m.updated_at)
          {egress_filter}
        order by (e.memory_id is null) desc, m.updated_at desc
        limit %s
        """,
        (emb.model_id, max(1, min(batch_size * 4, 256))),
    ).fetchall()
    out: list[dict[str, Any]] = []
    unchanged_rows: list[tuple[str, Any]] = []
    limit_out = max(1, min(batch_size, 64))
    for r in rows:
        ch = embedding_content_hash(
            r["title"], r["body"], list(r.get("keywords") or []), r.get("subject_key") or ""
        )
        if r.get("existing_hash") == ch:
            unchanged_rows.append((r["memory_id"], r["mem_updated_at"]))
            continue
        if len(out) >= limit_out:
            continue
        if _should_skip_backoff(r["memory_id"], ch):
            continue
        out.append({**dict(r), "target_hash": ch})
    for mid, seen_ts in unchanged_rows:
        conn.execute(
            """
            update memory_embedding e
            set updated_at = greatest(e.updated_at, m.updated_at)
            from memory m
            where e.memory_id = m.memory_id
              and e.model_id = %s
              and e.memory_id = %s
              and m.updated_at = %s
            """,
            (emb.model_id, mid, seen_ts),
        )
    return out


def embed_pending_memories_with_db(db, *, batch_size: int = 24) -> int:
    """Two-phase embedding backfill that NEVER holds a DB transaction open during HTTP calls (M7)."""
    if not _BACKFILL_LOCK.acquire(blocking=False):
        return 0
    try:
        lock_key = zlib.crc32(b"conclave.job.memory-embeddings")
        with db.tx() as conn:
            got = conn.execute("select pg_try_advisory_xact_lock(%s) as ok", (lock_key,)).fetchone()
            if not got or not got["ok"]:
                return 0
            delete_stale_memory_embeddings(conn)
            emb = resolve_memory_embedder(conn)
            if emb is None:
                return 0
            pending = _select_pending_rows(conn, emb, batch_size)
        if not pending:
            return 0

        texts = [
            memory_embedding_text(
                r["title"], r["body"], list(r.get("keywords") or []), r.get("subject_key") or ""
            )
            for r in pending
        ]
        try:
            vectors = emb.embed(texts, timeout_seconds=BATCH_EMBED_TIMEOUT_SECONDS)
        except Exception as exc:
            log.warning("memory embedding batch skipped (%s): %s", emb.model_id, exc)
            for r in pending:
                _mark_backoff_failure(r["memory_id"], r["target_hash"])
            return 0

        saved = 0
        with db.tx() as conn:
            for row, vec in zip(pending, vectors, strict=True):
                try:
                    alive = conn.execute(
                        "select 1 from memory where memory_id = %s and status in ('active', 'candidate')",
                        (row["memory_id"],),
                    ).fetchone()
                    if not alive:
                        continue
                    upsert_memory_embedding(
                        conn,
                        row["memory_id"],
                        model_id=emb.model_id,
                        content_sha256=row["target_hash"],
                        vector=vec,
                    )
                    _clear_backoff(row["memory_id"], row["target_hash"])
                    saved += 1
                except ValueError as exc:
                    log.warning("discarding invalid embedding for %s: %s", row["memory_id"], exc)
                    _mark_backoff_failure(row["memory_id"], row["target_hash"])
        return saved
    finally:
        _BACKFILL_LOCK.release()


def embed_pending_memories(conn, *, batch_size: int = 24) -> int:
    """Single-connection helper (used only by explicit tests/internal backfill when db object is unavailable)."""
    delete_stale_memory_embeddings(conn)
    emb = resolve_memory_embedder(conn)
    if emb is None:
        return 0
    pending = _select_pending_rows(conn, emb, batch_size)
    if not pending:
        return 0
    texts = [
        memory_embedding_text(
            r["title"], r["body"], list(r.get("keywords") or []), r.get("subject_key") or ""
        )
        for r in pending
    ]
    try:
        vectors = emb.embed(texts, timeout_seconds=BATCH_EMBED_TIMEOUT_SECONDS)
    except Exception as exc:
        log.warning("memory embedding batch skipped (%s): %s", emb.model_id, exc)
        for r in pending:
            _mark_backoff_failure(r["memory_id"], r["target_hash"])
        return 0
    saved = 0
    for row, vec in zip(pending, vectors, strict=True):
        try:
            upsert_memory_embedding(
                conn,
                row["memory_id"],
                model_id=emb.model_id,
                content_sha256=row["target_hash"],
                vector=vec,
            )
            _clear_backoff(row["memory_id"], row["target_hash"])
            saved += 1
        except ValueError as exc:
            log.warning("discarding invalid embedding for %s: %s", row["memory_id"], exc)
            _mark_backoff_failure(row["memory_id"], row["target_hash"])
    return saved
