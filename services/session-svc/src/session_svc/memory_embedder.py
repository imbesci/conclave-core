"""Pluggable embedding backend for autonomous agent memory (Locked Decision #5).

Supports three modes selected via ``CONCLAVE_MEMORY_EMBEDDER``:
- ``auto`` (default): Uses OpenRouter ``POST /api/v1/embeddings`` when ``platform_config.model_provider == 'openrouter'``
  and an OpenRouter API key is configured (stored in ``encrypted_secret`` or ``OPENROUTER_API_KEY``); otherwise falls back
  to local ONNX ``fastembed`` if installed, or gracefully degrades to ``None`` (lexical FTS + keywords + pg_trgm +
  Eligible Memory Directory).
- ``openrouter``: Uses OpenRouter ``POST /api/v1/embeddings`` with the existing encrypted OpenRouter key.
- ``local_onnx``: Zero-egress local CPU embeddings via ``fastembed`` (default ``BAAI/bge-small-en-v1.5``, 384d).
- ``none`` / ``off`` / ``disabled``: Disabled (tests, CI, or lexical-only mode).

Security & Reliability invariants (M7, L12):
- Embedding HTTP calls run strictly OUTSIDE Postgres transactions with tight timeouts and a circuit breaker.
- Labelled or untrusted memories NEVER egress to external embedding APIs (OpenRouter); only local ONNX embeds them.
- Content hash covers title + subject_key + keywords + body so keyword edits trigger re-embedding.
- Non-finite (NaN/Inf) or zero-norm vectors are rejected; failed memory items enter exponential backoff.
- Vectors for removed, expired, or superseded memories are deleted automatically.
"""

from __future__ import annotations

import hashlib
import logging
import math
import os
import threading
import time
import zlib
from dataclasses import dataclass
from typing import Any, Protocol

import httpx

from .config_common import latest_platform_config
from .secrets_crypto import _decrypt_provider_secret, load_secret

log = logging.getLogger("conclave.memory_embedder")

DEFAULT_OPENROUTER_EMBED_MODEL = "openai/text-embedding-3-small"
DEFAULT_OPENROUTER_EMBED_DIMS = 512
DEFAULT_LOCAL_ONNX_MODEL = "BAAI/bge-small-en-v1.5"
DEFAULT_LOCAL_ONNX_DIMS = 384
OPENROUTER_EMBEDDINGS_URL = "https://openrouter.ai/api/v1/embeddings"
MAX_EMBED_TEXT_CHARS = 8_000
QUERY_EMBED_TIMEOUT_SECONDS = 2.5
BATCH_EMBED_TIMEOUT_SECONDS = 6.0

_CIRCUIT_LOCK = threading.Lock()
_CIRCUIT_CONSECUTIVE_FAILURES = 0
_CIRCUIT_OPEN_UNTIL = 0.0
_CIRCUIT_THRESHOLD = 3
_CIRCUIT_COOLDOWN_SECONDS = 60.0

# Per-(memory_id, content_hash) exponential backoff: {key: (attempt_count, retry_after_monotonic)}
_BACKOFF_LOCK = threading.Lock()
_EMBED_BACKOFF: dict[tuple[str, str], tuple[int, float]] = {}


class MemoryEmbedder(Protocol):
    @property
    def model_id(self) -> str: ...

    @property
    def dims(self) -> int: ...

    @property
    def is_external_egress(self) -> bool: ...

    def embed(self, texts: list[str], *, timeout_seconds: float | None = None) -> list[list[float]]: ...


def _circuit_is_open() -> bool:
    with _CIRCUIT_LOCK:
        return time.monotonic() < _CIRCUIT_OPEN_UNTIL


def _record_circuit_success() -> None:
    global _CIRCUIT_CONSECUTIVE_FAILURES, _CIRCUIT_OPEN_UNTIL
    with _CIRCUIT_LOCK:
        _CIRCUIT_CONSECUTIVE_FAILURES = 0
        _CIRCUIT_OPEN_UNTIL = 0.0


def _record_circuit_failure() -> None:
    global _CIRCUIT_CONSECUTIVE_FAILURES, _CIRCUIT_OPEN_UNTIL
    with _CIRCUIT_LOCK:
        _CIRCUIT_CONSECUTIVE_FAILURES += 1
        if _CIRCUIT_CONSECUTIVE_FAILURES >= _CIRCUIT_THRESHOLD:
            _CIRCUIT_OPEN_UNTIL = time.monotonic() + _CIRCUIT_COOLDOWN_SECONDS
            log.warning(
                "memory embedder circuit opened for %ss after %d failures",
                _CIRCUIT_COOLDOWN_SECONDS,
                _CIRCUIT_CONSECUTIVE_FAILURES,
            )


def _should_skip_backoff(memory_id: str, content_hash: str) -> bool:
    now = time.monotonic()
    with _BACKOFF_LOCK:
        entry = _EMBED_BACKOFF.get((memory_id, content_hash))
        if entry is None:
            return False
        return now < entry[1]


def _mark_backoff_failure(memory_id: str, content_hash: str) -> None:
    now = time.monotonic()
    with _BACKOFF_LOCK:
        attempts, _ = _EMBED_BACKOFF.get((memory_id, content_hash), (0, 0.0))
        attempts += 1
        delay = min(3600.0, 60.0 * (2 ** min(attempts - 1, 6)))
        if len(_EMBED_BACKOFF) > 4096:
            _EMBED_BACKOFF.clear()
        _EMBED_BACKOFF[(memory_id, content_hash)] = (attempts, now + delay)


def _clear_backoff(memory_id: str, content_hash: str) -> None:
    with _BACKOFF_LOCK:
        _EMBED_BACKOFF.pop((memory_id, content_hash), None)


def _validate_and_normalize_vector(vec: list[float]) -> list[float]:
    if not isinstance(vec, list) or not (32 <= len(vec) <= 4096):
        raise ValueError("embedding vector dimensions must be between 32 and 4096")
    floats: list[float] = []
    sq_sum = 0.0
    for x in vec:
        v = float(x)
        if not math.isfinite(v):
            raise ValueError("embedding vector contains non-finite value (NaN or Inf)")
        floats.append(v)
        sq_sum += v * v
    norm = math.sqrt(sq_sum)
    if not math.isfinite(norm) or norm < 1e-8:
        raise ValueError("embedding vector has zero or non-finite norm")
    return [v / norm for v in floats]


def to_pgvector(vec: list[float]) -> str:
    normed = _validate_and_normalize_vector(vec)
    return "[" + ",".join(f"{v:.6f}" for v in normed) + "]"


def cosine_similarity(a: list[float], b: list[float]) -> float:
    if not a or len(a) != len(b):
        return 0.0
    try:
        na = _validate_and_normalize_vector(a)
        nb = _validate_and_normalize_vector(b)
    except ValueError:
        return 0.0
    dot = sum(x * y for x, y in zip(na, nb, strict=True))
    return max(-1.0, min(1.0, dot))


@dataclass
class OpenRouterMemoryEmbedder:
    api_key: str
    _model_id: str = DEFAULT_OPENROUTER_EMBED_MODEL
    _dims: int = DEFAULT_OPENROUTER_EMBED_DIMS
    timeout_seconds: float = BATCH_EMBED_TIMEOUT_SECONDS

    @property
    def model_id(self) -> str:
        return f"openrouter:{self._model_id}:{self._dims}"

    @property
    def dims(self) -> int:
        return self._dims

    @property
    def is_external_egress(self) -> bool:
        return True

    def embed(self, texts: list[str], *, timeout_seconds: float | None = None) -> list[list[float]]:
        if not texts:
            return []
        if _circuit_is_open():
            raise RuntimeError("OpenRouter embeddings circuit breaker is open")
        cleaned = [t[:MAX_EMBED_TEXT_CHARS] if t else " " for t in texts]
        payload: dict[str, Any] = {
            "model": self._model_id,
            "input": cleaned,
        }
        # OpenAI text-embedding-3-* and Qwen3 embedding models accept explicit `dimensions`.
        if self._dims > 0 and ("text-embedding-3" in self._model_id or "qwen3-embedding" in self._model_id):
            payload["dimensions"] = self._dims
        t_out = timeout_seconds if timeout_seconds is not None else self.timeout_seconds
        try:
            with httpx.Client(timeout=t_out) as client:
                resp = client.post(
                    OPENROUTER_EMBEDDINGS_URL,
                    headers={
                        "Authorization": f"Bearer {self.api_key}",
                        "Content-Type": "application/json",
                        "HTTP-Referer": "https://conclave.local",
                        "X-Title": "Conclave Memory",
                    },
                    json=payload,
                )
                resp.raise_for_status()
                data = resp.json()
            items = data.get("data") or []
            items_sorted = sorted(items, key=lambda x: int(x.get("index", 0)))
            out: list[list[float]] = []
            for item in items_sorted:
                raw = item.get("embedding")
                if not isinstance(raw, list) or not raw:
                    raise ValueError("OpenRouter embeddings response missing vector")
                vec = _validate_and_normalize_vector(raw)
                if self._dims <= 0:
                    self._dims = len(vec)
                out.append(vec)
            if len(out) != len(texts):
                raise ValueError(f"OpenRouter embeddings count mismatch: expected {len(texts)}, got {len(out)}")
            _record_circuit_success()
            return out
        except Exception:
            _record_circuit_failure()
            raise


_LOCAL_ONNX_LOCK = threading.Lock()
_LOCAL_ONNX_CACHE: dict[str, Any] = {}


class LocalOnnxMemoryEmbedder:
    """Zero-egress local ONNX embeddings backed by optional `fastembed`."""

    def __init__(self, model_name: str = DEFAULT_LOCAL_ONNX_MODEL) -> None:
        self._model_name = model_name
        self._dims = DEFAULT_LOCAL_ONNX_DIMS

    @property
    def model_id(self) -> str:
        return f"local_onnx:{self._model_name}"

    @property
    def dims(self) -> int:
        return self._dims

    @property
    def is_external_egress(self) -> bool:
        return False

    def _load(self) -> Any:
        with _LOCAL_ONNX_LOCK:
            cached = _LOCAL_ONNX_CACHE.get(self._model_name)
            if cached is not None:
                return cached
            from fastembed import TextEmbedding  # type: ignore[import-not-found]

            inst = TextEmbedding(model_name=self._model_name)
            _LOCAL_ONNX_CACHE[self._model_name] = inst
            return inst

    def embed(self, texts: list[str], *, timeout_seconds: float | None = None) -> list[list[float]]:
        if not texts:
            return []
        model = self._load()
        cleaned = [t[:MAX_EMBED_TEXT_CHARS] if t else " " for t in texts]
        vectors = [_validate_and_normalize_vector(list(vec)) for vec in model.embed(cleaned)]
        if vectors:
            self._dims = len(vectors[0])
        return vectors


def _resolve_openrouter_api_key(conn) -> str:
    env_key = (os.environ.get("OPENROUTER_API_KEY") or "").strip()
    if conn is not None:
        try:
            row = load_secret(conn, "provider", provider="openrouter")
            if row and row.get("ciphertext") and row.get("nonce"):
                key = _decrypt_provider_secret("openrouter", bytes(row["ciphertext"]), bytes(row["nonce"])).strip()
                if key:
                    return key
        except Exception as exc:  # noqa: BLE001
            log.debug("openrouter provider secret lookup skipped: %s", exc)
    return env_key


def _fastembed_available() -> bool:
    try:
        import fastembed  # noqa: F401
        return True
    except Exception:  # noqa: BLE001
        return False


def resolve_memory_embedder(conn) -> MemoryEmbedder | None:
    """Resolve the active pluggable embedder based on env + live platform_config, or None when disabled."""
    mode = (os.environ.get("CONCLAVE_MEMORY_EMBEDDER") or "auto").strip().lower()
    if mode in ("none", "off", "disabled", "0", "false"):
        return None
    # Never issue live outbound embedding HTTP calls during pytest unless explicitly forced.
    if os.environ.get("PYTEST_CURRENT_TEST") and mode == "auto":
        return None

    if mode == "local_onnx":
        if not _fastembed_available():
            log.warning("CONCLAVE_MEMORY_EMBEDDER=local_onnx requested, but fastembed is not installed")
            return None
        name = (os.environ.get("CONCLAVE_MEMORY_ONNX_MODEL") or DEFAULT_LOCAL_ONNX_MODEL).strip()
        return LocalOnnxMemoryEmbedder(name)

    or_model = (os.environ.get("CONCLAVE_MEMORY_EMBEDDING_MODEL") or DEFAULT_OPENROUTER_EMBED_MODEL).strip()
    try:
        or_dims = int(os.environ.get("CONCLAVE_MEMORY_EMBEDDING_DIMS") or DEFAULT_OPENROUTER_EMBED_DIMS)
    except ValueError:
        or_dims = DEFAULT_OPENROUTER_EMBED_DIMS

    if mode == "openrouter":
        key = _resolve_openrouter_api_key(conn)
        if not key:
            return None
        return OpenRouterMemoryEmbedder(api_key=key, _model_id=or_model, _dims=or_dims)

    # Auto mode: honor live platform_config.model_provider == 'openrouter' first, then optional local ONNX.
    provider = ""
    if conn is not None:
        try:
            pc = latest_platform_config(conn)
            provider = str(pc.get("model_provider") or "").strip().lower()
        except Exception:  # noqa: BLE001
            provider = ""
    if provider == "openrouter":
        key = _resolve_openrouter_api_key(conn)
        if key:
            return OpenRouterMemoryEmbedder(api_key=key, _model_id=or_model, _dims=or_dims)
    if _fastembed_available():
        name = (os.environ.get("CONCLAVE_MEMORY_ONNX_MODEL") or DEFAULT_LOCAL_ONNX_MODEL).strip()
        return LocalOnnxMemoryEmbedder(name)
    return None


def memory_embedding_text(title: str, body: str, keywords: list[str] | None = None, subject_key: str = "") -> str:
    parts = [p.strip() for p in (title, subject_key, " ".join(keywords or []), body) if p and p.strip()]
    return "\n".join(parts)[:MAX_EMBED_TEXT_CHARS]


def embedding_content_hash(title: str, body: str, keywords: list[str] | None = None, subject_key: str = "") -> str:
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
    except Exception as exc:  # noqa: BLE001
        log.debug("query embedding skipped (%s): %s", emb.model_id, exc)
    return None, None


def upsert_memory_embedding(conn, memory_id: str, *, model_id: str, content_sha256: str, vector: list[float]) -> None:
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


_BACKFILL_LOCK = threading.Lock()


def _select_pending_rows(conn, emb: MemoryEmbedder, batch_size: int) -> list[dict[str, Any]]:
    # M7: Never send labelled or untrusted memories to an external embedding API (OpenRouter).
    # Low-5: Filter missing/stale embeddings in SQL BEFORE limit so already-embedded recent rows
    # never starve older unembedded rows after a model swap or outage!
    egress_filter = (
        "and coalesce(cardinality(m.label_ids), 0) = 0 and not m.untrusted"
        if emb.is_external_egress
        else ""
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
        ch = embedding_content_hash(r["title"], r["body"], list(r.get("keywords") or []), r.get("subject_key") or "")
        if r.get("existing_hash") == ch:
            unchanged_rows.append((r["memory_id"], r["mem_updated_at"]))
            continue
        if len(out) >= limit_out:
            continue
        if _should_skip_backoff(r["memory_id"], ch):
            continue
        out.append({**dict(r), "target_hash": ch})
    # Low-5: Touch updated_at ONLY when m.updated_at still matches the snapshot we hashed so unchanged metadata
    # bumps converge out immediately without ever masking a concurrent content edit!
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
            memory_embedding_text(r["title"], r["body"], list(r.get("keywords") or []), r.get("subject_key") or "")
            for r in pending
        ]
        try:
            vectors = emb.embed(texts, timeout_seconds=BATCH_EMBED_TIMEOUT_SECONDS)
        except Exception as exc:  # noqa: BLE001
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
        memory_embedding_text(r["title"], r["body"], list(r.get("keywords") or []), r.get("subject_key") or "")
        for r in pending
    ]
    try:
        vectors = emb.embed(texts, timeout_seconds=BATCH_EMBED_TIMEOUT_SECONDS)
    except Exception as exc:  # noqa: BLE001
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
