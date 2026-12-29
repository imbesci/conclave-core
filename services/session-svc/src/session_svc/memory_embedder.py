"""Pluggable embedding backend for autonomous agent memory (Locked Decision #5).

Supports three modes selected via ``CONCLAVE_MEMORY_EMBEDDER``:
- ``auto`` (default): Uses OpenRouter ``POST /api/v1/embeddings`` when ``platform_config.model_provider == 'openrouter'``
  and an OpenRouter API key is configured (stored in ``encrypted_secret`` or ``OPENROUTER_API_KEY``); otherwise falls back
  to local ONNX ``fastembed`` if installed, or gracefully degrades to ``None`` (lexical FTS + keywords + pg_trgm +
  Eligible Memory Directory).
- ``openrouter``: Uses OpenRouter ``POST /api/v1/embeddings`` with the existing encrypted OpenRouter key.
- ``local_onnx``: Zero-egress local CPU embeddings via ``fastembed`` (default ``BAAI/bge-small-en-v1.5``, 384d).
- ``none`` / ``off`` / ``disabled``: Disabled (tests, CI, or lexical-only mode).

Every embedding row stores ``(memory_id, model_id, dims, content_sha256, embedding vector)``. Because retrieval runs an
exact post-filter cosine scan over the task's small IFC-eligible memory set, swapping models or dimensions requires
zero DDL migrations and avoids HNSW filter starvation.
"""

from __future__ import annotations

import logging
import math
import os
import threading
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


class MemoryEmbedder(Protocol):
    @property
    def model_id(self) -> str: ...

    @property
    def dims(self) -> int: ...

    def embed(self, texts: list[str]) -> list[list[float]]: ...


def _l2_normalize(vec: list[float]) -> list[float]:
    norm = math.sqrt(sum(v * v for v in vec))
    if not norm or not math.isfinite(norm):
        return vec
    return [float(v) / norm for v in vec]


def to_pgvector(vec: list[float]) -> str:
    return "[" + ",".join(f"{float(v):.6f}" for v in vec) + "]"


def cosine_similarity(a: list[float], b: list[float]) -> float:
    if not a or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if not na or not nb:
        return 0.0
    return max(-1.0, min(1.0, dot / (na * nb)))


@dataclass
class OpenRouterMemoryEmbedder:
    api_key: str
    _model_id: str = DEFAULT_OPENROUTER_EMBED_MODEL
    _dims: int = DEFAULT_OPENROUTER_EMBED_DIMS
    timeout_seconds: float = 8.0

    @property
    def model_id(self) -> str:
        return f"openrouter:{self._model_id}:{self._dims}"

    @property
    def dims(self) -> int:
        return self._dims

    def embed(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        cleaned = [t[:MAX_EMBED_TEXT_CHARS] if t else " " for t in texts]
        payload: dict[str, Any] = {
            "model": self._model_id,
            "input": cleaned,
        }
        # OpenAI text-embedding-3-* and Qwen3 embedding models accept explicit `dimensions`.
        if self._dims > 0 and ("text-embedding-3" in self._model_id or "qwen3-embedding" in self._model_id):
            payload["dimensions"] = self._dims
        with httpx.Client(timeout=self.timeout_seconds) as client:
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
            vec = _l2_normalize([float(x) for x in raw])
            if self._dims <= 0:
                self._dims = len(vec)
            out.append(vec)
        if len(out) != len(texts):
            raise ValueError(f"OpenRouter embeddings count mismatch: expected {len(texts)}, got {len(out)}")
        return out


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

    def _load(self) -> Any:
        with _LOCAL_ONNX_LOCK:
            cached = _LOCAL_ONNX_CACHE.get(self._model_name)
            if cached is not None:
                return cached
            from fastembed import TextEmbedding  # type: ignore[import-not-found]

            inst = TextEmbedding(model_name=self._model_name)
            _LOCAL_ONNX_CACHE[self._model_name] = inst
            return inst

    def embed(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        model = self._load()
        cleaned = [t[:MAX_EMBED_TEXT_CHARS] if t else " " for t in texts]
        vectors = [_l2_normalize([float(x) for x in vec]) for vec in model.embed(cleaned)]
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
        except Exception:
            pass
    return env_key


def _fastembed_available() -> bool:
    try:
        import fastembed  # noqa: F401
        return True
    except Exception:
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
        except Exception:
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


def upsert_memory_embedding(conn, memory_id: str, *, model_id: str, content_sha256: str, vector: list[float]) -> None:
    if not vector or not (32 <= len(vector) <= 4096):
        raise ValueError("embedding vector dimensions must be between 32 and 4096")
    normed = _l2_normalize(vector)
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
        (memory_id, model_id, len(normed), content_sha256, to_pgvector(normed)),
    )


def embed_pending_memories(conn, *, batch_size: int = 24) -> int:
    """Embed active/candidate memories missing an up-to-date vector for the active embedder."""
    emb = resolve_memory_embedder(conn)
    if emb is None:
        return 0
    rows = conn.execute(
        """
        select m.memory_id, m.title, m.body, m.keywords, m.subject_key, m.body_sha256
        from memory m
        left join memory_embedding e
          on e.memory_id = m.memory_id and e.model_id = %s
        where m.status in ('active', 'candidate')
          and (e.memory_id is null or e.content_sha256 <> m.body_sha256)
        order by m.updated_at desc
        limit %s
        """,
        (emb.model_id, max(1, min(batch_size, 64))),
    ).fetchall()
    if not rows:
        return 0
    texts = [
        memory_embedding_text(r["title"], r["body"], list(r.get("keywords") or []), r.get("subject_key") or "")
        for r in rows
    ]
    try:
        vectors = emb.embed(texts)
    except Exception as exc:
        log.warning("memory embedding batch skipped (%s): %s", emb.model_id, exc)
        return 0
    saved = 0
    for row, vec in zip(rows, vectors, strict=True):
        upsert_memory_embedding(
            conn,
            row["memory_id"],
            model_id=emb.model_id,
            content_sha256=row["body_sha256"],
            vector=vec,
        )
        saved += 1
    return saved
