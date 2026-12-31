from __future__ import annotations

import logging
import os
import threading
from dataclasses import dataclass
from typing import Any

import httpx

from session_svc.config.platform_settings import latest_platform_config
from session_svc.config.secrets.encryption import _decrypt_provider_secret
from session_svc.config.secrets.store import load_secret
from session_svc.memory.embeddings.circuit_breaker import (
    BATCH_EMBED_TIMEOUT_SECONDS,
    DEFAULT_LOCAL_ONNX_DIMS,
    DEFAULT_LOCAL_ONNX_MODEL,
    DEFAULT_OPENROUTER_EMBED_DIMS,
    DEFAULT_OPENROUTER_EMBED_MODEL,
    MAX_EMBED_TEXT_CHARS,
    OPENROUTER_EMBEDDINGS_URL,
    _circuit_is_open,
    _record_circuit_failure,
    _record_circuit_success,
)
from session_svc.memory.embeddings.vectors import MemoryEmbedder, _validate_and_normalize_vector

log = logging.getLogger("conclave.memory_embedder")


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
                raise ValueError(
                    f"OpenRouter embeddings count mismatch: expected {len(texts)}, got {len(out)}"
                )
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
            from fastembed import TextEmbedding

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
                key = _decrypt_provider_secret(
                    "openrouter", bytes(row["ciphertext"]), bytes(row["nonce"])
                ).strip()
                if key:
                    return key
        except Exception as exc:
            log.debug("openrouter provider secret lookup skipped: %s", exc)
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
