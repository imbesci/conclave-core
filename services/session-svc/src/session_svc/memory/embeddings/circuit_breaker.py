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

import logging
import threading
import time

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


_BACKOFF_LOCK = threading.Lock()


_EMBED_BACKOFF: dict[tuple[str, str], tuple[int, float]] = {}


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
