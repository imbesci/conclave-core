from __future__ import annotations

import math
from typing import Protocol


class MemoryEmbedder(Protocol):
    @property
    def model_id(self) -> str: ...

    @property
    def dims(self) -> int: ...

    @property
    def is_external_egress(self) -> bool: ...

    def embed(self, texts: list[str], *, timeout_seconds: float | None = None) -> list[list[float]]: ...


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
