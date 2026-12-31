from __future__ import annotations

import hashlib
import re

from fastapi import HTTPException

from session_svc.memory.memory_rules import _SECRET_PATTERNS, _SUBJECT_KEY_RE


def clean_memory_title(raw: str) -> str:
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", raw or "")
    cleaned = re.sub(r"[\r\n\t]+", " ", cleaned)
    return re.sub(r" {2,}", " ", cleaned).strip()[:160]


def clean_memory_body(raw: str) -> str:
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", raw or "")
    return cleaned.strip()[:4000]


def normalize_subject_key(raw: str | None) -> str:
    if not raw:
        return ""
    s = _SUBJECT_KEY_RE.sub(".", raw.strip().lower()).strip(".")
    s = re.sub(r"\.{2,}", ".", s)
    return s[:96]


def clean_keywords(raw: list[str] | None) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for item in raw or []:
        w = re.sub(r"[\x00-\x1f\x7f]+", " ", str(item or "")).strip()
        w = re.sub(r"\s+", " ", w)[:64]
        low = w.lower()
        if w and low not in seen:
            seen.add(low)
            out.append(w)
        if len(out) >= 16:
            break
    return out


def compute_memory_sha256(title: str, body: str) -> str:
    return hashlib.sha256(f"{title}\n{body}".encode()).hexdigest()


def contains_secret_material(*texts: str) -> bool:
    for t in texts:
        if not t:
            continue
        for pat in _SECRET_PATTERNS:
            if pat.search(t):
                return True
    return False


def assert_no_secrets(*texts: str) -> None:
    if contains_secret_material(*texts):
        raise HTTPException(
            400,
            "Memories cannot store secrets, API keys, passwords, or private key material.",
        )


def _clean_invisible(text: str) -> str:
    return re.sub(r"[\x00-\x1f\x7f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]+", " ", text or "")


def _norm_quote(text: str) -> str:
    return re.sub(r"\s+", " ", _clean_invisible(text)).strip().lower()
