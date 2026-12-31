"""Unified deal/group content classification, MIP sensitivity mapping, and room flow enforcement.

Every human-ingested surface (uploads, versions, direct edits, background-extracted file text, chat/task
messages, bridge messages, steers, document comments, manual memories, grids, question sets, monitors,
workflows, diagrams, calculators, skills, room names, and agent-authored posts/drafts) calls into this
module so that:
* Deal-bound private rooms and division spaces automatically attach their declared admission labels.
* Text matching any ``acg_group.dlp_patterns`` regex (after NFKC + invisible-char stripping + homoglyph
  folding, scanned across full overlapping windows without silent truncation) automatically inherits that
  group's label.
* Files carrying Microsoft Purview / MIP sensitivity labels map by GUID first (with explicit unrestricted
  label support via ``platform_config.unrestricted_sensitivity_labels``) and fail closed on any unmapped
  or unreadable sensitivity label.
* Network-folder imports carry ``any_of`` labels for their ``allowed_groups``.
* Content whose resulting label set exceeds the actor's clearance or the room's current epoch fails closed
  with a neutral 403 message that never reveals deal names, groups, or which member caused the block.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from collections.abc import Iterable
from typing import Any

from fastapi import HTTPException

NEUTRAL_RESTRICTED_MSG = "This content is restricted and cannot be shared in this room."


UNREADABLE_MIP_SENTINEL = "__conclave_unreadable_sensitivity_label__"


DLP_WINDOW_CHARS = 65_536


DLP_WINDOW_OVERLAP = 512


MAX_ADMISSION_CLAUSES = 16


_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)


_HOMOGLYPH_TABLE = str.maketrans(
    {
        "\u0430": "a",
        "\u0410": "A",
        "\u0432": "b",
        "\u0412": "B",
        "\u0441": "c",
        "\u0421": "C",
        "\u0501": "d",
        "\u0500": "D",
        "\u0435": "e",
        "\u0415": "E",
        "\u0455": "s",
        "\u0405": "S",
        "\u04bb": "h",
        "\u041d": "H",
        "\u0456": "i",
        "\u0406": "I",
        "\u0458": "j",
        "\u0408": "J",
        "\u043a": "k",
        "\u041a": "K",
        "\u043c": "m",
        "\u041c": "M",
        "\u043e": "o",
        "\u041e": "O",
        "\u0440": "p",
        "\u0420": "P",
        "\u0442": "t",
        "\u0422": "T",
        "\u0443": "y",
        "\u0423": "Y",
        "\u0445": "x",
        "\u0425": "X",
        "\u03b1": "a",
        "\u0391": "A",
        "\u03b2": "b",
        "\u0392": "B",
        "\u03b5": "e",
        "\u0395": "E",
        "\u03b6": "z",
        "\u0396": "Z",
        "\u03b7": "n",
        "\u0397": "H",
        "\u03b9": "i",
        "\u0399": "I",
        "\u03ba": "k",
        "\u039a": "K",
        "\u03bc": "m",
        "\u039c": "M",
        "\u03bd": "v",
        "\u039d": "N",
        "\u03bf": "o",
        "\u039f": "O",
        "\u03c1": "p",
        "\u03a1": "P",
        "\u03c4": "t",
        "\u03a4": "T",
        "\u03c5": "u",
        "\u03a5": "Y",
        "\u03c7": "x",
        "\u03a7": "X",
        "\u2010": "-",
        "\u2011": "-",
        "\u2012": "-",
        "\u2013": "-",
        "\u2014": "-",
        "\u2212": "-",
    }
)


_SEPARATOR_EVASION_CHARS = frozenset(
    {"\x0b", "\x0c", "\x85", "\u115f", "\u1160", "\u2800", "\u3164", "\uffa0"}
)


_ASCII_STRIP_TABLE = str.maketrans(
    {cp: None for cp in range(128) if cp not in (0x09, 0x0A, 0x0D) and (cp < 0x20 or cp == 0x7F)}
)


_ASCII_SEP_SPACE_TABLE = str.maketrans(
    {
        cp: (" " if cp in (0x0B, 0x0C) else None)
        for cp in range(128)
        if cp not in (0x09, 0x0A, 0x0D) and (cp < 0x20 or cp == 0x7F)
    }
)


def _is_invisible_dlp_char(ch: str) -> bool:
    cp = ord(ch)
    if ch in ("\n", "\r", "\t", " "):
        return False
    cat = unicodedata.category(ch)
    if cat in ("Cf", "Cc"):
        return True
    if 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF:
        return True
    if 0x180B <= cp <= 0x180F or cp == 0x034F:
        return True
    return cp in (0x115F, 0x1160, 0x3164, 0xFFA0, 0x2800)


def normalize_dlp_base(raw: str, *, sep_as_space: bool = False) -> str:
    """Normalize NFKC, strip invisible evasion characters (optionally turning blank-like separators into spaces),
    and re-normalize NFKC so split diacritics like ``и + ZWJ + U+0306`` recompose to ``й`` (P2-N9, R3-5)."""
    if not raw:
        return ""
    if raw.isascii():
        return raw.translate(_ASCII_SEP_SPACE_TABLE if sep_as_space else _ASCII_STRIP_TABLE)
    nfkc = unicodedata.normalize("NFKC", raw)
    if sep_as_space:
        cleaned = "".join(
            " " if ch in _SEPARATOR_EVASION_CHARS else ch
            for ch in nfkc
            if ch in _SEPARATOR_EVASION_CHARS or not _is_invisible_dlp_char(ch)
        )
    else:
        cleaned = "".join(ch for ch in nfkc if not _is_invisible_dlp_char(ch))
    return unicodedata.normalize("NFKC", cleaned)


def normalize_dlp_folded(raw: str, *, sep_as_space: bool = False) -> str:
    """Strip invisible chars + combining diacritics and fold Cyrillic/Greek/dash lookalikes for evasion-resistant DLP (P2-M1, P2-N9, R3-5)."""
    if not raw:
        return ""
    if raw.isascii():
        return raw.translate(_ASCII_SEP_SPACE_TABLE if sep_as_space else _ASCII_STRIP_TABLE)
    base = normalize_dlp_base(raw, sep_as_space=sep_as_space)
    if not base:
        return ""
    if base.isascii():
        return base
    decomposed = unicodedata.normalize("NFD", base)
    stripped = "".join(ch for ch in decomposed if unicodedata.category(ch) not in ("Mn", "Mc", "Me"))
    return unicodedata.normalize("NFC", stripped).translate(_HOMOGLYPH_TABLE)


def normalize_dlp_text(raw: str) -> str:
    """Canonical folded DLP normalization (alias of ``normalize_dlp_folded``)."""
    return normalize_dlp_folded(raw)


def chunk_texts_for_hash(chunks: Iterable[Any]) -> list[str]:
    """Canonical interleaved ``(heading, text)`` sequence per section so inline and background uploads produce identical text hashes (R3-3)."""
    out: list[str] = []
    for ch in chunks:
        if isinstance(ch, dict):
            h, t = ch.get("heading"), ch.get("text")
        else:
            h, t = getattr(ch, "heading", None), getattr(ch, "text", None)
        if isinstance(h, str) and h.strip():
            out.append(h)
        if isinstance(t, str) and t.strip():
            out.append(t)
    return out


def normalized_text_sha256(texts: Iterable[str]) -> str | None:
    """Compute a canonical SHA-256 digest over normalized non-trivial (>= 64 chars) extracted text (P2-M6)."""
    parts = [
        re.sub(r"\s+", " ", normalize_dlp_folded(t)).strip().casefold()
        for t in texts
        if isinstance(t, str) and t.strip()
    ]
    joined = " ".join(p for p in parts if p)
    if len(joined) < 64:
        return None
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()


def extract_text_values(obj: Any, *, _depth: int = 0) -> list[str]:
    """Recursively collect every non-empty string key and value from arbitrary JSON structures (P2-H2, P1-L3).

    Refuses payloads nested past 16 levels instead of silently skipping deep content.
    """
    if obj is None:
        return []
    if _depth > 16:
        raise HTTPException(400, "payload nesting exceeds maximum depth")
    if isinstance(obj, str):
        return [obj] if obj.strip() else []
    if isinstance(obj, dict):
        out: list[str] = []
        for k, v in obj.items():
            if isinstance(k, str) and k.strip():
                out.append(k)
            out.extend(extract_text_values(v, _depth=_depth + 1))
        return out
    if isinstance(obj, (list, tuple)):
        out = []
        for item in obj:
            out.extend(extract_text_values(item, _depth=_depth + 1))
        return out
    return []
