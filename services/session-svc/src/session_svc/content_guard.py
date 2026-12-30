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

import functools
import hashlib
import itertools
import json
import re
import unicodedata
from collections.abc import Iterable
from typing import Any

import re2
from conclave_labels import Label, label_set_readable
from conclave_policy import intern_label, viewer_permitted
from fastapi import HTTPException

from .epochs import epoch_info

NEUTRAL_RESTRICTED_MSG = "This content is restricted and cannot be shared in this room."
UNREADABLE_MIP_SENTINEL = "__conclave_unreadable_sensitivity_label__"
DLP_WINDOW_CHARS = 65_536
DLP_WINDOW_OVERLAP = 512
MAX_ADMISSION_CLAUSES = 16
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)

# Common Cyrillic / Greek / Latin confusable homoglyphs folded prior to DLP regex matching (P2-M1).
_HOMOGLYPH_TABLE = str.maketrans(
    {
        # Cyrillic lowercase & uppercase lookalikes
        "\u0430": "a", "\u0410": "A",
        "\u0432": "b", "\u0412": "B",
        "\u0441": "c", "\u0421": "C",
        "\u0501": "d", "\u0500": "D",
        "\u0435": "e", "\u0415": "E",
        "\u0455": "s", "\u0405": "S",
        "\u04bb": "h", "\u041d": "H",
        "\u0456": "i", "\u0406": "I",
        "\u0458": "j", "\u0408": "J",
        "\u043a": "k", "\u041a": "K",
        "\u043c": "m", "\u041c": "M",
        "\u043e": "o", "\u041e": "O",
        "\u0440": "p", "\u0420": "P",
        "\u0442": "t", "\u0422": "T",
        "\u0443": "y", "\u0423": "Y",
        "\u0445": "x", "\u0425": "X",
        # Greek lowercase & uppercase lookalikes
        "\u03b1": "a", "\u0391": "A",
        "\u03b2": "b", "\u0392": "B",
        "\u03b5": "e", "\u0395": "E",
        "\u03b6": "z", "\u0396": "Z",
        "\u03b7": "n", "\u0397": "H",
        "\u03b9": "i", "\u0399": "I",
        "\u03ba": "k", "\u039a": "K",
        "\u03bc": "m", "\u039c": "M",
        "\u03bd": "v", "\u039d": "N",
        "\u03bf": "o", "\u039f": "O",
        "\u03c1": "p", "\u03a1": "P",
        "\u03c4": "t", "\u03a4": "T",
        "\u03c5": "u", "\u03a5": "Y",
        "\u03c7": "x", "\u03a7": "X",
        # Dash/hyphen variants
        "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-", "\u2014": "-", "\u2212": "-",
    }
)


# Blank-like separators that can either split words (when replacing space) OR be deleted mid-word (R3-5).
_SEPARATOR_EVASION_CHARS = frozenset({"\x0b", "\x0c", "\x85", "\u115f", "\u1160", "\u2800", "\u3164", "\uffa0"})

# Precomputed C-speed translation tables for pure-ASCII fast path (bit-for-bit identical to Unicode loop).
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


# Invisible / default-ignorable characters outside Unicode category Cf that can be inserted mid-word to evade DLP (P2-N9):
# variation selectors, Mongolian free variation selectors, Combining Grapheme Joiner (U+034F), Hangul/Braille fillers.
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
    if cp in (0x115F, 0x1160, 0x3164, 0xFFA0, 0x2800):
        return True
    return False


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
    parts = [re.sub(r"\s+", " ", normalize_dlp_folded(t)).strip().casefold() for t in texts if isinstance(t, str) and t.strip()]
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


_DASH_HOMOGLYPHS = frozenset({"\u2010", "\u2011", "\u2012", "\u2013", "\u2014", "\u2212"})
_PATTERN_HOMOGLYPH_TABLE = {k: v for k, v in _HOMOGLYPH_TABLE.items() if chr(k) not in _DASH_HOMOGLYPHS}
_REGEX_META_CHARS = frozenset(r"()[]{}.*+?^$|\-")


def _nfkc_preserve_regex(pattern: str) -> str:
    """Apply NFKC only to non-ASCII characters and escape any resulting regex metacharacters like full-width （） (R4-N11)."""
    out: list[str] = []
    for ch in pattern:
        if ord(ch) < 128:
            out.append(ch)
            continue
        norm = unicodedata.normalize("NFKC", ch)
        for nc in norm:
            if nc in _REGEX_META_CHARS and nc not in _DASH_HOMOGLYPHS:
                out.append("\\" + nc)
            else:
                out.append(nc)
    return "".join(out)


def _fold_segment(seg: str) -> str:
    """Strip combining marks, fold homoglyph letters, and safely escape Unicode dashes in a pattern segment."""
    decomposed = unicodedata.normalize("NFD", seg)
    stripped = "".join(ch for ch in decomposed if unicodedata.category(ch) not in ("Mn", "Mc", "Me"))
    folded = unicodedata.normalize("NFC", stripped).translate(_PATTERN_HOMOGLYPH_TABLE)
    if not any(ch in _DASH_HOMOGLYPHS for ch in folded):
        return folded
    out: list[str] = []
    backslashes = 0
    for ch in folded:
        if ch == "\\":
            backslashes += 1
            out.append(ch)
            continue
        if ch in _DASH_HOMOGLYPHS:
            out.append("-" if (backslashes % 2 == 1) else r"\-")
        else:
            out.append(ch)
        backslashes = 0
    return "".join(out)


def _class_has_range(inner: str) -> bool:
    """True if character-class body (between '[' and ']') contains an unescaped range operator '-' (R4-N5)."""
    i = 0
    n = len(inner)
    if n > 0 and inner[0] == "^":
        i = 1
    first_item = True
    while i < n:
        ch = inner[i]
        if ch == "\\":
            i += 2
            first_item = False
            continue
        if ch == "-" and not first_item and i + 1 < n:
            return True
        first_item = False
        i += 1
    return False


def _fold_dlp_pattern(pattern: str) -> str:
    """Fold non-ASCII homoglyphs/dashes/diacritics while preserving character-class letter ranges like [А-Я] (R3-5, R4-N5)."""
    base = _nfkc_preserve_regex(pattern)
    out: list[str] = []
    buf: list[str] = []
    i = 0
    n = len(base)
    while i < n:
        ch = base[i]
        if ch == "\\":
            buf.append(base[i : i + 2])
            i += 2
            continue
        if ch == "[":
            if buf:
                out.append(_fold_segment("".join(buf)))
                buf.clear()
            # Scan to matching unescaped ']' (respecting leading '[]...' / '[^]...').
            j = i + 1
            if j < n and base[j] == "^":
                j += 1
            if j < n and base[j] == "]":
                j += 1
            while j < n:
                if base[j] == "\\":
                    j += 2
                    continue
                if base[j] == "]":
                    break
                j += 1
            if j < n and base[j] == "]":
                inner = base[i + 1 : j]
                # R4-N5: Never fold inside character classes with a range like [А-Я] or [а-яё]!
                if _class_has_range(inner):
                    out.append(base[i : j + 1])
                else:
                    out.append("[" + _fold_segment(inner) + "]")
                i = j + 1
                continue
        buf.append(ch)
        i += 1
    if buf:
        out.append(_fold_segment("".join(buf)))
    return "".join(out)


@functools.lru_cache(maxsize=1024)
def _compile_pattern(pattern: str, *, folded: bool = False):
    from .config_common import compile_safe_regex

    eff = _fold_dlp_pattern(pattern) if folded else _nfkc_preserve_regex(pattern)
    try:
        return compile_safe_regex(eff, case_sensitive=False)
    except re2.error:
        return None


def _intern_label(conn, all_of: list[str], any_of: list[str]) -> int:
    return int(intern_label(conn, Label.of(all_of, any_of)))


def validate_admission_complexity(admission: list[list[str]]) -> None:
    """Refuse overly complex DNF admission policies rather than weakening them with a fallback (P2-M5)."""
    clean = [sorted(set(alt)) for alt in admission if isinstance(alt, list) and alt]
    if not clean:
        return
    if len(clean) > MAX_ADMISSION_CLAUSES:
        raise HTTPException(400, f"admission policy has too many alternatives (max {MAX_ADMISSION_CLAUSES})")
    prod_size = 1
    for alt in clean:
        if len(alt) > MAX_ADMISSION_CLAUSES:
            raise HTTPException(400, f"admission clause has too many groups (max {MAX_ADMISSION_CLAUSES})")
        prod_size *= len(alt)
        if prod_size > MAX_ADMISSION_CLAUSES:
            raise HTTPException(400, "admission policy exceeds maximum clause complexity (16 CNF clauses)")


def space_admission_labels(conn, space: dict) -> list[int]:
    """Attach a space's declared admission label(s) for division spaces and deal-bound private rooms.

    Converts DNF admission (e.g. ``[[A], [B, C]]``) into exact equivalent conjunctive labels (``any_of=[A,B]`` AND
    ``any_of=[A,C]``) so every member who satisfies any admission alternative can read the content and no outsider can.
    Refuses policies whose exact CNF exceeds 16 clauses (P2-M5).
    """
    if space["kind"] not in ("division", "private"):
        return []
    admission = [sorted(set(alt)) for alt in (space.get("admission") or []) if isinstance(alt, list) and alt]
    if not admission:
        return []
    validate_admission_complexity(admission)
    if len(admission) == 1:
        return [_intern_label(conn, admission[0], [])]
    if all(len(alt) == 1 for alt in admission):
        return [_intern_label(conn, [], [alt[0] for alt in admission])]
    clauses: list[tuple[str, ...]] = []
    seen: set[tuple[str, ...]] = set()
    for combo in itertools.product(*admission):
        clause = tuple(sorted(set(combo)))
        if clause not in seen:
            seen.add(clause)
            clauses.append(clause)
    minimal = [c for c in clauses if not any(set(other) < set(c) for other in clauses)]
    return [_intern_label(conn, [], list(c)) for c in minimal]


def _load_group_rules(conn) -> list[dict]:
    return conn.execute(
        """select group_id, display_name, dlp_patterns, sensitivity_labels
           from acg_group
           where coalesce(array_length(dlp_patterns, 1), 0) > 0
              or coalesce(array_length(sensitivity_labels, 1), 0) > 0
           order by group_id"""
    ).fetchall()


def _load_unrestricted_mip_labels(conn) -> set[str]:
    row = conn.execute(
        "select unrestricted_sensitivity_labels from platform_config order by version desc limit 1"
    ).fetchone()
    if not row:
        return set()
    return {
        s.strip().casefold()
        for s in (row.get("unrestricted_sensitivity_labels") or [])
        if isinstance(s, str) and s.strip()
    }


def _iter_dlp_windows(texts: list[str], *, folded: bool = True, sep_as_space: bool = False) -> Iterable[str]:
    """Yield overlapping normalized 64 KiB windows across ALL input text without silent truncation (P1-H1, P2-H10)."""
    norm_fn = normalize_dlp_folded if folded else normalize_dlp_base
    buf = ""
    step = DLP_WINDOW_CHARS - DLP_WINDOW_OVERLAP
    for raw in texts:
        norm = norm_fn(raw, sep_as_space=sep_as_space)
        if not norm.strip():
            continue
        buf = f"{buf} {norm}" if buf else norm
        while len(buf) >= DLP_WINDOW_CHARS:
            yield buf[:DLP_WINDOW_CHARS]
            buf = buf[step:]
    if buf.strip():
        yield buf


def _match_group_dlp(rules: list[dict], texts: list[str]) -> set[str]:
    if not rules or not texts:
        return set()
    dlp_rules = [r for r in rules if r.get("dlp_patterns")]
    if not dlp_rules:
        return set()
    has_sep = any(any(ch in _SEPARATOR_EVASION_CHARS for ch in t) for t in texts if isinstance(t, str))
    passes: list[tuple[bool, bool]] = [(False, False), (True, False)]
    if has_sep:
        passes.extend([(False, True), (True, True)])
    matched: set[str] = set()
    # P2-N9 / R3-4 / R3-5: Linear-time RE2 matching against base NFKC AND folded text/patterns, plus
    # space-replaced blank separators when present so VT/FF/NEL/Hangul/Braille separators cannot defeat `\s+`.
    for folded, sep_as_space in passes:
        if len(matched) == len(dlp_rules):
            break
        for window in _iter_dlp_windows(texts, folded=folded, sep_as_space=sep_as_space):
            for rule in dlp_rules:
                gid = rule["group_id"]
                if gid in matched:
                    continue
                for pat in rule["dlp_patterns"]:
                    compiled = _compile_pattern(pat, folded=folded)
                    if compiled is not None and compiled.search(window):
                        matched.add(gid)
                        break
            if len(matched) == len(dlp_rules):
                break
    return matched


def _match_sensitivity_labels(
    conn, rules: list[dict], sensitivity_labels: Iterable[str]
) -> tuple[set[str], list[str]]:
    """Map Purview/MIP sensitivity labels to ACG groups (GUID-first, explicit unrestricted support, fail-closed, P2-M8)."""
    clean_in = [s.strip() for s in sensitivity_labels if isinstance(s, str) and s.strip()]
    if not clean_in:
        return set(), []
    unrestricted = _load_unrestricted_mip_labels(conn)
    by_label: dict[str, set[str]] = {}
    group_has_guid: dict[str, bool] = {}
    for rule in rules:
        gid = rule["group_id"]
        for lbl in rule.get("sensitivity_labels") or []:
            key = lbl.strip().casefold()
            if not key:
                continue
            by_label.setdefault(key, set()).add(gid)
            if _UUID_RE.fullmatch(key):
                group_has_guid[gid] = True
    all_groups = {
        r["group_id"].casefold(): r["group_id"]
        for r in conn.execute("select group_id from acg_group").fetchall()
    }
    matched: set[str] = set()
    unmapped: list[str] = []
    for raw in clean_in:
        if raw == UNREADABLE_MIP_SENTINEL:
            unmapped.append(raw)
            continue
        parts = [part.strip() for part in raw.split("|") if part.strip()]
        guid_part: str | None = None
        name_parts: list[str] = []
        for p in parts:
            if guid_part is None and _UUID_RE.fullmatch(p):
                guid_part = p.casefold()
            else:
                name_parts.append(p.casefold())

        # 1. GUID match ALWAYS takes precedence over display name (P2-M8).
        if guid_part is not None:
            if guid_part in unrestricted:
                continue
            if guid_part in by_label:
                matched |= by_label[guid_part]
                continue
            # Unknown GUID: allow display-name match ONLY against groups (or unrestricted) that did NOT bind a specific GUID.
            hit_from_name: set[str] = set()
            unrestricted_by_name = False
            for nm in name_parts:
                if nm in unrestricted and not any(_UUID_RE.fullmatch(u) for u in unrestricted):
                    unrestricted_by_name = True
                for gid in by_label.get(nm, set()):
                    if not group_has_guid.get(gid):
                        hit_from_name.add(gid)
                if nm in all_groups and not group_has_guid.get(all_groups[nm]):
                    hit_from_name.add(all_groups[nm])
            if hit_from_name:
                matched |= hit_from_name
            elif unrestricted_by_name:
                continue
            else:
                unmapped.append(raw)
            continue

        # 2. No GUID present (name-only label): check explicit unrestricted first, then mapped groups / exact group_id.
        if any(nm in unrestricted for nm in name_parts):
            continue
        hit_groups: set[str] = set()
        for nm in name_parts:
            if nm in by_label:
                hit_groups |= by_label[nm]
            elif nm in all_groups:
                hit_groups.add(all_groups[nm])
        if hit_groups:
            matched |= hit_groups
        else:
            unmapped.append(raw)
    return matched, unmapped


def classify_and_check_room_content(
    conn,
    *,
    space: dict,
    actor: str | None,
    texts: Iterable[str] = (),
    sensitivity_labels: Iterable[str] = (),
    explicit_groups: Iterable[str] = (),
    source_any_of_groups: Iterable[str] = (),
    existing_label_ids: Iterable[int] = (),
    epoch: int | None = None,
    enforce_actor: bool = True,
    enforce_epoch: bool = True,
    enforce_epoch_on_existing: bool = True,
    include_space_admission: bool = True,
) -> list[int]:
    """Classify content into canonical ``label_ids`` and enforce actor & room-epoch flow checks.

    Returns the sorted list of ``label_ids`` to stamp on the persisted item. Raises a neutral 403 if the
    content carries an unmapped sensitivity label or exceeds the actor's or room epoch's permitted labels.
    When ``enforce_epoch_on_existing=False`` (e.g., commenting on or attaching an already-in-room restricted
    artifact), pre-existing labels stay monotonically attached and actor-checked while any newly classified
    labels from human text are strictly checked against the room's epoch.
    """
    clean_texts = [t for t in texts if isinstance(t, str) and t.strip()]
    clean_mip = [s.strip() for s in sensitivity_labels if isinstance(s, str) and s.strip()]
    clean_explicit = sorted({g.strip() for g in explicit_groups if isinstance(g, str) and g.strip()})
    clean_any_of = sorted({g.strip() for g in source_any_of_groups if isinstance(g, str) and g.strip()})

    if clean_explicit or clean_any_of:
        needed = sorted(set(clean_explicit) | set(clean_any_of))
        known = {
            r["group_id"]
            for r in conn.execute("select group_id from acg_group where group_id = any(%s)", (needed,)).fetchall()
        }
        missing = sorted(set(needed) - known)
        if missing:
            # Neutral error so callers cannot probe group existence (P1-H5 / Low).
            raise HTTPException(400, "unknown or invalid classification group")

    rules = _load_group_rules(conn) if (clean_texts or clean_mip) else []
    dlp_groups = _match_group_dlp(rules, clean_texts)
    mip_groups, unmapped_mip = _match_sensitivity_labels(conn, rules, clean_mip)
    if unmapped_mip:
        raise HTTPException(403, NEUTRAL_RESTRICTED_MSG)

    existing_set: set[int] = {int(x) for x in existing_label_ids}
    admission_labels: set[int] = set(space_admission_labels(conn, space)) if include_space_admission else set()
    content_labels: set[int] = set()

    all_of_groups = sorted(dlp_groups | mip_groups | set(clean_explicit))
    if all_of_groups:
        content_labels.add(_intern_label(conn, all_of_groups, []))
    if clean_any_of:
        content_labels.add(_intern_label(conn, [], clean_any_of))

    added_labels = admission_labels | content_labels
    final_labels = sorted(existing_set | added_labels)
    if not final_labels:
        return []

    if enforce_actor and actor:
        mine = viewer_permitted(conn, actor)
        if not label_set_readable(final_labels, mine):
            raise HTTPException(403, NEUTRAL_RESTRICTED_MSG)

    if enforce_epoch:
        # P1-H8: In strict division spaces with multi-alternative admission (e.g., [[A],[B]]), division admission
        # labels are stamped by the room itself and should not self-block division writes; still check all content labels.
        if space.get("kind") == "division":
            check_pool = (existing_set - admission_labels) | content_labels if enforce_epoch_on_existing else (content_labels - existing_set)
        else:
            check_pool = final_labels if enforce_epoch_on_existing else (added_labels - existing_set)
        to_check = sorted(check_pool)
        if to_check:
            ep_num = int(space["current_epoch"]) if epoch is None else int(epoch)
            ep = epoch_info(conn, space["space_id"], ep_num)
            permitted = set(ep["permitted_label_ids"]) if ep else set()
            if not label_set_readable(to_check, permitted):
                raise HTTPException(403, NEUTRAL_RESTRICTED_MSG)

    return final_labels


def match_group_dlp_patterns(conn, texts: Iterable[str]) -> set[str]:
    """Return the set of ``group_id`` values whose DLP regex patterns match ``texts``."""
    clean_texts = [t for t in texts if isinstance(t, str) and t.strip()]
    if not clean_texts:
        return set()
    rules = _load_group_rules(conn)
    return _match_group_dlp(rules, clean_texts)


def classify_text_to_label_ids(conn, texts: Iterable[str]) -> list[int]:
    """Intern and return label IDs for every group whose DLP patterns match ``texts``."""
    matched = match_group_dlp_patterns(conn, texts)
    if not matched:
        return []
    return sorted({_intern_label(conn, [gid], []) for gid in matched})


def check_text_dlp_global(
    conn,
    *,
    actor: str | None,
    texts: Iterable[str],
    allowed_space: dict | None = None,
) -> list[int]:
    """Screen global/library/non-room text writes (skills, workflows, library calculators, room names, P2-H4).

    When ``allowed_space`` is given, delegates to ``classify_and_check_room_content``.
    Otherwise (global/division-library objects visible beyond a single deal), ANY matched deal/group DLP
    pattern is blocked with a neutral 403 unless the actor's clearance allows it and no restricted group matches.
    """
    clean_texts = [t for t in texts if isinstance(t, str) and t.strip()]
    if not clean_texts:
        return []
    if allowed_space is not None:
        return classify_and_check_room_content(
            conn,
            space=allowed_space,
            actor=actor,
            texts=clean_texts,
            enforce_actor=bool(actor),
            enforce_epoch=True,
            include_space_admission=False,
        )
    rules = _load_group_rules(conn)
    matched = _match_group_dlp(rules, clean_texts)
    if matched:
        raise HTTPException(403, NEUTRAL_RESTRICTED_MSG)
    return []


def reclassify_artifact_content(
    conn,
    art: dict,
    *,
    texts: Iterable[str] = (),
    extra_scan_texts: Iterable[str] = (),
    sensitivity_labels: Iterable[str] = (),
    mark_ready_if_permitted: bool = True,
    compute_text_hash: bool = True,
) -> tuple[list[int], bool, bool]:
    """Lock artifact, monotonically add newly discovered restricted labels, and propagate across all derivatives (P2-H6, P1-H3).

    Returns ``(updated_label_ids, labels_changed, epoch_permitted)``.
    Raises HTTPException(403) if an unmapped sensitivity label is found.
    """
    # Lock candidate artifact(s) in deterministic ascending artifact_id order FIRST so concurrent workers
    # finishing same-hash files across rooms can never AB/BA deadlock.
    text_list = list(texts)
    extra_list = list(extra_scan_texts)
    text_hash = normalized_text_sha256(text_list) if compute_text_hash else None
    peek = conn.execute(
        "select artifact_id, space_id, series_id, content_sha256, text_sha256, uri from artifact where artifact_id = %s",
        (art["artifact_id"],),
    ).fetchone()
    if not peek:
        return sorted(art.get("label_ids") or []), False, False
    cand_rows = conn.execute(
        """select artifact_id from artifact
           where artifact_id = %s
              or (space_id = %s and %s::text is not null and series_id = %s)
              or (%s::text is not null and content_sha256 <> '' and content_sha256 = %s)
              or (%s::text is not null and text_sha256 is not null and text_sha256 = %s)
              or (%s::text is not null and uri <> '' and uri = %s)""",
        (
            peek["artifact_id"],
            peek["space_id"],
            peek.get("series_id"),
            peek.get("series_id"),
            peek.get("content_sha256"),
            peek.get("content_sha256"),
            text_hash or peek.get("text_sha256"),
            text_hash or peek.get("text_sha256"),
            peek.get("uri"),
            peek.get("uri"),
        ),
    ).fetchall()
    cand_ids = sorted({r["artifact_id"] for r in cand_rows} | {peek["artifact_id"]})
    locked_rows = conn.execute(
        "select * from artifact where artifact_id = any(%s) order by artifact_id for update",
        (cand_ids,),
    ).fetchall()
    locked_by_id = {r["artifact_id"]: r for r in locked_rows}
    locked_art = locked_by_id.get(art["artifact_id"])
    if not locked_art:
        return sorted(art.get("label_ids") or []), False, False
    space = conn.execute("select * from space where space_id = %s", (locked_art["space_id"],)).fetchone()
    if not space:
        return sorted(locked_art.get("label_ids") or []), False, False
    existing = sorted({int(x) for x in (locked_art.get("label_ids") or [])})
    # R3-1 / R4-N2 / R4-N3 / R4-N4: Keep 3 label tiers strictly separate!
    # 1. `text_only`: DLP labels discovered on canonical chunk text (may spread by content_sha256, uri, series, AND text_sha256).
    # 2. `meta_only`: labels discovered ONLY in file metadata (sheet names / MIP labels) — spread ONLY to same-file copies
    #    (artifact_id, series_id, content_sha256, uri), NEVER by text_sha256 (R4-N4)!
    # 3. `inherited_only`: labels inherited from prior text_sha256 copies (which may include another room's admission label) —
    #    apply STRICTLY to locked_art + locked_art's own room derivatives, read_log, answers, task cancellation, and audit (R3-1, R4-N3)!
    text_only = classify_and_check_room_content(
        conn,
        space=space,
        actor=None,
        texts=text_list,
        sensitivity_labels=(),
        existing_label_ids=(),
        enforce_actor=False,
        enforce_epoch=False,
        include_space_admission=False,
    )
    meta_only_raw = (
        classify_and_check_room_content(
            conn,
            space=space,
            actor=None,
            texts=extra_list,
            sensitivity_labels=sensitivity_labels,
            existing_label_ids=(),
            enforce_actor=False,
            enforce_epoch=False,
            include_space_admission=False,
        )
        if (extra_list or sensitivity_labels)
        else []
    )
    meta_only = sorted(set(meta_only_raw) - set(text_only))
    content_only = sorted(set(text_only) | set(meta_only))
    updated_set = set(existing) | set(content_only)

    # P2-N12 / P2-N14: Inherit labels from prior text_sha256 copies across rooms onto locked_art ONLY,
    # and enforce compliance no_reshare/released bans on background uploads too.
    if text_hash:
        prior_hash_rows = [
            r for aid, r in locked_by_id.items() if aid != locked_art["artifact_id"] and r.get("text_sha256") == text_hash
        ]
        for r in prior_hash_rows:
            pm = r["meta"] if isinstance(r["meta"], dict) else {}
            if pm.get("no_reshare") or pm.get("released"):
                raise HTTPException(403, NEUTRAL_RESTRICTED_MSG)
            updated_set |= {int(x) for x in (r["label_ids"] or [])}

    updated = sorted(updated_set)
    ep = epoch_info(conn, locked_art["space_id"], int(locked_art["epoch"]))
    # P2-N8: Mirror classify_and_check_room_content — division admission labels are stamped by the room itself
    # and must not self-block background uploads in strict multi-alternative division spaces.
    own_div_adm = set(space_admission_labels(conn, space)) if space.get("kind") == "division" else set()
    ep_permitted = bool(
        ep and label_set_readable(sorted(updated_set - own_div_adm), set(ep["permitted_label_ids"]))
    )

    added_to_self = sorted(updated_set - set(existing))
    next_state = (
        "ready"
        if (mark_ready_if_permitted and ep_permitted)
        else ("failed" if not ep_permitted else locked_art.get("classification_state") or "ready")
    )
    conn.execute(
        """update artifact
              set label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1),
                  classification_state = %s,
                  text_sha256 = coalesce(%s, text_sha256)
            where artifact_id = %s""",
        (updated, next_state, text_hash, locked_art["artifact_id"]),
    )

    def _propagate_to_artifacts(target_ids: list[str], labels_to_add: list[int]) -> bool:
        """Monotonically stamp ``labels_to_add`` onto ``target_ids``, their room derivatives, reader tasks, and delivered answers."""
        if not target_ids or not labels_to_add:
            return False
        ordered_ids = sorted(set(target_ids))
        conn.execute(
            """update artifact
                  set label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1)
                where artifact_id = any(%s)""",
            (labels_to_add, ordered_ids),
        )
        touched_msg_ids: set[str] = set()
        for aid in ordered_ids:
            row_a = locked_by_id.get(aid)
            if not row_a:
                continue
            m_rows = conn.execute(
                """update message
                      set label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1)
                    where space_id = %s and body -> 'attachments' @> %s::jsonb
                    returning message_id""",
                (labels_to_add, row_a["space_id"], json.dumps([{"artifact_id": aid}])),
            ).fetchall()
            touched_msg_ids.update(r["message_id"] for r in m_rows)
        conn.execute(
            """update artifact_comment
                  set label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1)
                where artifact_id = any(%s)""",
            (labels_to_add, ordered_ids),
        )
        conn.execute(
            """update grid_row
                  set label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1)
                where artifact_id = any(%s)""",
            (labels_to_add, ordered_ids),
        )
        conn.execute(
            """update grid_cell c
                  set label_ids = array(select distinct unnest(c.label_ids || %s::int[]) order by 1)
                 from grid_row r
                where c.row_id = r.row_id and r.artifact_id = any(%s)""",
            (labels_to_add, ordered_ids),
        )
        # H5: Allow retroactive relabelling on memories even in closed rooms without hitting CL001.
        conn.execute("select set_config('conclave.system_memory_op', '1', true)")
        if touched_msg_ids:
            conn.execute(
                """update memory
                      set label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1),
                          shared_room_opt_in = false
                    where source_message_id = any(%s)
                       or memory_id in (select memory_id from memory_evidence where message_id = any(%s))""",
                (labels_to_add, sorted(touched_msg_ids), sorted(touched_msg_ids)),
            )
        conn.execute(
            """update memory
                  set label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1),
                      shared_room_opt_in = false
                where memory_id in (select memory_id from memory_evidence where artifact_id = any(%s))""",
            (labels_to_add, ordered_ids),
        )
        reader_tasks = conn.execute(
            """select distinct t.task_id, t.root_task_id, t.space_id, t.epoch, t.status
               from read_log rl join task t on t.task_id = rl.task_id
               where rl.object_ref = any(%s)
                  or rl.evidence ->> 'artifact_id' = any(%s)""",
            (ordered_ids, ordered_ids),
        ).fetchall()
        for t in reader_tasks:
            for lid in labels_to_add:
                conn.execute(
                    """insert into read_log (task_id, root_task_id, label_id, server, object_ref, evidence)
                       values (%s, %s, %s, 'room_files', %s, %s)""",
                    (
                        t["task_id"],
                        t["root_task_id"],
                        lid,
                        locked_art["artifact_id"],
                        json.dumps({"reclassified": True, "artifact_id": locked_art["artifact_id"]}),
                    ),
                )
            relabelled_msgs = conn.execute(
                """update message
                      set label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1)
                    where task_id = %s
                    returning message_id""",
                (labels_to_add, t["task_id"]),
            ).fetchall()
            relabelled_msg_ids = [r["message_id"] for r in relabelled_msgs]
            # Propagate retroactive file labels to ANY memory created by this reader task, pinned from its
            # delivered answers, or referencing it in memory_evidence (closing the answer-pin relabelling gap).
            conn.execute("select set_config('conclave.system_memory_op', '1', true)")
            conn.execute(
                """update memory
                      set label_ids = array(select distinct unnest(label_ids || %s::int[]) order by 1),
                          shared_room_opt_in = false
                    where task_id = %s
                       or source_message_id = any(%s)
                       or memory_id in (
                            select memory_id from memory_evidence
                            where task_id = %s or message_id = any(%s)
                          )""",
                (labels_to_add, t["task_id"], relabelled_msg_ids, t["task_id"], relabelled_msg_ids),
            )
            if t["status"] == "running":
                t_ep = epoch_info(conn, t["space_id"], int(t["epoch"]))
                if not (t_ep and label_set_readable(labels_to_add, set(t_ep["permitted_label_ids"]))):
                    conn.execute(
                        "update task set status = 'cancelled', ended_at = now() where root_task_id = %s and status = 'running'",
                        (t["root_task_id"],),
                    )
        return True

    # Identify same-file copies (never matched purely by text_sha256, R4-N4).
    my_aid = locked_art["artifact_id"]
    my_sp = locked_art["space_id"]
    my_series = locked_art.get("series_id")
    my_sha = locked_art.get("content_sha256") or ""
    my_uri = locked_art.get("uri") or ""
    same_file_ids = [
        aid
        for aid, r in locked_by_id.items()
        if aid == my_aid
        or (r["space_id"] == my_sp and my_series is not None and r.get("series_id") == my_series)
        or (my_sha and (r.get("content_sha256") or "") == my_sha)
        or (my_uri and (r.get("uri") or "") == my_uri)
    ]
    all_related_ids = sorted(locked_by_id)

    propagated_labels: set[int] = set()
    # Tier C (R3-1, R4-N3): Inherited prior-copy labels apply ONLY to locked_art + its OWN room derivatives/tasks!
    inherited_only = sorted(set(added_to_self) - set(content_only))
    if inherited_only:
        _propagate_to_artifacts([my_aid], inherited_only)
        propagated_labels.update(inherited_only)

    # Tier A (R4-N2): Text-discovered DLP labels propagate to ALL related copies (including same-text_sha256 copies),
    # even when append_sections already labeled locked_art before finish_file computed text_sha256!
    if text_only:
        if compute_text_hash:
            text_targets = [
                aid
                for aid in all_related_ids
                if aid == my_aid and (set(text_only) - set(existing))
                or (aid != my_aid and not (set(text_only) <= {int(x) for x in (locked_by_id[aid].get("label_ids") or [])}))
            ]
        else:
            text_targets = all_related_ids if (set(text_only) - set(existing)) else []
        if text_targets:
            _propagate_to_artifacts(text_targets, text_only)
            propagated_labels.update(text_only)

    # Tier B (R4-N4): Metadata-only labels (sheet names / MIP sensitivity labels) propagate ONLY to same-file copies!
    if meta_only:
        meta_targets = [
            aid
            for aid in same_file_ids
            if aid == my_aid and (set(meta_only) - set(existing))
            or (aid != my_aid and not (set(meta_only) <= {int(x) for x in (locked_by_id[aid].get("label_ids") or [])}))
        ]
        if meta_targets:
            _propagate_to_artifacts(meta_targets, meta_only)
            propagated_labels.update(meta_only)

    if not propagated_labels and not added_to_self:
        return updated, False, ep_permitted

    conn.execute(
        """insert into audit_event (stream, record_id, op, record)
           values ('content_guard', %s, 'reclassify', %s)""",
        (
            locked_art["artifact_id"],
            json.dumps(
                {
                    "artifact_id": locked_art["artifact_id"],
                    "space_id": locked_art["space_id"],
                    "epoch": int(locked_art["epoch"]),
                    "added_label_ids": sorted(propagated_labels | set(added_to_self)),
                    "label_ids": updated,
                    "epoch_permitted": ep_permitted,
                }
            ),
        ),
    )
    return updated, bool(added_to_self or propagated_labels), ep_permitted
