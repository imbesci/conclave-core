from __future__ import annotations

from collections.abc import Iterable

from session_svc.governance.content_guard.normalizing import (
    _SEPARATOR_EVASION_CHARS,
    _UUID_RE,
    DLP_WINDOW_CHARS,
    DLP_WINDOW_OVERLAP,
    UNREADABLE_MIP_SENTINEL,
    normalize_dlp_base,
    normalize_dlp_folded,
)
from session_svc.governance.content_guard.patterns import _compile_pattern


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

        if guid_part is not None:
            if guid_part in unrestricted:
                continue
            if guid_part in by_label:
                matched |= by_label[guid_part]
                continue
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
