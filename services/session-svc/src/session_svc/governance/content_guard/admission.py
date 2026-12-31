from __future__ import annotations

import itertools

from conclave_labels import Label
from conclave_policy import intern_label
from fastapi import HTTPException

from session_svc.governance.content_guard.normalizing import MAX_ADMISSION_CLAUSES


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
