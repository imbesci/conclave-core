from __future__ import annotations

from session_svc.calculators.library import text_cleaning


def _unique_personal_slug(conn, owner_id: str, desired: str, *, exclude_calc_id: str | None = None) -> str:
    base = text_cleaning.normalize_slug(desired)
    candidate = base
    suffix = 2
    while True:
        row = conn.execute(
            """
            select calc_id from calculator_def
            where scope = 'personal' and owner_id = %s and slug = %s and status <> 'archived'
            """,
            (owner_id, candidate),
        ).fetchone()
        if not row or (exclude_calc_id and row["calc_id"] == exclude_calc_id):
            return candidate
        tail = f"-{suffix}"
        candidate = f"{base[: 48 - len(tail)]}{tail}"
        suffix += 1
