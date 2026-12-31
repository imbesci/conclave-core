from __future__ import annotations

import re

from conclave_service import require_caller_roles

_ITEM_LINE_RE = re.compile(r"^\s*[-*•]\s+(.+?)\s*$")


_LIST_PREFIX_RE = re.compile(r"^\s*(?:[-*•]|\d+[.)])\s+")


_ID_REF_RE = re.compile(r"\(([a-z][a-z0-9_-]{2,40})\)", re.IGNORECASE)


_NUM_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_.])(?:"
    r"\((?P<p_cur>\$)?(?P<p_num>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)\s*(?P<p_unit>trillion|billion|million|thousand|bn|mn|mm|bps|bp|b|m|k|%|x)?\)"
    r"|"
    r"(?P<sign>[+-])?(?P<cur>\$)?(?P<sign2>[+-])?(?P<num>\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?)\s*(?P<unit>trillion|billion|million|thousand|bn|mn|mm|bps|bp|b|m|k|%|x)?"
    r")(?![A-Za-z0-9_]|\.\d)",
    re.IGNORECASE,
)


_UNIT_MULT = {
    "k": 1_000.0,
    "thousand": 1_000.0,
    "m": 1_000_000.0,
    "mn": 1_000_000.0,
    "mm": 1_000_000.0,
    "million": 1_000_000.0,
    "b": 1_000_000_000.0,
    "bn": 1_000_000_000.0,
    "billion": 1_000_000_000.0,
    "trillion": 1_000_000_000_000.0,
}


_MAX_EXTRACT_CHARS = 16_000


_MAX_ITEMS = 100


_MAX_NUMBERS = 100


TriggerCaller = require_caller_roles("edge:conclave-edge-api", "core:conclave-core", "agents:conclave-agents")


def service_principal_id(space_id: str) -> str:
    return f"svc:space:{space_id}"


def ensure_scheduler_principal(
    conn, space_id: str, division_id: str | None = None, barriers: list[str] | None = None
) -> str:
    """Idempotently provision an isolated, read-only non-human service principal for one division space."""
    pid = service_principal_id(space_id)
    norm_barriers = sorted({b.strip().lower() for b in (barriers or []) if b and b.strip()}) or ["public"]
    primary_barrier = norm_barriers[0]
    display = (
        f"{division_id.title()} Brief Scheduler ({space_id})"
        if division_id
        else f"Brief Scheduler ({space_id})"
    )
    conn.execute(
        """
        insert into principal (principal_id, display_name, barrier, can_act, active, is_service)
        values (%s, %s, %s, false, true, true)
        on conflict (principal_id) do update
          set can_act = false, active = true, is_service = true, barrier = excluded.barrier
        """,
        (pid, display, primary_barrier),
    )
    conn.execute(
        "delete from principal_barrier where principal_id = %s and not (barrier = any(%s))",
        (pid, norm_barriers),
    )
    for b in norm_barriers:
        conn.execute(
            """insert into principal_barrier (principal_id, barrier, source)
               values (%s, %s, 'manual')
               on conflict (principal_id, barrier, source) do nothing""",
            (pid, b),
        )
    conn.execute("delete from principal_group where principal_id = %s", (pid,))
    conn.execute("delete from principal_role where principal_id = %s", (pid,))
    return pid
