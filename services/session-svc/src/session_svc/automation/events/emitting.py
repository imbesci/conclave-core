from __future__ import annotations

import json
from collections.abc import Iterable
from typing import Any


def emit(
    conn,
    kind: str,
    *,
    ref_id: str = "",
    space_id: str | None = None,
    epoch: int | None = None,
    actor: str | None = None,
    label_ids: Iterable[int] = (),
    payload: dict[str, Any] | None = None,
    idempotency_key: str = "",
) -> int:
    """Record an event the triggers don't cover. Ids and labels only: never put content in ``payload``.

    It is the platform's own event (``source_id`` stays ``internal``), and says so: the column's default is the
    cautious ``external_untrusted``. When ``idempotency_key`` is provided, duplicates on the same
    ``(source_id, space_id, idempotency_key)`` are ignored and ``0`` is returned.
    """
    if idempotency_key:
        row = conn.execute(
            """insert into domain_event (kind, space_id, epoch, actor, ref_id, label_ids, payload, trust_level, idempotency_key)
               values (%s, %s, %s, %s, %s, %s, %s, 'internal_verified', %s)
               on conflict (source_id, coalesce(space_id, ''), idempotency_key) where idempotency_key <> '' do nothing
               returning event_id""",
            (
                kind,
                space_id,
                epoch,
                actor,
                ref_id,
                sorted(set(label_ids)),
                json.dumps(payload or {}, default=str),
                idempotency_key[:200],
            ),
        ).fetchone()
        return int(row["event_id"]) if row else 0
    row = conn.execute(
        """insert into domain_event (kind, space_id, epoch, actor, ref_id, label_ids, payload, trust_level)
           values (%s, %s, %s, %s, %s, %s, %s, 'internal_verified') returning event_id""",
        (
            kind,
            space_id,
            epoch,
            actor,
            ref_id,
            sorted(set(label_ids)),
            json.dumps(payload or {}, default=str),
        ),
    ).fetchone()
    return int(row["event_id"])
