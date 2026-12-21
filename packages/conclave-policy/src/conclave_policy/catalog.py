from __future__ import annotations

import psycopg
from conclave_labels import Label


def intern_label(conn: psycopg.Connection, label: Label) -> int:
    """Return the catalog ID for a label, creating it if this combination is new.

    A new label is offered to every open epoch at once: an epoch's audience is fixed, so adding a label that
    audience can already read widens nothing, and data ingested mid-epoch becomes visible without a restart.
    """
    all_of, any_of = label.canonical()
    row = conn.execute(
        """
        insert into label (all_of, any_of) values (%s, %s)
        on conflict (all_of, any_of) do update set all_of = excluded.all_of
        returning label_id, (xmax = 0) as inserted
        """,
        (all_of, any_of),
    ).fetchone()
    label_id = int(row["label_id"] if isinstance(row, dict) else row[0])
    inserted = bool(row["inserted"] if isinstance(row, dict) else row[1])
    if inserted:
        from .scope import extend_open_epochs

        extend_open_epochs(conn, label_id, label)
    return label_id


def load_catalog(conn: psycopg.Connection) -> dict[int, Label]:
    rows = conn.execute("select label_id, all_of, any_of from label").fetchall()
    return {
        int(r["label_id"]): Label(frozenset(r["all_of"]), frozenset(r["any_of"]))
        for r in rows
    }
