from __future__ import annotations

import os
from collections.abc import Iterable
from dataclasses import dataclass

import psycopg
from conclave_labels import (
    Audience,
    Label,
    Mode,
    label_set_readable,
    permitted_label_ids,
    plabels_hash,
    readable_by_audience,
)

from .catalog import load_catalog


def label_mode() -> Mode:
    return Mode(os.environ.get("CONCLAVE_LABEL_MODE", Mode.PER_PERSON.value))


def groups_of(conn: psycopg.Connection, principal_id: str) -> frozenset[str]:
    """A person's groups, plus an implicit personal group ``user:<id>``.

    The personal group lets systems with per-user ACLs (store 3) express "readable by these people" as an
    ordinary any_of label, so it flows through the same rule as everything else.
    """
    rows = conn.execute(
        "select group_id from principal_group where principal_id = %s", (principal_id,)
    ).fetchall()
    return frozenset(r["group_id"] for r in rows) | {f"user:{principal_id}"}


def groups_of_many(conn: psycopg.Connection, principal_ids: Iterable[str]) -> dict[str, frozenset[str]]:
    """Batch version of ``groups_of``: one query regardless of reader count."""
    people = sorted(set(principal_ids))
    if not people:
        return {}
    rows = conn.execute(
        "select principal_id, array_agg(group_id) as groups from principal_group where principal_id = any(%s) group by principal_id",
        (people,),
    ).fetchall()
    held = {r["principal_id"]: frozenset(r["groups"]) for r in rows}
    return {p: held.get(p, frozenset()) | {f"user:{p}"} for p in people}


def meets_admission(groups: frozenset[str], admission: list[list[str]]) -> bool:
    """A person meets a division space's policy when they hold every group of at least one alternative."""
    return any(set(alt) <= groups for alt in admission)


@dataclass(frozen=True)
class EpochScope:
    participants: list[str]
    audience: dict
    permitted_label_ids: list[int]
    plabels_hash: str


def effective_platform_label_mode(conn: psycopg.Connection) -> Mode:
    """Resolve platform-wide label mode monotonically: strict at env OR platform_config always wins."""
    if label_mode() == Mode.STRICT:
        return Mode.STRICT
    p = conn.execute(
        "select default_label_mode from platform_config order by version desc limit 1"
    ).fetchone()
    if p and p["default_label_mode"] == Mode.STRICT.value:
        return Mode.STRICT
    return Mode.PER_PERSON


def effective_label_mode(conn: psycopg.Connection, space: dict) -> Mode:
    """Resolve label mode monotonically: platform -> division -> space (lower tiers can tighten to strict, never relax)."""
    if effective_platform_label_mode(conn) == Mode.STRICT:
        return Mode.STRICT
    if space.get("division_id"):
        row = conn.execute(
            "select label_mode from division where division_id = %s", (space["division_id"],)
        ).fetchone()
        if row and row["label_mode"] == Mode.STRICT.value:
            return Mode.STRICT
    if space.get("label_mode") == Mode.STRICT.value:
        return Mode.STRICT
    return Mode.PER_PERSON


def compute_scope(conn: psycopg.Connection, space: dict, participants: list[str]) -> EpochScope:
    """Work out what a space's agents may read, once per epoch.

    Personal and private spaces: derived from the actual participants.
    Division spaces: declared by the admission policy, evaluated as one placeholder per alternative.
    """
    catalog = load_catalog(conn)
    mode = effective_label_mode(conn, space)
    if space["kind"] == "division":
        alternatives = [sorted(a) for a in space["admission"]]
        audience = Audience.declared(alternatives, mode)
        audience_doc = {"kind": "declared", "alternatives": alternatives, "mode": mode.value}
    else:
        ordered = sorted(participants)
        member_groups = {p: sorted(groups_of(conn, p)) for p in ordered}
        group_sets = [frozenset(member_groups[p]) for p in ordered]
        audience = Audience.participants(group_sets, mode)
        audience_doc = {
            "kind": "participants",
            "members": ordered,
            "member_groups": member_groups,
            "mode": mode.value,
        }
    permitted = sorted(permitted_label_ids(catalog, audience))
    return EpochScope(sorted(participants), audience_doc, permitted, plabels_hash(permitted))


def viewer_permitted(conn: psycopg.Connection, viewer: str) -> frozenset[int]:
    """Everything one person could read alone; used to filter what a viewer is shown."""
    # The rule of ``readable_by`` for one person, where the per-person and strict modes agree. It is asked on every room
    # read, so the indexes on ``label`` answer it instead of the whole catalog being loaded.
    rows = conn.execute(
        """select label_id from label where any_of && %(groups)s and all_of <@ %(groups)s and not (none_of && %(groups)s)
           union all
           select label_id from label where any_of = '{}' and all_of <@ %(groups)s and not (none_of && %(groups)s)""",
        {"groups": sorted(groups_of(conn, viewer))},
    ).fetchall()
    return frozenset(int(r["label_id"]) for r in rows)


def who_cannot_read(conn: psycopg.Connection, principal_ids: Iterable[str], label_ids: Iterable[int]) -> set[str]:
    """Those of ``principal_ids`` who alone couldn't read something carrying all of ``label_ids``.

    The same answer as asking ``viewer_permitted`` for each, with one query however many people there are.
    """
    people, wanted = sorted(set(principal_ids)), sorted(set(label_ids))
    if not people or not wanted:
        return set()
    catalog = load_catalog(conn, wanted)
    labels = [catalog.get(lid) for lid in wanted]
    if any(label is None for label in labels):
        return set(people)
    rows = conn.execute(
        "select principal_id, array_agg(group_id) as groups from principal_group where principal_id = any(%s) group by principal_id",
        (people,),
    ).fetchall()
    held = {r["principal_id"]: frozenset(r["groups"]) for r in rows}
    mode = label_mode()

    def blocked(person: str) -> bool:
        audience = Audience.participants([held.get(person, frozenset()) | {f"user:{person}"}], mode)
        return not all(readable_by_audience(label, audience) for label in labels)

    return {p for p in people if blocked(p)}


def flow_allowed(conn: psycopg.Connection, label_ids: Iterable[int], readers: Iterable[str]) -> bool:
    """The flow check: may content carrying ``label_ids`` reach this set of readers?"""
    readers_list = list(readers)
    if not readers_list:
        return False
    labels_list = list(label_ids)
    if not labels_list:
        return True
    catalog = load_catalog(conn, labels_list)
    by_reader = groups_of_many(conn, readers_list)
    audience = Audience.participants([by_reader[r] for r in readers_list], effective_platform_label_mode(conn))
    return label_set_readable(labels_list, permitted_label_ids(catalog, audience))


def audience_of(conn: psycopg.Connection, audience_doc: dict) -> Audience:
    """Rebuild an epoch's audience from the immutable snapshot stored when it started."""
    mode = Mode(audience_doc.get("mode", label_mode().value))
    if audience_doc["kind"] == "declared":
        return Audience.declared(audience_doc["alternatives"], mode)
    snapshot = audience_doc.get("member_groups")
    if isinstance(snapshot, dict):
        return Audience.participants([snapshot[p] for p in audience_doc["members"] if p in snapshot], mode)
    return Audience.participants([groups_of(conn, p) for p in audience_doc["members"]], mode)


def extend_open_epochs(conn: psycopg.Connection, label_id: int, label: Label) -> int:
    """Add a newly interned label to every open epoch (and non-revoked epochs with running tasks) whose
    snapshotted audience can read it. Returns how many changed.

    Using the epoch's stored group snapshot guarantees that extending a label never drifts to newer groups
    and never widens an epoch beyond the audience it was pinned to.
    """
    rows = conn.execute(
        """
        select e.space_id, e.epoch, e.audience
        from epoch e
        where e.ended_at is null
           or (coalesce(e.end_reason, '') <> 'revocation'
               and exists (select 1 from task t where t.space_id = e.space_id and t.epoch = e.epoch and t.status = 'running'))
        order by e.space_id, e.epoch
        """
    ).fetchall()
    changed = 0
    for r in rows:
        if not readable_by_audience(label, audience_of(conn, r["audience"])):
            continue
        # Only the epochs that change are locked, always in the same order.
        now = conn.execute(
            """select permitted_label_ids from epoch
               where space_id = %s and epoch = %s and (ended_at is null or coalesce(end_reason, '') <> 'revocation')
               for update""",
            (r["space_id"], r["epoch"]),
        ).fetchone()
        if not now:
            continue
        permitted = sorted(set(now["permitted_label_ids"]) | {label_id})
        conn.execute(
            "update epoch set permitted_label_ids = %s, plabels_hash = %s where space_id = %s and epoch = %s",
            (permitted, plabels_hash(permitted), r["space_id"], r["epoch"]),
        )
        changed += 1
    return changed
