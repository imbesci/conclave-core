from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field
from enum import StrEnum

Groups = AbstractSet[str]


class Mode(StrEnum):
    """How a shared audience is evaluated.

    PER_PERSON: the audience can read a label when every member could read it alone (the default).
    STRICT: the audience can read a label only when the intersection of members' groups satisfies it.
    For all_of-only labels the two are identical; for any_of labels STRICT is narrower.
    """

    PER_PERSON = "per_person"
    STRICT = "strict"


@dataclass(frozen=True, slots=True)
class Label:
    all_of: frozenset[str] = field(default_factory=frozenset)
    any_of: frozenset[str] = field(default_factory=frozenset)
    none_of: frozenset[str] = field(default_factory=frozenset)

    @staticmethod
    def of(
        all_of: Iterable[str] = (),
        any_of: Iterable[str] = (),
        none_of: Iterable[str] = (),
    ) -> Label:
        return Label(frozenset(all_of), frozenset(any_of), frozenset(none_of))

    def canonical(self) -> tuple[list[str], list[str], list[str]]:
        """Sorted arrays, so equal labels intern to one catalog row."""
        return sorted(self.all_of), sorted(self.any_of), sorted(self.none_of)


def readable_by(label: Label, groups: Groups) -> bool:
    """One person holding ``groups`` can read ``label``."""
    if not label.all_of <= groups:
        return False
    if label.any_of and not (label.any_of & groups):
        return False
    return not (label.none_of & groups)


@dataclass(frozen=True, slots=True)
class Audience:
    """Who will read a destination.

    ``members`` holds one group set per reader. For a private room these are the participants' real
    groups. For a division space they are placeholders: one per admission alternative, each holding
    only the groups that alternative guarantees (``is_declared=True``).
    """

    members: tuple[frozenset[str], ...]
    mode: Mode = Mode.PER_PERSON
    is_declared: bool = False

    @staticmethod
    def participants(group_sets: Iterable[Iterable[str]], mode: Mode = Mode.PER_PERSON) -> Audience:
        return Audience(tuple(frozenset(g) for g in group_sets), mode, is_declared=False)

    @staticmethod
    def declared(alternatives: Iterable[Iterable[str]], mode: Mode = Mode.PER_PERSON) -> Audience:
        """Admission policy as alternatives of required groups, e.g. [["EQ-RESEARCH"], ["EQ-SALES"]]."""
        return Audience(tuple(frozenset(a) for a in alternatives), mode, is_declared=True)

    def is_empty(self) -> bool:
        return len(self.members) == 0


def readable_by_audience(label: Label, audience: Audience) -> bool:
    """Every reader of the audience can read the label. An empty audience reads nothing.

    For a declared (division) audience, future members may hold arbitrary extra groups beyond the
    admission alternative, so any label carrying ``none_of`` exclusions cannot be guaranteed readable
    by every admissible joiner and is therefore excluded.
    """
    if audience.is_empty():
        return False
    if audience.is_declared and label.none_of:
        return False
    if audience.mode is Mode.STRICT:
        common = frozenset.intersection(*audience.members)
        everyone = frozenset.union(*audience.members)
        if not label.all_of <= common:
            return False
        if label.any_of and not (label.any_of & common):
            return False
        return not (label.none_of & everyone)
    return all(readable_by(label, groups) for groups in audience.members)


def permitted_label_ids(catalog: Mapping[int, Label], audience: Audience) -> frozenset[int]:
    """Evaluate every distinct label once. Stores then filter by plain set membership on the result."""
    return frozenset(lid for lid, label in catalog.items() if readable_by_audience(label, audience))


def label_set_readable(label_ids: Iterable[int], permitted: AbstractSet[int]) -> bool:
    """Derived data carries the label IDs of everything that was in its context; it is readable when all are."""
    return set(label_ids) <= permitted


def plabels_hash(label_ids: Iterable[int]) -> str:
    """Stable fingerprint of a permitted set, carried in tokens and used to key caches."""
    joined = ",".join(str(i) for i in sorted(set(label_ids)))
    return "sha256:" + hashlib.sha256(joined.encode()).hexdigest()
