"""Property tests for the guarantees the design relies on.

1. A room never shows anyone content they couldn't open alone.
2. Adding a participant can only shrink what a room reads.
3. Strict intersection is never wider than the per-person rule, and equals it for all_of-only labels.
4. A declared (division) scope is safe for every person who meets the admission policy.
"""

from conclave_labels import (
    Audience,
    Label,
    Mode,
    label_set_readable,
    permitted_label_ids,
    plabels_hash,
    readable_by,
    readable_by_audience,
)
from hypothesis import given, settings
from hypothesis import strategies as st

GROUPS = [str(i) for i in range(1, 9)]
group_sets = st.frozensets(st.sampled_from(GROUPS), max_size=6)
labels = st.builds(
    Label,
    st.frozensets(st.sampled_from(GROUPS), max_size=3),
    st.frozensets(st.sampled_from(GROUPS), max_size=3),
    st.frozensets(st.sampled_from(GROUPS), max_size=2),
)
catalogs = st.dictionaries(st.integers(1, 500), labels, max_size=40)
audiences = st.lists(group_sets, min_size=1, max_size=5)


def test_worked_example_from_the_design():
    a, b = frozenset({"1", "2", "3"}), frozenset({"1", "2", "4"})
    room = Audience.participants([a, b])
    strict = Audience.participants([a, b], Mode.STRICT)
    cases = {
        Label.of(any_of=["1"]): (True, True),
        Label.of(any_of=["3"]): (False, False),
        Label.of(any_of=["4"]): (False, False),
        Label.of(all_of=["1", "2"]): (True, True),
        Label.of(all_of=["1", "3"]): (False, False),
        Label.of(any_of=["3", "4"]): (True, False),
        Label.of(all_of=["2"], any_of=["3", "4"]): (True, False),
        Label.of(all_of=["1"], none_of=["5"]): (True, True),
        Label.of(all_of=["1"], none_of=["3"]): (False, False),
        Label.of(all_of=["1"], none_of=["4"]): (False, False),
    }
    for label, (per_person, strict_expected) in cases.items():
        assert readable_by_audience(label, room) is per_person, label
        assert readable_by_audience(label, strict) is strict_expected, label
    # Declared division audiences always reject non-empty none_of (future joiners may hold excluded groups).
    assert not readable_by_audience(Label.of(all_of=["1"], none_of=["5"]), Audience.declared([["1"]]))


def test_empty_audience_reads_nothing():
    assert not readable_by_audience(Label(), Audience(()))


@settings(max_examples=400)
@given(catalogs, audiences)
def test_room_set_is_subset_of_each_participants_set(catalog, members):
    room = permitted_label_ids(catalog, Audience.participants(members))
    for groups in members:
        alone = permitted_label_ids(catalog, Audience.participants([groups]))
        assert room <= alone


@settings(max_examples=400)
@given(catalogs, audiences, group_sets)
def test_adding_a_participant_never_widens(catalog, members, newcomer):
    before = permitted_label_ids(catalog, Audience.participants(members))
    after = permitted_label_ids(catalog, Audience.participants([*members, newcomer]))
    assert after <= before


@settings(max_examples=400)
@given(catalogs, audiences)
def test_strict_is_never_wider_than_per_person(catalog, members):
    per_person = permitted_label_ids(catalog, Audience.participants(members))
    strict = permitted_label_ids(catalog, Audience.participants(members, Mode.STRICT))
    assert strict <= per_person


@settings(max_examples=400)
@given(st.frozensets(st.sampled_from(GROUPS), max_size=4), audiences)
def test_strict_equals_per_person_for_all_of_labels(required, members):
    label = Label(frozenset(required), frozenset())
    assert readable_by_audience(label, Audience.participants(members)) == readable_by_audience(
        label, Audience.participants(members, Mode.STRICT)
    )


@settings(max_examples=400)
@given(catalogs, st.lists(group_sets, min_size=1, max_size=3), group_sets)
def test_declared_scope_is_safe_for_anyone_admitted(catalog, alternatives, extra):
    """Anyone who meets one admission alternative (plus any extra groups) can read the whole space set."""
    space = permitted_label_ids(catalog, Audience.declared(alternatives))
    for alternative in alternatives:
        member = frozenset(alternative) | extra
        for lid in space:
            assert readable_by(catalog[lid], member)


@given(st.sets(st.integers(1, 50)), st.sets(st.integers(1, 50)))
def test_label_set_readable_is_subset(ids, permitted):
    assert label_set_readable(ids, permitted) == (ids <= permitted)


def test_hash_ignores_order_and_duplicates():
    assert plabels_hash([3, 1, 2, 2]) == plabels_hash([1, 2, 3])
    assert plabels_hash([1]) != plabels_hash([2])
