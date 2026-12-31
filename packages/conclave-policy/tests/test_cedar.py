from conclave_policy import authorize_join, authorize_tool, meets_admission

ANA = {"principal_id": "ana", "barrier": "public", "can_act": True}
DANA = {"principal_id": "dana", "barrier": "private", "can_act": True}
VIEWER = {"principal_id": "vic", "barrier": None, "can_act": False}


def room(space_id="r1"):
    return {"space_id": space_id, "kind": "private", "barriers": []}


def test_barrier_blocks_private_side_joining_public_side_room():
    decision = authorize_join(DANA, room(), member_barriers=["public"], meets_admission=True)
    assert not decision.allowed
    assert "barrier" in decision.reason


def test_active_wall_crossing_allows_barrier_join():
    decision = authorize_join(
        DANA, room(), member_barriers=["public"], meets_admission=True, has_wall_crossing=True
    )
    assert decision.allowed


def test_same_side_can_join():
    assert authorize_join(ANA, room(), member_barriers=["public", None], meets_admission=True).allowed


def test_division_space_requires_admission():
    space = {"space_id": "eq", "kind": "division", "barriers": []}
    assert not authorize_join(ANA, space, [], meets_admission=False).allowed
    assert authorize_join(ANA, space, [], meets_admission=True).allowed


def test_deal_bound_private_room_requires_admission():
    space = {"space_id": "deal_r1", "kind": "private", "barriers": []}
    assert not authorize_join(ANA, space, [], meets_admission=False).allowed
    assert authorize_join(ANA, space, [], meets_admission=True).allowed


def test_multi_deal_barriers_enforce_all_held_barriers():
    multi_a = {"principal_id": "ma", "barrier": "deal_a", "barriers": ["public", "deal_a"], "can_act": True}
    conflicts = {("public", "private"), ("deal_a", "deal_b")}
    assert not authorize_join(
        multi_a, room(), member_barriers=["deal_b"], meets_admission=True, conflict_pairs=conflicts
    ).allowed
    assert authorize_join(
        multi_a, room(), member_barriers=["deal_c"], meets_admission=True, conflict_pairs=conflicts
    ).allowed
    assert authorize_join(
        multi_a,
        room(),
        member_barriers=["deal_b"],
        meets_admission=True,
        has_wall_crossing=True,
        conflict_pairs=conflicts,
    ).allowed


def test_write_tools_need_a_person_who_can_act():
    assert authorize_tool(VIEWER, "store1.search")
    assert not authorize_tool(VIEWER, "actions.email_send")
    assert authorize_tool(ANA, "actions.email_send")


def test_meets_admission_alternatives():
    assert meets_admission(frozenset({"EQ", "x"}), [["EQ"]])
    assert meets_admission(frozenset({"EQ-SALES"}), [["EQ-RESEARCH"], ["EQ-SALES"]])
    assert not meets_admission(frozenset({"FI"}), [["EQ"]])
