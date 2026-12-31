from __future__ import annotations

import psycopg
import pytest

from tests.conftest import ok
from tests.verification.helpers import GOOD


@pytest.fixture()
def checks_off(v):
    v.sql("update feature_flag set default_enabled = false where feature_key = 'verification.answers'")
    yield
    v.sql("update feature_flag set default_enabled = true where feature_key = 'verification.answers'")


def test_without_claim_checks_answers_are_left_alone(v, world, checks_off):
    ada, cy = world["ada"], world["cy"]
    room = v.room(ada, cy, mode="on")
    mid = v.answer(room, ada, GOOD, check_answer=True)
    v.run("verify-new-answers", "verify-run")
    assert not v.sql("select 1 from content_check where subject_id = %s", mid)
    state = ok(v.state(mid, ada))
    assert (state["status"], state["can_check"], state["flagged"], state["spans"]) == ("none", False, [], [])
    assert ok(v.space_state(room, mid))["messages"][mid]["can_check"] is False
    asked = v.check(mid, ada)
    assert (asked.status_code, asked.json()["detail"]) == (409, "checking answers is turned off")

    assert ok(v.state(mid, cy))["can_approve"] is True

    v.sql("update feature_flag set default_enabled = true where feature_key = 'verification.answers'")
    ok(v.check(mid, ada))
    assert ok(v.state(mid, ada))["spans"]
    v.sql("update feature_flag set default_enabled = false where feature_key = 'verification.answers'")
    assert not ok(v.state(mid, ada))["spans"]


def test_a_room_that_holds_back_what_leaves_it_still_checks_its_answers(v, world, checks_off):
    ada = world["ada"]
    room = v.room(ada, mode="required")
    mid = v.answer(room, ada, GOOD)
    v.run("verify-new-answers", "verify-run")
    assert ok(v.state(mid, ada))["status"] == "done"


def test_a_missing_flag_row_means_the_default_of_the_catalogue(v, world, checks_off):
    from session_svc.features.evaluation import evaluate_features, is_feature_enabled

    with v.db.tx() as conn:
        conn.execute("delete from feature_flag where feature_key = 'verification.answers'")
        assert not is_feature_enabled(conn, "verification.answers", world["ada"])
        assert is_feature_enabled(conn, "verification", world["ada"])
        conn.execute("delete from feature_flag")
        assert evaluate_features(conn, world["ada"])["verification.answers"] is False
        raise psycopg.Rollback
