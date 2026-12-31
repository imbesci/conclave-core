from __future__ import annotations

import pytest

from tests.conftest import CoreFactory, ok


@pytest.fixture(scope="module")
def world(apps):
    f = CoreFactory(apps)
    grp = f.group("g", "Suite")
    people = {n: f.principal(n, n.title(), groups=[grp] if n != "bo" else []) for n in ("ada", "bo", "cy")}
    ok(
        f.s.post(
            "/v1/agent-definitions",
            json={"role": "extractor_t", "version": 1, "tools": ["room_files.read"], "description": "test"},
        )
    )
    room = f.space(people["ada"], [people["bo"]], name="Suite")
    return {**people, "room": room, "tag": f.tag, "grp": grp, "f": f}


@pytest.fixture()
def tx(apps):
    from session_svc.app import db

    return db.tx
