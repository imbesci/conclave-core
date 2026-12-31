from __future__ import annotations

import pytest

from tests.conftest import CoreFactory, ok


@pytest.fixture(scope="module")
def world(apps):
    f = CoreFactory(apps)
    g_credit = f.group("credit", "Credit")
    g_falcon = f.group("falcon", "Falcon")
    groups_by = {
        "ann": [g_credit, g_falcon],
        "ben": [g_credit],
        "cat": [g_credit],
        "dan": [g_credit],
        "out": [],
    }
    people = {n: f.principal(n, n.title(), groups=gs) for n, gs in groups_by.items()}
    for role, tools in {
        "extractor": ["room_files.search", "room_files.read"],
        "gridder": ["grids.list", "grids.read"],
    }.items():
        ok(
            f.s.post(
                "/v1/agent-definitions",
                json={"role": role, "version": 1, "tools": tools, "description": "test"},
            )
        )
    return {**people, "tag": f.tag, "falcon_label": f.label([g_falcon])}


@pytest.fixture()
def room(cf, world):
    """A fresh private room of Ann and Ben."""
    return cf.space(world["ann"], [world["ben"]], name="Deal")
