from __future__ import annotations

import pytest

from tests.database.folded_tables.helpers import World


@pytest.fixture
def w(apps) -> World:
    return World(apps)
