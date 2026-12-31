from __future__ import annotations

import pytest

from tests.search.helpers import World


@pytest.fixture(scope="module")
def w(apps) -> World:
    return World(apps)
