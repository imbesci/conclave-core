from __future__ import annotations

import pytest

from tests.notifications.delivery.conftest import _agents
from tests.teams.chat.helpers import Chat


@pytest.fixture()
def c(apps, _agents, monkeypatch) -> Chat:
    monkeypatch.setenv("CONCLAVE_PUBLIC_URL", "https://conclave.firm.example")
    chat = Chat(apps)
    yield chat
    with chat.tx() as conn:
        conn.execute(
            "update notification_channel set enabled = true, allow_body = false, allow_decisions = false"
        )
        conn.execute(
            """update notification_channel set workspace_id = '', workspace_name = '', bot_name = '', conn_state = null,
                      conn_detail = '', conn_seen_at = null"""
        )
        conn.execute(
            "update notification_delivery set status = 'skipped' where status in ('queued', 'sending')"
        )
