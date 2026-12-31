"""Core's side of Microsoft Teams: linking accounts, asking, deciding, and what may be sent there."""

from __future__ import annotations

from tests.notifications.delivery.helpers import World, _due, _ok

ADAPTER = {"Authorization": "Bearer test-token", "X-Conclave-Service": "conclave-chat-adapter"}


class Chat(World):
    def __init__(self, apps) -> None:
        super().__init__(apps)
        self.n = 0
        self.report("teams")

    def post(self, path: str, body: dict | None = None):
        return self.s.post(path, json=body or {}, headers=ADAPTER)

    def report(self, provider: str, state: str = "ok") -> None:
        _ok(
            self.post(
                f"/v1/chat/{provider}/connection",
                {"workspace_id": "W1", "workspace_name": "Firm", "bot_name": "Conclave", "state": state},
            )
        )

    def event(
        self,
        user: str,
        text: str = "",
        *,
        provider: str = "teams",
        channel: str = "",
        type: str = "message",
        **kw,
    ) -> list[dict]:
        self.n += 1
        body = {
            "event_id": f"{self.tag}-{self.n}",
            "type": type,
            "workspace_id": "W1",
            "user_id": user,
            "user_name": f"{user} name",
            "scope": "channel" if channel else "personal",
            "conversation_id": channel or f"D-{user}",
            "text": text,
            "service_url": "https://smba.trafficmanager.net/amer/" if provider == "teams" else "",
            **kw,
        }
        return _ok(self.post(f"/v1/chat/{provider}/events", body))["replies"]

    def link(self, person: str, provider: str = "teams") -> str:
        """Link a chat account the way a person does; returns the chat user id."""
        user = f"U{person}"
        [r] = self.event(user, "hello", provider=provider)
        token = r["links"][0]["url"].split("#")[1]
        assert (
            _ok(self.s.post("/v1/chat-accounts/link", json={"principal_id": person, "token": token}))[
                "external_name"
            ]
            == f"{user} name"
        )
        code = _ok(self.s.post("/v1/chat-accounts/confirm", json={"principal_id": person, "token": token}))[
            "code"
        ]
        assert "Connected as" in self.event(user, f" {code} ", provider=provider)[0]["text"]
        return user

    def outbox(self, provider: str = "teams") -> list[dict]:
        self.settle()
        self.job("notification-fanout")
        _due(self)
        return _ok(self.post(f"/v1/chat/{provider}/outbox", {"limit": 25}))

    def sent(self, item: dict, provider: str = "teams", ok: bool = True, **kw):
        return self.post(
            f"/v1/chat/{provider}/outbox/{item['delivery_id']}", {"attempt": item["attempt"], "ok": ok, **kw}
        )

    def ch(self, name: str) -> str:
        return f"{name}-{self.tag}"

    def bind(self, space: str, channel: str, provider: str = "teams", **kw) -> str:
        return _ok(
            self.s.post(
                "/v1/channel-bindings",
                json={
                    "actor": self.ada if space == self.room else self.admin(),
                    "space_id": space,
                    "provider": provider,
                    "external_channel_id": channel,
                    "external_channel_name": "desk-credit",
                    **kw,
                },
            )
        )["binding_id"]

    def admin(self) -> str:
        admin = f"adm_{self.tag}"
        _ok(
            self.s.post("/v1/principals", json={"principal_id": admin, "display_name": "Admin", "groups": []})
        )
        _ok(self.s.post("/v1/roles", json={"principal_id": admin, "role": "platform_admin", "scope_id": "*"}))
        return admin


def _claim(c) -> list[dict]:
    """What the agents service would start now."""
    runs = _ok(c.s.post("/v1/launches/claim", json={"limit": 20}))
    with c.tx() as conn:
        return [
            {
                **r,
                **conn.execute(
                    "select requested_by, purpose from task where task_id = %s", (r["task_id"],)
                ).fetchone(),
            }
            for r in runs
        ]
