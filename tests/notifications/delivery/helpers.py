"""Notifications: what makes one, read state and counts, preferences, delivery, and the morning brief."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler
from typing import ClassVar

from tests.conftest import CoreFactory, ok

_ok = ok


class World:
    def __init__(self, apps) -> None:
        self.f = CoreFactory(apps)
        self.s, self.p, self.tag, self.sql = self.f.s, self.f.p, self.f.tag, self.f.sql
        for g in ("open", "deal"):
            self.f.group(g)
        for n, gs in {
            "ada": ["open", "deal"],
            "bix": ["open"],
            "cy": ["open"],
            "dee": ["open", "deal"],
            "eve": [],
        }.items():
            self.f.principal(
                n, f"{n.title()} {self.tag}", barrier="public", groups=[self.f.uid(g) for g in gs]
            )
        self.ada, self.ben, self.cy, self.dee, self.eve = (
            self.f.uid(n) for n in ("ada", "bix", "cy", "dee", "eve")
        )
        self.deal = self.f.label(all_of=[self.f.uid("deal")])
        self.room = self.make_room("Q4 review", [self.ada, self.ben])
        self.desk = self.f.space(
            self.ada, name=f"Desk {self.tag}", kind="division", admission=[[self.f.uid("open")]]
        )
        for p in (self.ben, self.cy):
            ok(self.s.post(f"/v1/spaces/{self.desk}/members", json={"principal_id": p, "added_by": self.ada}))
        self.settle()

    def make_room(self, name: str, members: list[str]) -> str:
        return self.f.space(members[0], members[1:], name=name)

    def job(self, name: str):
        from session_svc.app import db
        from session_svc.automation.jobs import run_job

        return run_job(db, name)

    def settle(self) -> None:
        """Handle every event so far, however many batches that takes."""
        while self.job("notification-events"):
            pass

    def tx(self):
        from session_svc.app import db

        return db.tx()

    def say(self, who: str, text: str, room: str | None = None, thread: str | None = None) -> str:
        return self.f.message(room or self.room, who, text, thread_root_id=thread)["message_id"]

    def news(self, who: str, **params) -> list[dict]:
        self.settle()
        return ok(self.s.get("/v1/notifications", params={"principal_id": who, **params}))["items"]

    def badge(self, who: str, room: str | None = None) -> dict:
        self.settle()
        rooms = {
            r["space_id"]: r for r in ok(self.s.get("/v1/unread", params={"principal_id": who}))["rooms"]
        }
        return rooms.get(room or self.room, {"unread": 0, "mentions": 0})

    def prefs(self, who: str, **kw) -> dict:
        return ok(self.s.put("/v1/notification-settings", json={"principal_id": who, **kw}))

    def read(self, who: str, room: str | None = None, **kw) -> dict:
        return ok(self.s.post(f"/v1/spaces/{room or self.room}/read-state", json={"principal_id": who, **kw}))

    def task(self, who: str, room: str | None = None, thread_root_id: str | None = None) -> str:
        return self.f.task(room or self.room, who, thread_root_id=thread_root_id)["task_id"]


def _approval(w, task: str, key: str = "k") -> str:
    return ok(
        w.s.post(
            "/v1/approvals",
            json={
                "task_id": task,
                "tool": "actions.email_send",
                "args_digest": f"sha256:{key}",
                "summary": {"action": "Send email", "to": ["cfo"], "subject": "Q4 numbers"},
            },
        )
    )["approval_id"]


class _Sink(BaseHTTPRequestHandler):
    seen: ClassVar[list] = []
    answers: ClassVar[list] = []

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        type(self).seen.append((self.path, dict(self.headers), body))
        self.send_response(type(self).answers.pop(0) if type(self).answers else 201)
        self.end_headers()

    def log_message(self, *a):
        pass


def _alert(w, who: str, title: str = "Headroom fell", **kw) -> None:
    from session_svc.notifications.notify import notify

    with w.tx() as conn:
        assert notify(
            conn, [who], kind="monitor.alert", severity="alert", title=title, body="From 12.4% to 9.1%", **kw
        )


def _due(w) -> None:
    w.sql("update notification_delivery set next_attempt_at = now() where status = 'queued'")


def _brief_due(w, who: str, at: datetime | None = None) -> None:
    w.sql(
        "update user_preference set next_brief_at = %s where principal_id = %s",
        at or datetime.now(UTC) - timedelta(minutes=1),
        who,
    )
