"""Search across messages, answers, files, notes, skills, rooms and people, and paging back through a conversation.

Most of these ask the same thing: can anyone learn something here that they couldn't by opening the room themselves?
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime

from tests.conftest import CoreFactory, ok

START = datetime(2026, 1, 5, 9, 0, tzinfo=UTC)


class World:
    def __init__(self, apps) -> None:
        self.f = CoreFactory(apps, prefix="t" + uuid.uuid4().hex[:5])
        self.s, self.tag, self.id, self.tx = self.f.s, self.f.tag, self.f.uid, self.f.tx
        self.group = self.f.group("sg", "Search desk")
        for n, name, groups, barrier in (
            ("ivy", "Ivy Marsh", [self.group], "public"),
            ("joe", "Joe Quill", [], "public"),
            ("kim", "Kim Ortega", [self.group], "public"),
            ("lee", "Lee Park", [], "public"),
            ("dan", "Dan Frost", [self.group], "private"),
            ("eve", "Eve Novak", [], "public"),
        ):
            self.f.principal(
                n, f"{name} {self.tag}", groups=groups, barrier=barrier, is_compliance=n == "eve"
            )
        self.label = self.f.label([self.group])
        self.room = self.make_room("Harbor Deal", "ivy", "joe")

    def make_room(self, name: str, owner: str, *others: str) -> str:
        return self.f.space(self.id(owner), [self.id(o) for o in others], name=f"{name} {self.tag}")

    def add_member(self, room: str, who: str, by: str = "ivy") -> None:
        ok(
            self.s.post(
                f"/v1/spaces/{room}/members", json={"principal_id": self.id(who), "added_by": self.id(by)}
            )
        )

    def remove_member(self, room: str, who: str, by: str = "ivy") -> None:
        ok(self.s.delete(f"/v1/spaces/{room}/members/{self.id(who)}", params={"removed_by": self.id(by)}))

    def note(self, title: str, body: str, who: str = "ivy", room: str | None = None) -> str:
        return ok(
            self.s.post(
                f"/v1/spaces/{room or self.room}/memories",
                json={"created_by": self.id(who), "title": title, "body": body},
            )
        )["memory_id"]

    def skill(self, slug: str, name: str, instructions: str, who: str = "ivy") -> str:
        return ok(
            self.s.post(
                "/v1/skills",
                json={"actor": self.id(who), "slug": slug, "name": name, "instructions": instructions},
            )
        )["skill_id"]

    def say(
        self,
        text: str,
        who: str = "ivy",
        room: str | None = None,
        *,
        kind: str = "chat",
        labels=(),
        root=None,
        at: datetime | None = None,
        body: dict | None = None,
    ) -> str:
        """Write a message straight to the table, for the parts (labels, times) the endpoints decide themselves."""
        mid = f"msg_{uuid.uuid4().hex[:12]}"
        with self.tx() as conn:
            conn.execute(
                """insert into message (message_id, space_id, epoch, author, kind, body, label_ids, thread_root_id, created_at)
                   select %s, space_id, current_epoch, %s, %s, %s, %s, %s, coalesce(%s, now()) from space where space_id = %s""",
                (
                    mid,
                    "agent:lead" if kind == "agent" else self.id(who),
                    kind,
                    json.dumps(body or {("prompt" if kind == "task" else "text"): text}),
                    list(labels),
                    root,
                    at,
                    room or self.room,
                ),
            )
        return mid

    def upload(
        self, name: str, pages: list[str], who: str = "ivy", room: str | None = None, caption=None
    ) -> str:
        return ok(
            self.s.post(
                f"/v1/spaces/{room or self.room}/uploads",
                json={
                    "uploaded_by": self.id(who),
                    "uri": f"s3://t/{name}",
                    "name": name,
                    "kind": "pdf",
                    "size_bytes": 10,
                    "page_count": len(pages),
                    "caption": caption,
                    "chunks": [
                        {"page": i + 1, "ord": i, "heading": "", "text": t} for i, t in enumerate(pages)
                    ],
                },
            ),
            201,
        )["artifact_id"]

    def search(self, q: str = "", who: str = "ivy", *, status: int = 200, **body):
        return ok(self.s.post("/v1/search", params={"viewer": self.id(who)}, json={"q": q, **body}), status)

    def hits(self, q: str = "", who: str = "ivy", kind: str | None = None, **body) -> list[dict]:
        return [
            i for g in self.search(q, who, **body)["groups"] if kind in (None, g["kind"]) for i in g["items"]
        ]

    def ids(self, q: str = "", who: str = "ivy", kind: str | None = None, **body) -> list[str]:
        return [h["id"] for h in self.hits(q, who, kind, **body)]

    def page(self, who: str = "ivy", room: str | None = None, status: int = 200, **params):
        return ok(
            self.s.get(
                f"/v1/spaces/{room or self.room}/messages/page", params={"viewer": self.id(who), **params}
            ),
            status,
        )
