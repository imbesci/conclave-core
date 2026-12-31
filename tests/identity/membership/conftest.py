from __future__ import annotations

import json
import time
import uuid

import pytest


@pytest.fixture()
def w(apps):
    """Small helpers around a set of ids nobody else uses."""
    from session_svc.app import db

    s, tag = apps["session"], uuid.uuid4().hex[:6]

    class World:
        def id(self, name: str) -> str:
            return f"{name}_{tag}"

        def ok(self, r, code: int | None = None):
            assert r.status_code == code if code else r.status_code < 300, (r.status_code, r.text[:400])
            return r.json() if r.content else None

        def group(self, name: str) -> str:
            self.ok(s.post("/v1/groups", json={"group_id": self.id(name), "display_name": name}))
            return self.id(name)

        def person(
            self, name: str, *groups: str, barrier: str | None = None, compliance: bool = False
        ) -> str:
            self.ok(
                s.post(
                    "/v1/principals",
                    json={
                        "principal_id": self.id(name),
                        "display_name": name,
                        "groups": list(groups),
                        "barrier": barrier,
                        "is_compliance": compliance,
                    },
                )
            )
            return self.id(name)

        def label(self, *all_of: str) -> int:
            return self.ok(
                apps["policy"].post("/v1/labels:intern", json={"all_of": list(all_of), "any_of": []})
            )["label_id"]

        def room(self, creator: str, *others: str) -> str:
            return self.ok(
                s.post(
                    "/v1/spaces",
                    json={
                        "kind": "private",
                        "name": "Deal",
                        "created_by": creator,
                        "members": list(others),
                    },
                )
            )["space_id"]

        def division_room(self, base: str) -> tuple[str, str, str]:
            """A division, its administrator, and one room anybody in ``base`` may join."""
            div, adm = self.id("div"), self.person("divadm", base)
            self.ok(
                s.post(
                    "/v1/divisions",
                    json={"division_id": div, "display_name": div, "group_ids": [base], "actor": "system"},
                )
            )
            self.role(adm, "division_admin", div)
            sp = self.ok(
                s.post(
                    f"/v1/divisions/{div}/spaces", json={"actor": adm, "name": "Desk", "admission": [[base]]}
                )
            )
            return div, adm, sp["space_id"]

        def role(self, pid: str, role: str, scope: str = "*") -> None:
            self.ok(
                s.post(
                    "/v1/roles",
                    json={"principal_id": pid, "role": role, "scope_id": scope, "granted_by": "system"},
                )
            )

        def task(self, space: str, by: str) -> dict:
            return self.ok(
                s.post("/v1/tasks", json={"space_id": space, "requested_by": by, "agent_role": "lead"})
            )

        def read(self, task: dict, label: int) -> None:
            self.ok(
                s.post(
                    f"/v1/tasks/{task['task_id']}/reads",
                    json={"server": "store1", "items": [{"label_id": label, "object_ref": "rec-1"}]},
                )
            )

        def members(self, space: str) -> set[str]:
            return {
                r["principal_id"]
                for r in db.all("select principal_id from space_member where space_id = %s", space)
            }

        def bind(self, actor: str, space: str, code: int = 201, **more):
            return self.ok(
                s.post(
                    "/v1/channel-bindings",
                    json={
                        "actor": actor,
                        "space_id": space,
                        "provider": "teams",
                        "external_channel_id": f"C-{uuid.uuid4().hex[:8]}",
                        **more,
                    },
                ),
                code,
            )

        def callback(self, binding: dict, secret: str, **payload):
            from session_svc.teams.bridge.schemas import sign_bridge_payload

            raw, ts = json.dumps({"binding_id": binding["binding_id"], **payload}), str(int(time.time()))
            return s.post(
                "/v1/bridges/teams/callback",
                json={
                    "binding_id": binding["binding_id"],
                    "timestamp": ts,
                    "raw_body": raw,
                    "signature": sign_bridge_payload(secret, ts, raw.encode()),
                },
            )

    s.post(
        "/v1/agent-definitions",
        json={"role": "lead", "version": 1, "tools": ["store1.search", "actions.email_send"]},
    )
    return World()
