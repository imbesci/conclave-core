"""What an agent makes for a person outside its own conversation: copies, review grids and posts. Only where they could
make it themselves, only as shown on the card, and never where somebody may not read what it is made from."""

from __future__ import annotations

import uuid
from contextlib import contextmanager

from tests.approvals.test_confirmations import Desk
from tests.calculators.scenarios.helpers import _simple_doc
from tests.conftest import ok

COPY, GRID, POST = "conclave.copy_to_room", "conclave.create_grid", "conclave.post_to_room"


LAW = {"title": "Law", "question": "Which law governs it?"}


class Maker(Desk):
    def __init__(self, apps) -> None:
        super().__init__(apps)
        self.maker = f"maker{uuid.uuid4().hex[:6]}"
        ok(
            self.s.post(
                "/v1/agent-definitions",
                json={"role": self.maker, "version": 1, "tools": ["conclave.*"], "description": "t"},
            )
        )

    def run(self, room: str | None = None, who: str = "ivy") -> str:
        return self.f.task(room or self.mine, self.id(who), role=self.maker)["task_id"]

    def ask(self, task: str, tool: str, args: dict, call: str = "c1") -> dict:
        return ok(
            self.s.post(
                "/v1/tasks/check-tool-approval",
                json={"task_id": task, "tool": tool, "args": args, "call_id": call},
            )
        )

    def make(self, task: str, tool: str, args: dict, call: str = "c1", status: int = 200) -> dict:
        path = tool.removeprefix("conclave.").replace("_", "-")
        return ok(self.s.post(f"/v1/tasks/{task}/conclave/{path}", json={**args, "call_id": call}), status)

    def confirmed(self, task: str, tool: str, args: dict, call: str = "c1") -> dict:
        gate = self.ask(task, tool, args, call)
        assert gate["status"] == "approval_required", gate
        self.decide(gate["approval_id"])
        return self.make(task, tool, args, call)

    def card(self, approval: str, who: str = "ivy") -> dict:
        confirm = ok(self.read(approval, who))["summary"]["confirm"]
        return {**dict(confirm["fields"]), "text": confirm["text"], "link": confirm.get("link")}

    def read_run(self, task: str) -> None:
        body = {
            "server": "docs",
            "items": [{"label_id": self.label, "object_ref": "doc1", "evidence": {"title": "Secret"}}],
        }
        ok(self.s.post(f"/v1/tasks/{task}/reads", json=body))

    def calculator(self, room: str, title: str = "Falcon model") -> str:
        body = {"created_by": self.id("ivy"), "document": _simple_doc(title)}
        return ok(self.s.post(f"/v1/spaces/{room}/scenarios", json=body), 201)["scenario_id"]

    @contextmanager
    def rule(self, tool: str, *stages: dict, room: str | None = None):
        """A rule of the firm that asks for these steps, everywhere or in one room, while it lasts."""
        body = {
            "actor": "system",
            "name": f"Rule {uuid.uuid4().hex[:6]}",
            "owner_tier": "platform",
            "tool_pattern": tool,
            "stages": list(stages),
        }
        made = ok(self.s.post("/v1/approval-policies", json=body))["policy_id"]
        self.f.sql("update approval_policy set space_id = %s where policy_id = %s", room, made)
        try:
            yield
        finally:
            self.f.sql("delete from approval_policy where policy_id = %s", made)

    @contextmanager
    def off(self, feature: str, room: str):
        """A feature that is off in one room only."""
        from session_svc.features.evaluation import ensure_feature_catalog

        with self.tx() as conn:
            ensure_feature_catalog(conn)
        rid = f"ffr_{uuid.uuid4().hex[:8]}"
        self.f.sql(
            "insert into feature_flag_rule (rule_id, feature_key, scope_kind, scope_id, effect) values (%s, %s, 'space', %s, 'deny')",
            rid,
            feature,
            room,
        )
        try:
            yield
        finally:
            self.f.sql("delete from feature_flag_rule where rule_id = %s", rid)

    def give(self, who: str) -> dict:
        """A role of the firm's own for one person, as an approval step."""
        role = f"r{uuid.uuid4().hex[:6]}"
        self.f.sql("insert into access_role (role_id, name) values (%s, %s)", role, f"Head {role}")
        self.f.sql(
            "insert into principal_role (principal_id, role, scope_id, granted_by) values (%s, %s, '*', 'system')",
            self.id(who),
            role,
        )
        return {"role": "access_role", "role_id": role}

    def decide_as_if_first_step_done(self, approval: str, role: str) -> None:
        """An approval as it stood before such a step was refused: the person confirmed, and ``role`` is next."""
        self.f.sql(
            """update approval set current_stage = 1, stages = jsonb_set(stages, '{0,status}', '"approved"')
                 || jsonb_build_array(jsonb_build_object('stage', 2, 'role', %s::text, 'status', 'pending'))
               where approval_id = %s""",
            role,
            approval,
        )

    def told(self, approval: str) -> set[str]:
        """Who is notified that an approval waits."""
        from session_svc.notifications.event_notices.settling import deciders, load_approval

        with self.tx() as conn:
            return set(deciders(conn, load_approval(conn, approval)))

    def grids(self, room: str, who: str) -> list[dict]:
        return ok(self.s.get("/v1/grids", params={"viewer": self.id(who), "space_id": room}))
