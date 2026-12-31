"""Verified answers end to end in core: checks, settings, the gate before anything goes out, sign-off and quality."""

from __future__ import annotations

from tests.conftest import ok

REVIEW = """Northwind completed the Q3 acquisition, taking net leverage to 4.1x. Management targets 3.5x by the end of 2027.
Covenant headroom is 18%. EBITDA was $344 million in Q4 2026."""


GOOD = "Net leverage is 4.1x. Covenant headroom is 18%."


MIXED = "Net leverage is 4.1x. Leverage has to fall by 14.6% to reach the target."


class Verify:
    def __init__(self, apps, world):
        from session_svc.app import db

        self.f, self.s, self.w, self.db = world["f"], apps["session"], world, db
        self.sql = self.f.sql
        self.run("verify-new-answers", "launch-outcomes")

    def run(self, *jobs):
        from session_svc.automation.jobs import run_job

        for j in jobs:
            run_job(self.db, j)

    def tend(self, mid):
        """What Temporal asks for while the check of this answer is open. Returns the seconds until it asks again."""
        (row,) = self.sql("select check_id from content_check where subject_id = %s and current", mid)
        return ok(self.s.post(f"/v1/supervised/check/{row['check_id']}/tend"))["again_in"]

    def set_mode(self, room, who, mode):
        return self.s.put(f"/v1/spaces/{room}/verification-setting", json={"principal_id": who, "mode": mode})

    def room(self, *members, mode=None, kind="private", owner=None):
        owner = owner or members[0]
        r = self.f.space(owner, list(members), name="Desk", kind=kind)
        if mode:
            ok(self.set_mode(r, owner, mode))
        return r

    def task(self, room, who, **kw):
        return ok(
            self.s.post("/v1/tasks", json={"space_id": room, "requested_by": who, "agent_role": "lead", **kw})
        )["task_id"]

    def read(self, task, text=REVIEW, ref="doc-review#0", label=None):
        ev = {
            "kind": "passage",
            "doc_id": ref.split("#")[0],
            "chunk_id": ref,
            "title": "Northwind review",
            "text": text,
        }
        ok(
            self.s.post(
                f"/v1/tasks/{task}/reads",
                json={
                    "server": "docs",
                    "items": [{"label_id": label or self.w["free"], "object_ref": ref, "evidence": ev}],
                },
            )
        )

    def answer(self, room, who, text, *, label=None, usage=None, **kw):
        t = self.task(room, who, **kw)
        self.read(t, label=label)
        return ok(self.s.post(f"/v1/tasks/{t}/deliver", json={"body": {"text": text}, "usage": usage}))[
            "message_id"
        ]

    def state(self, mid, who):
        return self.s.get(f"/v1/messages/{mid}/verification", params={"viewer": who})

    def space_state(self, room, mid, viewer=None):
        return self.s.get(
            f"/v1/spaces/{room}/verification", params={"viewer": viewer or self.w["ada"], "message_ids": mid}
        )

    def check(self, mid, who):
        r = self.s.post(f"/v1/messages/{mid}/verification", json={"principal_id": who})
        self.run("verify-run")
        return r

    def claim(self):
        """The checks that wait for an agent. Work that tests of other features left behind is stopped on the way."""
        ours = []
        while claimed := self.s.post("/v1/launches/claim", json={"limit": 20}).json():
            for c in claimed:
                (row,) = self.sql("select purpose from agent_launch where launch_id = %s", c["launch_id"])
                if row["purpose"].startswith("verify."):
                    ours.append(c)
                else:
                    self.s.post(f"/v1/tasks/{c['task_id']}/result", json={"error": "stop"})
        return ours

    def drain_launches(self):
        for c in self.claim():
            self.s.post(f"/v1/tasks/{c['task_id']}/result", json={"error": "stop"})

    def agent(self, claims, *, label=None, usage=None):
        """Play the checker: read the document, then return ``claims``."""
        (c,) = self.claim()
        self.read(c["task_id"], ref="doc-review#1", label=label)
        r = self.s.post(
            f"/v1/tasks/{c['task_id']}/result", json={"result": {"claims": claims}, "usage": usage}
        )
        assert r.json()["status"] == "done", r.text
        return c

    def email(self, room, who, body, task=None, *, to=None, subject="Northwind"):
        """What actions-mcp does: ask for approval of exactly this email."""
        from session_svc.approvals.policy_matching import _args_digest

        t = task or self.task(room, who)
        if not task:
            self.read(t)
        args = {"to": to or [who], "subject": subject, "body": body}
        return t, ok(
            self.s.post(
                "/v1/approvals",
                json={
                    "task_id": t,
                    "tool": "actions.email_send",
                    "args_digest": _args_digest(args),
                    "summary": {"action": "Send email", **args},
                },
            )
        )

    def decide(self, apr, who, allow=True):
        return self.s.post(
            f"/v1/approvals/{apr['approval_id']}/decide", json={"principal_id": who, "allow": allow}
        )

    def gate(self, apr, who, kind="approval"):
        return self.s.get(f"/v1/send-checks/{kind}/{apr[kind + '_id']}", params={"viewer": who})

    def share(self, mid, target, by=None):
        return self.s.post(
            f"/v1/messages/{mid}/share", json={"shared_by": by or self.w["ada"], "target_space_id": target}
        )

    def fork(self, room, up_to, name="Fork", actor=None):
        return ok(
            self.s.post(
                f"/v1/spaces/{room}/fork",
                json={"actor": actor or self.w["ada"], "up_to_message_id": up_to, "name": name},
            )
        )["space_id"]

    def agent_msgs(self, room, viewer=None):
        return [
            m
            for m in self.s.get(
                f"/v1/spaces/{room}/messages", params={"viewer": viewer or self.w["ada"]}
            ).json()
            if m["kind"] == "agent"
        ]

    def release(self, src_mid, target, text, justification="Release", by=None):
        return ok(
            self.s.post(
                "/v1/releases",
                json={
                    "source_message_id": src_mid,
                    "target_space_id": target,
                    "requested_by": by or self.w["ada"],
                    "redacted_text": text,
                    "justification": justification,
                },
            )
        )

    def taint_check(self, mid, label, *, read_log=False):
        with self.db.tx() as conn:
            conn.execute("update message set label_ids = '{}' where message_id = %s", (mid,))
            if read_log:
                conn.execute(
                    "update read_log set label_id = %s where root_task_id = (select task_id from message where message_id = %s)",
                    (label, mid),
                )
            conn.execute(
                "update content_check set label_ids = %s where subject_kind = 'message' and subject_id = %s and current",
                ([label], mid),
            )


CALC = {
    "n": 2,
    "verdict": "calculated",
    "reason": "Follows from today's level and the target.",
    "calculations": [
        {
            "expression": "(now - goal) / now",
            "inputs": [
                {
                    "name": "now",
                    "value": "4.1x",
                    "server": "docs",
                    "object_ref": "doc-review",
                    "quote": "taking net leverage to 4.1x",
                },
                {
                    "name": "goal",
                    "value": "3.5x",
                    "server": "docs",
                    "object_ref": "doc-review",
                    "quote": "Management targets 3.5x",
                },
            ],
        }
    ],
}
