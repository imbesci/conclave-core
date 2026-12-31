from __future__ import annotations

from typing import Any

from conclave_contracts import server_of_tool
from fastapi import HTTPException

from session_svc.approvals.confirmations import (
    FOR_THE_PERSON,
    IN_ROOM,
    RULE_ASKS_HERE,
    RULE_ASKS_MEMBER,
    RULE_ASKS_SOURCE,
    _both_rules,
    person_first,
)
from session_svc.approvals.gate.email_attachments import EmailAttachments
from session_svc.approvals.gate.evidence import (
    _add_connector_evidence,
    _check_email_recipients,
    _evidence_without_policy,
    _read_labels_and_trust,
)
from session_svc.approvals.gate.refusing import AllowedWithoutApproval, Refused
from session_svc.approvals.gate.requests import (
    _announce_request,
    _recheck_attachments,
    _request_approval,
)
from session_svc.approvals.policy_matching import evaluate_approval_policies
from session_svc.approvals.policy_schemas import ToolGateCheckIn
from session_svc.approvals.tool_approvals.modes import requires_default_approval
from session_svc.config.playbook_access import workflow_for_task
from session_svc.config.tool_arguments import canonical_tool_args
from session_svc.config.tool_policy import check_tool_policy_allowed, is_connector_write_tool


def _asks_the_room(rules: dict) -> bool:
    return any(stage["role"] in IN_ROOM for stage in rules["stages"])


class ToolGate:
    """Decides whether one tool call of a running task may go ahead, or who has to approve it first."""

    def __init__(self, conn, body: ToolGateCheckIn) -> None:
        self.conn = conn
        self.body = body
        self.email_attachments: list[dict[str, Any]] = []

    def answer(self) -> dict[str, Any]:
        try:
            return self._decide()
        except AllowedWithoutApproval:
            return {"status": "ok", "matched_policies": []}
        except Refused as refused:
            return refused.answer

    def _decide(self) -> dict[str, Any]:
        self._load_task()
        self._check_tool_is_allowed()
        requester = self.conn.execute(
            "select * from principal where principal_id = %s", (self.task["requested_by"],)
        ).fetchone()
        self.proposal = self._propose() if self.body.tool in FOR_THE_PERSON else None
        self.workflow = workflow_for_task(self.conn, self.task)
        self.connector = self.conn.execute(
            "select * from connector_config where server_id = %s", (self.server,)
        ).fetchone()
        self.is_write = is_connector_write_tool(self.connector, self.server, self.body.tool)
        self.label_ids, self.untrusted, self.ever_untrusted = _read_labels_and_trust(
            self.conn, self.task, self.workflow
        )
        self._check_email()
        rules = self._matching_rules()
        if requester.get("is_service"):
            rules = self._rules_for_service(rules)
        else:
            rules = self._rules_for_person(rules)
        return self._ask_for_approval(rules)

    def _load_task(self) -> None:
        self.server = self._server_of_tool()
        self.task = self.conn.execute(
            "select * from task where task_id = %s", (self.body.task_id,)
        ).fetchone()
        if not self.task:
            raise HTTPException(404, "unknown task")
        if self.task["status"] != "running":
            raise HTTPException(409, f"task is {self.task['status']}")
        self.space = self.conn.execute(
            "select * from space where space_id = %s", (self.task["space_id"],)
        ).fetchone()
        self.args = canonical_tool_args(self.body.tool, self.body.args)

    def _server_of_tool(self) -> str:
        try:
            return server_of_tool(self.body.tool)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    def _check_tool_is_allowed(self) -> None:
        reason = check_tool_policy_allowed(
            self.conn, self.task, self.space, self.body.tool, args=self.args, for_approval_gate=True
        )
        if reason:
            raise Refused(reason, status="blocked")

    def _propose(self) -> dict[str, Any]:
        """What the agent wants to do for the person, worked out so that the person can confirm exactly that."""
        from session_svc.platform_tools.making.proposals import reason_of
        from session_svc.platform_tools.making.proposing import canonical, one_at_a_time, propose

        if not self.body.call_id:
            raise HTTPException(400, "this tool needs a call_id")
        one_at_a_time(self.conn, self.task["root_task_id"])
        try:
            self.args = canonical(self.body.tool, self.body.args)
            return propose(self.conn, self.task, self.body.tool, self.args, self.body.call_id)
        except HTTPException as exc:
            raise Refused(reason_of(exc)) from exc

    def _check_email(self) -> None:
        attached = self.args.get("attachments")
        if self.body.tool == "actions.email_send" and isinstance(attached, list) and attached:
            attachments = EmailAttachments(self.conn, self.space, self.task, self.label_ids)
            attachments.check(attached)
            self.label_ids = attachments.label_ids
            self.email_attachments = attachments.details
        if self.server == "actions" and isinstance(self.args.get("to"), list):
            _check_email_recipients(self.conn, self.label_ids, self.args)

    def _rules_in(self, space: dict, label_ids: list[int]) -> dict[str, Any]:
        return evaluate_approval_policies(
            self.conn,
            space=space,
            tool=self.body.tool,
            label_ids=label_ids,
            untrusted_data_read=self.untrusted,
            args=self.args,
        )

    def _matching_rules(self) -> dict[str, Any]:
        """The approval rules of this room, together with those of every other room that the proposal touches."""
        proposal = self.proposal
        if not proposal:
            return self._rules_in(self.space, self.label_ids)
        about = [*self.label_ids, *proposal["content_labels"]]
        rules = self._rules_in(self.space, about)
        target_id = proposal["plan"].get("space_id")
        for room_id in proposal["content_rooms"]:
            if room_id == self.space["space_id"]:
                continue
            room = self.conn.execute("select * from space where space_id = %s", (room_id,)).fetchone()
            rules_there = self._rules_in(room, about)
            if _asks_the_room(rules_there):
                raise Refused(RULE_ASKS_MEMBER if room_id == target_id else RULE_ASKS_SOURCE)
            rules = _both_rules(rules, rules_there)
        if proposal["elsewhere"] and _asks_the_room(rules):
            raise Refused(RULE_ASKS_HERE)
        return rules

    def _rules_for_service(self, rules: dict[str, Any]) -> dict[str, Any]:
        """A scheduled run has nobody to ask, unless it belongs to a workflow with people behind it."""
        tool_needs_approval = requires_default_approval(self.conn, self.body.tool)
        nothing_asks = not rules["required"] and not tool_needs_approval
        if not self.workflow:
            if nothing_asks:
                raise AllowedWithoutApproval
            raise Refused("scheduled service runs cannot request interactive approvals", status="blocked")
        if not self.is_write and nothing_asks:
            raise AllowedWithoutApproval
        if self.is_write and not tool_needs_approval and self._may_write_unattended(rules):
            raise AllowedWithoutApproval
        return _evidence_without_policy(self.space, self.workflow, rules)

    def _may_write_unattended(self, rules: dict[str, Any]) -> bool:
        """The workflow may write to our own systems by itself, as long as it has read nothing untrusted and no
        policy says otherwise."""
        has_explicit_policy = any(
            policy.get("policy_id") is not None or policy.get("owner_tier") == "compliance"
            for policy in rules["matched_policies"]
        )
        return (
            self.workflow.get("write_policy") == "auto_internal"
            and not self.ever_untrusted
            and self.server != "actions"
            and self.connector is not None
            and self.connector.get("auth_type") == "broker_jwt"
            and not has_explicit_policy
        )

    def _rules_for_person(self, rules: dict[str, Any]) -> dict[str, Any]:
        rules = _add_connector_evidence(
            self.body, self.conn, self.server, self.workflow, self.is_write, rules
        )
        rules = person_first(self.body.tool, rules, conn=self.conn)
        if not rules["required"]:
            raise AllowedWithoutApproval
        return rules

    def _ask_for_approval(self, rules: dict[str, Any]) -> dict[str, Any]:
        approver, summary, approval = _request_approval(
            self.body,
            self.conn,
            self.server,
            self.task,
            self.args,
            self.proposal,
            self.workflow,
            self.untrusted,
            self.email_attachments,
            rules,
        )
        changed = _recheck_attachments(self.email_attachments, approval)
        if changed is not None:
            return changed
        return _announce_request(
            self.conn,
            self.space,
            self.label_ids,
            self.task,
            self.proposal,
            rules,
            approver,
            summary,
            approval,
        )
