from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from conclave_service import new_id

from session_svc.memory.change_decisions import notify_memory_change_stage
from session_svc.memory.published_copies import PublishedMemory
from session_svc.spaces.membership.acting_for import act_as


@dataclass(frozen=True)
class Proposal:
    """A memory someone wants to publish or upgrade, and the authority it should get there."""

    actor: str
    memory: dict[str, Any]
    authority: str
    rationale: str = ""

    @property
    def untrusted(self) -> bool:
        return bool(self.memory.get("untrusted", False))

    @property
    def texts(self) -> list[str]:
        return [self.memory["title"], self.memory["body"], *(self.memory.get("keywords") or [])]

    def as_published(self) -> PublishedMemory:
        return PublishedMemory(
            source_memory_id=self.memory["memory_id"],
            title=self.memory["title"],
            body=self.memory["body"],
            kind=self.memory["kind"],
            authority=self.authority,
            subject_key=self.memory.get("subject_key") or "",
            keywords=list(self.memory.get("keywords") or []),
            created_by=self.actor,
            published_by=self.actor,
            untrusted=self.untrusted,
        )


@dataclass(frozen=True)
class Target:
    """Where the memory would go, with the labels and epoch it was checked for, and who has to approve."""

    scope: str
    approval_stage: dict[str, Any]
    label_ids: list[int]
    epoch: int | None
    space_id: str | None = None
    division_id: str | None = None


def approval_stage(kind: str, label: str, **who) -> dict[str, Any]:
    return {"stage": 0, "kind": kind, **who, "label": label, "status": "pending"}


def applied_directly(memory: dict[str, Any]) -> dict[str, Any]:
    return {"applied_directly": True, "memory": memory}


def request_approval(conn, request_kind: str, proposal: Proposal, target: Target) -> dict[str, Any]:
    act_as(conn, proposal.actor)
    memory = proposal.memory
    row = conn.execute(
        """
        insert into memory_change_request (
          request_id, request_kind, source_memory_id, source_scope,
          target_scope, target_space_id, target_division_id,
          target_authority, target_kind,
          snapshot_title, snapshot_body, snapshot_keywords, snapshot_subject_key,
          snapshot_sha256, snapshot_version, snapshot_label_ids, snapshot_epoch, snapshot_untrusted,
          rationale, requested_by,
          untrusted_source, stages, current_stage, allow_self_approve,
          reminder_hours, ttl_hours, status
        )
        values (
          %s, %s, %s, %s,
          %s, %s, %s,
          %s, %s,
          %s, %s, %s, %s,
          %s, %s, %s, %s, %s,
          %s, %s,
          %s, %s::jsonb, 0, %s,
          24, 168, 'pending'
        )
        returning *
        """,
        (
            new_id("mcr"),
            request_kind,
            memory["memory_id"],
            memory["scope"],
            target.scope,
            target.space_id,
            target.division_id,
            proposal.authority,
            memory["kind"],
            memory["title"],
            memory["body"],
            list(memory.get("keywords") or []),
            memory.get("subject_key") or "",
            memory["body_sha256"],
            int(memory.get("version") or 1),
            target.label_ids,
            target.epoch,
            proposal.untrusted,
            (proposal.rationale or "").strip()[:500],
            proposal.actor,
            proposal.untrusted,
            json.dumps([target.approval_stage]),
            False,
        ),
    ).fetchone()
    request = dict(row)
    notify_memory_change_stage(conn, request, reminder=False)
    return {"applied_directly": False, "request": request}
