from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

import psycopg
from conclave_service import new_id
from fastapi import HTTPException

from session_svc.calculators.library import text_cleaning
from session_svc.calculators.library.promotion_requests.target import PromotionTarget


@dataclass
class PromotionRequest:
    """A frozen copy of a calculator, to be approved before it is shared more widely."""

    kind: str
    source: dict[str, Any]
    target: PromotionTarget
    is_discoverable: bool
    document: dict[str, Any]
    test_cases: list[dict[str, Any]]
    test_results: dict[str, Any]
    when_to_use: str
    category: str
    tags: list[str]
    rationale: str
    required_for: list[str] = field(default_factory=list)
    changes_required_for: bool = False

    def scan_for_restricted_words(self, conn) -> None:
        from session_svc.calculators.scenarios.storage import _scan_doc_dlp

        description = self.source.get("description") or ""
        _scan_doc_dlp(
            conn,
            self.document,
            self.source["title"],
            description,
            self.when_to_use,
            self.rationale,
            *self.required_for,
        )

    def check_texts(self, conn, person: str) -> None:
        from session_svc.governance.content_guard.normalizing import extract_text_values

        texts = [
            *extract_text_values(self.document),
            self.source["title"],
            self.source.get("description") or "",
            self.when_to_use,
            self.category,
            self.rationale,
            *self.tags,
            *self.required_for,
        ]
        self.target.check_texts(conn, person, texts, self.source.get("label_ids"))

    def save(
        self,
        conn,
        person: str,
        policy: dict[str, Any],
        stages: list[dict[str, Any]],
        *,
        allow_self_approve: bool = False,
        is_approved: bool = False,
    ) -> dict[str, Any]:
        _raw, sha256 = text_cleaning.document_digest(self.document)
        values = {
            "request_id": new_id("cpr"),
            "request_kind": self.kind,
            "source_calc_id": self.source["calc_id"],
            "source_version": int(self.source["active_version"]),
            "target_scope": self.target.scope,
            "target_space_id": self.target.space_id,
            "target_group_id": self.target.group_id,
            "target_division_id": self.target.division_id,
            "target_slug": self.target.slug,
            "target_calc_id": self.target.calc_id,
            "desired_agent_discoverable": self.is_discoverable,
            "title": self.source["title"],
            "description": self.source.get("description") or "",
            "when_to_use": self.when_to_use,
            "category": self.category,
            "tags": self.tags,
            "document_snapshot": json.dumps(self.document),
            "document_sha256": sha256,
            "test_cases_snapshot": json.dumps(self.test_cases),
            "test_results": json.dumps(self.test_results),
            "rationale": self.rationale,
            "requested_by": person,
            "stages": json.dumps(stages),
            "current_stage": len(stages) if is_approved else 0,
            "allow_self_approve": allow_self_approve,
            "reminder_hours": int(policy.get("reminder_hours") or 24),
            "ttl_hours": int(policy.get("ttl_hours") or 168),
            "status": "approved" if is_approved else "pending",
            "desired_required_for": self.required_for if self.changes_required_for else None,
        }
        try:
            return conn.execute(_INSERT, values).fetchone()
        except psycopg.errors.UniqueViolation as exc:
            raise HTTPException(
                409, f"a pending promotion request already exists for '{self.target.slug}' in this scope"
            ) from exc


_INSERT = """
insert into calculator_promotion_request (
  request_id, request_kind, source_calc_id, source_version,
  target_scope, target_space_id, target_group_id, target_division_id,
  target_slug, target_calc_id, desired_agent_discoverable,
  title, description, when_to_use, category, tags,
  document_snapshot, document_sha256, test_cases_snapshot, test_results,
  rationale, requested_by, stages, current_stage, allow_self_approve,
  reminder_hours, ttl_hours, status, desired_required_for
)
values (
  %(request_id)s, %(request_kind)s, %(source_calc_id)s, %(source_version)s,
  %(target_scope)s, %(target_space_id)s, %(target_group_id)s, %(target_division_id)s,
  %(target_slug)s, %(target_calc_id)s, %(desired_agent_discoverable)s,
  %(title)s, %(description)s, %(when_to_use)s, %(category)s, %(tags)s,
  %(document_snapshot)s::jsonb, %(document_sha256)s, %(test_cases_snapshot)s::jsonb, %(test_results)s::jsonb,
  %(rationale)s, %(requested_by)s, %(stages)s::jsonb, %(current_stage)s, %(allow_self_approve)s,
  %(reminder_hours)s, %(ttl_hours)s, %(status)s, %(desired_required_for)s
)
returning *
"""
