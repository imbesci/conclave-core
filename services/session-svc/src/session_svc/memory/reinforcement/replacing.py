from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from session_svc.memory.reinforcement.confirming import _confirm_prior_memory, _confirm_same_memory
from session_svc.memory.reinforcement.row_checks import RowChecks
from session_svc.memory.reinforcement.similar_memories import _load_prior_on_subject, _load_similar_candidates
from session_svc.memory.reinforcement.wording import Wording
from session_svc.memory.text_safety import _norm_quote, compute_memory_sha256
from session_svc.memory.versions import count_distinct_evidence_sessions


@dataclass
class Retirements:
    """Memories the new one takes the place of, retired only once nothing stops the save."""

    rows: list[tuple[str, str]] = field(default_factory=list)
    supersedes_id: str | None = None

    def add(self, memory_id: str, status: str) -> None:
        self.rows.append((memory_id, status))

    def includes(self, memory_id: str) -> bool:
        return any(retired_id == memory_id for retired_id, _ in self.rows)

    def apply(self, conn, requester: str) -> None:
        applied: set[str] = set()
        for memory_id, status in self.rows:
            if memory_id in applied:
                continue
            applied.add(memory_id)
            conn.execute(
                "update memory set status = %s, updated_at = now(), updated_by = %s where memory_id = %s",
                (status, requester, memory_id),
            )
            conn.execute("delete from memory_embedding where memory_id = %s", (memory_id,))


class ReplaceExisting:
    """Compare a new active memory with the ones already there: keep one of those, confirm it, or retire it."""

    def __init__(
        self,
        conn,
        task: dict[str, Any],
        space: dict[str, Any],
        scope: str,
        requester: str,
        wording: Wording,
        checks: RowChecks,
        *,
        verified_msg,
        matched_verbatim: str,
        source_steer_id: str | None,
        source_message_id: str | None,
        supersede_existing: bool,
    ) -> None:
        self.conn = conn
        self.task = task
        self.space = space
        self.scope = scope
        self.requester = requester
        self.wording = wording
        self.checks = checks
        self.verified_msg = verified_msg
        self.matched_verbatim = matched_verbatim
        self.source_steer_id = source_steer_id
        self.source_message_id = source_message_id
        self.supersede_existing = supersede_existing
        self.retirements = Retirements()

    def run(self, subject_key: str) -> dict[str, Any] | None:
        """The memory that stays as it is, or None when the new one is to be saved."""
        kept = self._check_same_words()
        if kept is None and subject_key:
            kept = self._check_same_subject(subject_key)
        if kept is None:
            self.retirements.apply(self.conn, self.requester)
        return kept

    def _keep(self, row: dict[str, Any]) -> dict[str, Any]:
        return {
            **dict(row),
            "action": "kept_existing",
            "quote_verified": self.verified_msg is not None,
            "distinct_sessions": count_distinct_evidence_sessions(self.conn, row["memory_id"]),
            "graduation_ready": False,
        }

    def _confirm(self, confirm, row: dict[str, Any]) -> dict[str, Any]:
        return confirm(
            self.conn,
            self.task,
            self.space,
            self.source_steer_id,
            self.requester,
            self.verified_msg,
            self.matched_verbatim,
            self.wording.labels,
            self.source_message_id,
            row,
        )

    def _check_same_words(self) -> dict[str, Any] | None:
        checks, wording, retirements = self.checks, self.wording, self.retirements
        new_words = _norm_quote(wording.body)
        pool = _load_similar_candidates(self.conn, self.task, self.space, self.scope, self.requester)
        for row in pool:
            if _norm_quote(row["body"]) != new_words:
                continue
            if checks.newer_epoch(row):
                return self._keep(row)
            if checks.ineligible(row):
                if not checks.can_retire_ineligible(row):
                    return self._keep(row)
                status = "expired" if checks.past_valid_until(row) else "superseded"
                retirements.add(row["memory_id"], status)
                if status == "superseded" and retirements.supersedes_id is None:
                    retirements.supersedes_id = row["memory_id"]
                continue
            if row.get("untrusted") and not wording.untrusted:
                if not checks.stale_task_epoch and row["authority"] != "directive" and checks.has_proof:
                    retirements.add(row["memory_id"], "superseded")
                continue
            if row["authority"] == wording.authority or row["authority"] == "directive":
                return self._confirm(_confirm_same_memory, row)
        return None

    def _check_same_subject(self, subject_key: str) -> dict[str, Any] | None:
        checks, retirements = self.checks, self.retirements
        prior = _load_prior_on_subject(
            self.conn, self.task, self.space, self.scope, self.requester, subject_key
        )
        if not prior or retirements.includes(prior["memory_id"]):
            return None
        if checks.newer_epoch(prior):
            return self._keep(prior)
        if checks.ineligible(prior):
            if not checks.can_retire_ineligible(prior):
                return self._keep(prior)
            status = "expired" if checks.past_valid_until(prior) else "superseded"
            retirements.add(prior["memory_id"], status)
            if status == "superseded":
                retirements.supersedes_id = prior["memory_id"]
            return None
        if self._says_the_same(prior):
            return self._confirm(_confirm_prior_memory, prior)
        if not self._can_supersede(prior):
            return self._keep(prior)
        retirements.add(prior["memory_id"], "superseded")
        retirements.supersedes_id = prior["memory_id"]
        return None

    def _says_the_same(self, prior: dict[str, Any]) -> bool:
        wording = self.wording
        same_body = prior["body_sha256"] == compute_memory_sha256(wording.title, wording.body) or _norm_quote(
            prior["body"]
        ) == _norm_quote(wording.body)
        return (
            same_body
            and not (prior.get("untrusted") and not wording.untrusted)
            and (prior["authority"] == wording.authority or prior["authority"] == "directive")
        )

    def _can_supersede(self, prior: dict[str, Any]) -> bool:
        if not self.supersede_existing or not self.checks.has_proof or self.verified_msg is None:
            return False
        replacing_untrusted_squat = (
            not self.checks.stale_task_epoch
            and bool(prior.get("untrusted"))
            and not self.wording.untrusted
            and prior["authority"] != "directive"
        )
        return (self.verified_msg["created_at"] > prior["created_at"] or replacing_untrusted_squat) and (
            prior["authority"] != "directive" or self.wording.authority == "directive"
        )
