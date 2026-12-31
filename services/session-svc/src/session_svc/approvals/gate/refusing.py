from __future__ import annotations


class Refused(Exception):
    """The tool call may not go ahead. Carries the answer for the agent."""

    def __init__(self, reason: str, *, status: str = "declined") -> None:
        super().__init__(reason)
        self.answer = {"status": status, "reason": reason}


class AllowedWithoutApproval(Exception):
    """No rule asks anybody to approve the call."""
