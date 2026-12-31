from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from conclave_contracts import EvidenceRef

from session_svc.claims.evidence.figures import Figure
from session_svc.claims.hits.positions import _ClaimSubject, _HitMeta


@dataclass(frozen=True, slots=True)
class Operand:
    """A figure of the claim that a source confirms, with where it stands in the claim and where it was found."""

    start: int
    end: int
    figure: Figure
    subject: _ClaimSubject
    evidence: EvidenceRef
    hit: _HitMeta


@dataclass(frozen=True, slots=True)
class Target:
    """The figure to be proved from the operands, and the closest operand before it."""

    text: str
    figure: Figure
    subject: _ClaimSubject
    names: set[str]
    previous: Operand | None

    @property
    def start(self) -> int:
        return self.subject.claim_span[0]

    @property
    def end(self) -> int:
        return self.subject.claim_span[1]


def worked_calculation(
    target: Target, expression: str, a: Operand, b: Operand, result: str
) -> dict[str, Any]:
    return {
        "figure": target.figure.raw,
        "expression": expression,
        "inputs": [_shown_input("a", a), _shown_input("b", b)],
        "result": result,
    }


def _shown_input(name: str, operand: Operand) -> dict[str, Any]:
    return {
        "name": name,
        "value": operand.figure.raw[:60],
        "evidence": operand.evidence.model_dump(exclude_none=True),
    }
