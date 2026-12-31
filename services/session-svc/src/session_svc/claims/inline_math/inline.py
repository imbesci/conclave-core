from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from conclave_contracts import EvidenceRef

from session_svc.claims.calculator_identities import CalculatorIdentity
from session_svc.claims.claim_subject import _strip_cited_refs
from session_svc.claims.evidence.figures import Figure
from session_svc.claims.hits.locating import _materialize_hit_meta
from session_svc.claims.hits.positions import _ClaimSubject
from session_svc.claims.inline_math.explicit_expressions import (
    find_explicit_expressions,
    prove_stated_result,
)
from session_svc.claims.inline_math.operands import Operand, Target
from session_svc.claims.inline_math.period_change import prove_period_change
from session_svc.claims.ready_source.hit_ref import _HitRef
from session_svc.claims.subjects.names import names_in, owners_in
from session_svc.claims.vocabulary import Claim

MatchedFigure = tuple[Figure, _ClaimSubject, EvidenceRef, _HitRef]


def _try_inline_arithmetic(
    claim: Claim,
    matched_figs: Sequence[MatchedFigure],
    unmatched_figs: Sequence[tuple[Figure, _ClaimSubject]],
    *,
    identities: Sequence[CalculatorIdentity] = (),
    deadline: float | None = None,
) -> tuple[list[dict[str, Any]], tuple[int, ...]] | None:
    """Deterministically prove 1-2 derived figures in a claim from already-verified figures in the same claim."""
    if len(matched_figs) < 2 or not unmatched_figs:
        return None

    text = _strip_cited_refs(claim.text, claim.cited)
    operands = _operands_in_order(matched_figs, deadline)
    figure_spans = sorted(
        [(operand.start, operand.end) for operand in operands]
        + [subject.claim_span for _, subject in unmatched_figs if subject.claim_span[0] >= 0]
    )
    expressions = find_explicit_expressions(text, operands)

    calculations: list[dict[str, Any]] = []
    used_labels: set[int] = set()
    for figure, subject in unmatched_figs:
        target = Target(
            text=text,
            figure=figure,
            subject=subject,
            names=names_in(subject.near) | owners_in(subject.near),
            previous=_closest_before(operands, subject.claim_span[0]),
        )
        proved = prove_stated_result(
            claim, target, expressions, figure_spans, identities, used_labels
        ) or prove_period_change(claim, target, operands)
        if proved is None:
            return None
        calculations.append(proved)
    return calculations, tuple(sorted(used_labels))


def _operands_in_order(matched_figs: Sequence[MatchedFigure], deadline: float | None) -> list[Operand]:
    operands = []
    for figure, subject, evidence, hit in matched_figs:
        start, end = subject.claim_span
        if 0 <= start < end:
            meta = _materialize_hit_meta(hit, deadline=deadline)
            operands.append(Operand(start, end, figure, subject, evidence, meta))
    return sorted(operands, key=lambda operand: operand.start)


def _closest_before(operands: Sequence[Operand], position: int) -> Operand | None:
    before = (operand for operand in operands if 0 <= operand.end <= position)
    return max(before, key=lambda operand: operand.end, default=None)
