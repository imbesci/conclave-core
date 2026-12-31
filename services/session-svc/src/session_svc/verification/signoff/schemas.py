from __future__ import annotations

from typing import Literal

from conclave_contracts import EvidenceRef
from fastapi import HTTPException
from pydantic import BaseModel, Field

Kind = Literal["message", "artifact"]


def clean(text: str) -> str:
    if "\x00" in text:
        raise HTTPException(400, "text contains an invalid character")
    return text.strip()


class DeskApprovalIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=120)
    subject_kind: Kind
    subject_id: str = Field(min_length=1, max_length=120)
    note: str = Field(default="", max_length=500)


class WithdrawIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=120)


class CitationReportIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=120)
    message_id: str = Field(min_length=1, max_length=120)
    reason: str = Field(min_length=3, max_length=1000)
    claim_n: int | None = Field(default=None, ge=1, le=1000)
    evidence: EvidenceRef | None = None
