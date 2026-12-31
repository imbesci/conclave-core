from __future__ import annotations

from typing import Literal

from conclave_service import require_caller_roles
from pydantic import BaseModel, Field, field_validator

AgentsOrCoreCaller = require_caller_roles(
    "agents:conclave-agents-worker", "agents:conclave-agents-api", "core:conclave-core"
)


FEATURE = "pages"


STORE_FEATURE = "pages.store"


LIBRARIES_FEATURE = "pages.libraries"


SAVED_STAYS = "something people saved on this page may not leave its session; remove it from the page first"


MAX_HTML_BYTES = 2_000_000


MAX_VERSIONS = 200


TICKET_SECONDS = 120


APPROVE_STAGE = {"kind": "permission", "id": "pages.approve", "label": "Page approver"}


NOT_FOUND = "page not found"


class PublishIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    title: str = Field(min_length=1, max_length=160)
    description: str = Field(default="", max_length=600)
    html: str | None = Field(default=None, min_length=1, max_length=MAX_HTML_BYTES)
    artifact_id: str | None = Field(default=None, max_length=120)
    page_id: str | None = Field(default=None, max_length=120)
    audience: Literal["session", "owner"] = "session"
    note: str = Field(default="", max_length=300)


class AgentPublishIn(BaseModel):
    title: str = Field(min_length=1, max_length=160)
    description: str = Field(default="", max_length=600)
    html: str = Field(min_length=1, max_length=MAX_HTML_BYTES)
    page_id: str | None = Field(default=None, max_length=120)
    only_me: bool = False
    note: str = Field(default="", max_length=300)


class PagePatchIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    audience: Literal["session", "owner"] | None = None
    archived: bool | None = None


class OpenIn(BaseModel):
    viewer: str = Field(min_length=1, max_length=120)
    version: int | None = Field(default=None, ge=1)
    share_id: str | None = Field(default=None, max_length=120)


class ShareIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
    version: int = Field(ge=1)
    targets: list[str] = Field(min_length=1, max_length=20)
    reason: str = Field(default="", max_length=500)

    @field_validator("targets")
    @classmethod
    def _clean(cls, v: list[str]) -> list[str]:
        out = sorted({t.strip() for t in v if t.strip()})
        for t in out:
            kind, _, tid = t.partition(":")
            if t != "firm" and (kind not in ("user", "group", "division") or not tid or len(tid) > 160):
                raise ValueError("each target must be user:<id>, group:<id>, division:<id> or firm")
        if not out:
            raise ValueError("choose who to share with")
        return out


class ShareDecisionIn(BaseModel):
    principal_id: str = Field(min_length=1, max_length=120)
    allow: bool
    reviewed_sha256: str = Field(default="", max_length=80)
    reason: str = Field(default="", max_length=500)


class ShareEndIn(BaseModel):
    actor: str = Field(min_length=1, max_length=120)
