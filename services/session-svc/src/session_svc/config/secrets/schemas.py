from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field


class ProviderSecretIn(BaseModel):
    actor: str
    api_key: str = Field(min_length=8, max_length=512)
    reason: str = Field(default="Updated provider API key", min_length=3, max_length=500)


class ProviderSecretDeleteIn(BaseModel):
    actor: str
    reason: str = Field(default="Cleared provider API key", min_length=3, max_length=500)


class ConnectorSecretIn(BaseModel):
    actor: str
    token: str = Field(min_length=4, max_length=2048)
    reason: str = Field(default="Updated connector bearer secret", min_length=3, max_length=500)


class ConnectorUserSecretIn(BaseModel):
    actor: str
    token: str = Field(min_length=4, max_length=4096)
    expires_at: datetime | None = None
