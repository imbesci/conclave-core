"""Verified answers: check each claim in an answer against the passage behind it; desk approval and feedback."""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter


def build_verification_router(db: Database) -> APIRouter:
    router = APIRouter()
    return router
