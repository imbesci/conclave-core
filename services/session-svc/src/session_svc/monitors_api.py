"""Monitors and watchlists: watch a figure or a topic, on a timer or when something changes."""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter


def build_monitors_router(db: Database) -> APIRouter:
    router = APIRouter()
    return router
