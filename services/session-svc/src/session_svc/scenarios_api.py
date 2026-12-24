"""Scenario models: calculators with adjustable inputs, saved runs and export to Excel."""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter


def build_scenarios_router(db: Database) -> APIRouter:
    router = APIRouter()
    return router
