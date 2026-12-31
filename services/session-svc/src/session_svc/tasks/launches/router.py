"""Agent work that a feature starts, rather than a person in a chat.

A feature calls ``enqueue_run`` with a prompt, a JSON schema for the answer and a ``purpose``. The agents service claims
queued runs here, at most ``group_limit`` at a time per group, so a review grid with 500 rows never starts 500 agents.
The task runs under the same rules as any other (space epoch, labels, tool scope, token limit), but its structured
result goes to the feature's ``@on_result(purpose)`` handler instead of being posted as a message.
"""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter

from session_svc.tasks.launches.routes.claiming import add_claiming_routes
from session_svc.tasks.launches.routes.results import add_results_routes


def build_launches_router(db: Database, create_task) -> APIRouter:
    router = APIRouter()
    add_claiming_routes(router, db, create_task)
    add_results_routes(router, db)
    return router
