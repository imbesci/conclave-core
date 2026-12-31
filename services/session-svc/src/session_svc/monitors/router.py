"""Monitors and watchlists: watch a figure or a topic, on a timer or when something changes.

People use the first set of endpoints, agents the ones under ``/v1/tasks/{task_id}/monitors``. The rest of the feature:

* ``rules``           typed values and conditions, compared by rule
* ``schedule``        plain timer choices and the next time each is due
* ``readings``        confirming that a reported figure is really in the source
* ``checks``          the run that looks, and who is told
* ``event_triggers``  which files, documents and records are worth another look
* ``definition``      checking and storing what a monitor is asked to do
* ``drafts``          filling in the form from an answer or a sentence
* ``store``           who may see what
"""

from __future__ import annotations

from conclave_db import Database
from fastapi import APIRouter

from session_svc.monitors.routes.agent_monitors import add_agent_monitors_routes
from session_svc.monitors.routes.drafting import add_drafting_routes
from session_svc.monitors.routes.managing import add_managing_routes


def build_monitors_router(db: Database) -> APIRouter:
    router = APIRouter()
    add_managing_routes(router, db)
    add_drafting_routes(router, db)
    add_agent_monitors_routes(router, db)
    return router
