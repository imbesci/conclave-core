"""session-svc: spaces, membership, epochs, tasks, messages, artifacts, approvals, sharing, threads and delivery.

Every route is internal: callers are other Conclave services (edge, agents, data, sandbox), authenticated as
services. Edge passes the acting person explicitly and is trusted to have authenticated them.
"""

from __future__ import annotations

import os
from contextlib import asynccontextmanager

import psycopg
from conclave_db import Database
from conclave_db.db import IamConnection
from conclave_service import create_app
from fastapi.responses import JSONResponse

from .access_watch import watch
from .agent_tools_api import build_agent_tools_router
from .approvals_api import _decide_approval_in_tx, build_approvals_router
from .artifacts_api import build_artifacts_router
from .audit import build_audit_router
from .bridge import build_bridge_router
from .calculator_library_api import build_calculator_library_router
from .citations_api import build_citations_router
from .compliance import build_compliance_router
from .config_api import build_config_router
from .diagrams_api import build_diagrams_router
from .diffs import build_diffs_router
from .digest_api import build_digest_router
from .event_bus import build_event_bus_router
from .events import build_events_router
from .features_api import build_features_router
from .file_sources_api import build_file_sources_router
from .file_text import build_file_text_router
from .grids_api import build_grids_router
from .helpers import _ensure_personal_space, _rescope_principal_spaces, _space
from .jobs import JobLoop
from .launches import build_launches_router
from .live import hub
from .memory_api import build_memory_router
from .memory_history_api import build_memory_history_router
from .messages_api import build_messages_router
from .monitors_api import build_monitors_router
from .notifications_api import build_notifications_router
from .platform_actions import build_platform_actions_router
from .platform_making import build_platform_making_router
from .platform_read_tools import build_platform_read_tools_router
from .platform_tools import build_platform_tools_router
from .preferences_api import build_preferences_router
from .principals_api import build_principals_router
from .promote_api import build_promote_router
from .questions_api import build_questions_router
from .realtime_api import build_realtime_router
from .reviews_api import build_reviews_router
from .room_closing import build_room_closing_router
from .room_files import build_room_files_router
from .runs_api import build_runs_router
from .sandbox_api import build_sandbox_router
from .scenarios_api import build_scenarios_router
from .scheduler import build_scheduler_router
from .scim import build_scim_router
from .search_api import build_search_router
from .skills import build_skills_router
from .slide_packs_api import build_slide_packs_router
from .spaces_api import build_spaces_router
from .spend import build_spend_router
from .supervised import build_supervised_router
from .tasks_api import _create_task_in_tx, _post_task_message_in_tx, build_tasks_router
from .tool_approvals import CURRENT_APPROVAL_ID, CURRENT_CALL_ID, build_tool_approvals_router
from .tool_catalog import build_tool_catalog_router
from .uploads import build_uploads_router
from .verification_api import build_verification_router
from .workflows_api import build_workflows_router


@asynccontextmanager
async def _lifespan(_app):
    conn_cls = IamConnection if os.environ.get("CONCLAVE_APP_DB_IAM") == "1" else psycopg.Connection
    hub.start_pg_listener(lambda: conn_cls.connect(db.url, autocommit=True))
    alive = {"connect_timeout": 5, "keepalives_idle": 5, "keepalives_interval": 5, "keepalives_count": 2, "tcp_user_timeout": 10000}
    watch.start(lambda: conn_cls.connect(db.url, autocommit=True, **alive))
    jobs = JobLoop(db)
    jobs.start()
    try:
        yield
    finally:
        jobs.stop()
        watch.stop()
        hub.stop()


# Initialize app & OTel instrumentation BEFORE opening the DB pool so connection #1 is also instrumented.
app = create_app("session-svc", ready=lambda: db.check(), lifespan=_lifespan)
db = Database()


@app.middleware("http")
async def _capture_approval_context(request, call_next):
    tok_a = CURRENT_APPROVAL_ID.set((request.headers.get("x-conclave-approval-id") or "").strip())
    tok_c = CURRENT_CALL_ID.set((request.headers.get("x-conclave-call-id") or "").strip())
    try:
        return await call_next(request)
    finally:
        CURRENT_APPROVAL_ID.reset(tok_a)
        CURRENT_CALL_ID.reset(tok_c)

app.include_router(build_principals_router(db))
app.include_router(build_preferences_router(db))
app.include_router(build_spaces_router(db))
app.include_router(build_promote_router(db))
app.include_router(build_citations_router(db))
app.include_router(build_tasks_router(db))
app.include_router(build_messages_router(db))
app.include_router(build_memory_router(db))
app.include_router(build_memory_history_router(db))
app.include_router(build_approvals_router(db))
app.include_router(build_questions_router(db))
app.include_router(build_runs_router(db))
app.include_router(build_compliance_router(db))
app.include_router(build_audit_router(db))
app.include_router(build_scim_router(db, _ensure_personal_space, _rescope_principal_spaces))
app.include_router(build_config_router(db))
app.include_router(build_scheduler_router(db, _create_task_in_tx, _post_task_message_in_tx))
app.include_router(build_bridge_router(db, _decide_approval_in_tx))
app.include_router(build_uploads_router(db, _space))
app.include_router(build_file_text_router(db))
app.include_router(build_room_files_router(db))
app.include_router(build_artifacts_router(db, _space))
app.include_router(build_skills_router(db, _space))
app.include_router(build_slide_packs_router(db))
app.include_router(build_diffs_router(db, _space))
app.include_router(build_realtime_router(db))
app.include_router(build_events_router(db))
app.include_router(build_event_bus_router(db))
app.include_router(build_workflows_router(db))
app.include_router(build_digest_router(db))
app.include_router(build_launches_router(db, _create_task_in_tx))
app.include_router(build_supervised_router(db))
app.include_router(build_grids_router(db))
app.include_router(build_verification_router(db))
app.include_router(build_search_router(db))
app.include_router(build_platform_tools_router(db))
app.include_router(build_platform_making_router(db))
app.include_router(build_platform_read_tools_router(db))
app.include_router(build_platform_actions_router(db))
app.include_router(build_monitors_router(db))
app.include_router(build_notifications_router(db))
app.include_router(build_reviews_router(db))
app.include_router(build_scenarios_router(db))
app.include_router(build_calculator_library_router(db))
app.include_router(build_diagrams_router(db))
app.include_router(build_sandbox_router(db))
app.include_router(build_room_closing_router(db))
app.include_router(build_spend_router(db))
app.include_router(build_file_sources_router(db))
app.include_router(build_features_router(db))
app.include_router(build_agent_tools_router())
app.include_router(build_tool_approvals_router(db))
app.include_router(build_tool_catalog_router(db))


@app.exception_handler(psycopg.DatabaseError)
async def _database_refused(_request, exc: psycopg.DatabaseError):
    """A closed room refuses writes in the database itself (migration 0034). Any other database error is still a 500."""
    if exc.sqlstate == "CL001":
        return JSONResponse({"detail": "This room is closed, so nothing in it can be changed."}, status_code=409)
    raise exc
