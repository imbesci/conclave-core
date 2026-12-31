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

from session_svc.access.live_access_watch import watch
from session_svc.agents.agent_tools_api import build_agent_tools_router
from session_svc.agents.skills.router import build_skills_router
from session_svc.agents.tool_catalog import build_tool_catalog_router
from session_svc.approvals.deciding import _decide_approval_in_tx
from session_svc.approvals.router import build_approvals_router
from session_svc.approvals.tool_approvals.request_context import (
    CURRENT_APPROVAL_ID,
    CURRENT_CALL_ID,
    CURRENT_CONSUMED_APPROVALS,
    CURRENT_REQUEST_BODY,
    CURRENT_REQUEST_BODY_ERROR,
    CURRENT_REQUEST_SCOPE,
)
from session_svc.approvals.tool_approvals.router import build_tool_approvals_router
from session_svc.automation.event_bus.router import build_event_bus_router
from session_svc.automation.events.router import build_events_router
from session_svc.automation.jobs import JobLoop
from session_svc.automation.scheduler.router import build_scheduler_router
from session_svc.automation.workflows.router import build_workflows_router
from session_svc.calculators.library.router import build_calculator_library_router
from session_svc.calculators.scenarios.router import build_scenarios_router
from session_svc.config.config_api import build_config_router
from session_svc.diagrams.router import build_diagrams_router
from session_svc.documents.artifacts.router import build_artifacts_router
from session_svc.documents.diffs.router import build_diffs_router
from session_svc.documents.reviews.router import build_reviews_router
from session_svc.documents.slide_packs.router import build_slide_packs_router
from session_svc.features.router import build_features_router
from session_svc.files.file_sources_api import build_file_sources_router
from session_svc.files.room_files import build_room_files_router
from session_svc.files.text.router import build_file_text_router
from session_svc.files.uploads.router import build_uploads_router
from session_svc.governance.audit.router import build_audit_router
from session_svc.governance.compliance.router import build_compliance_router
from session_svc.grids.router import build_grids_router
from session_svc.identity.preferences_api import build_preferences_router
from session_svc.identity.router import build_principals_router
from session_svc.identity.scim.router import build_scim_router
from session_svc.live.hub.live_hub import hub
from session_svc.live.realtime_api import build_realtime_router
from session_svc.memory.router import build_memory_router
from session_svc.messages.history.router import build_memory_history_router
from session_svc.messages.router import build_messages_router
from session_svc.monitors.router import build_monitors_router
from session_svc.notifications.digest_api import build_digest_router
from session_svc.notifications.router import build_notifications_router
from session_svc.pages.router import build_pages_router
from session_svc.pages.saved_items import build_page_items_router
from session_svc.platform_tools.actions.router import build_platform_actions_router
from session_svc.platform_tools.making.making_router import build_platform_making_router
from session_svc.platform_tools.reading.router import build_platform_read_tools_router
from session_svc.platform_tools.task_access import build_platform_tools_router
from session_svc.questions.router import build_questions_router
from session_svc.search.search_api import build_search_router
from session_svc.spaces.membership.lookups import _ensure_personal_space, _space
from session_svc.spaces.membership.rescoping import _rescope_principal_spaces
from session_svc.spaces.promotion.router import build_promote_router
from session_svc.spaces.room_closing import build_room_closing_router
from session_svc.spaces.router import build_spaces_router
from session_svc.tasks.creation.creating import create_task_in_tx
from session_svc.tasks.creation.task_message import post_task_message_in_tx
from session_svc.tasks.launches.router import build_launches_router
from session_svc.tasks.router import build_tasks_router
from session_svc.tasks.runs_api import build_runs_router
from session_svc.tasks.sandbox_api import build_sandbox_router
from session_svc.tasks.spend import build_spend_router
from session_svc.tasks.supervised import build_supervised_router
from session_svc.teams.bridge.router import build_bridge_router
from session_svc.verification.citations.router import build_citations_router
from session_svc.verification.verification_api import build_verification_router
from session_svc.widgets.making.router import build_widget_making_router
from session_svc.widgets.router import build_widgets_router
from session_svc.widgets.sharing.router import build_widget_shares_router
from session_svc.widgets.team_boards import build_team_boards_router


@asynccontextmanager
async def _lifespan(_app):
    conn_cls = IamConnection if os.environ.get("CONCLAVE_APP_DB_IAM") == "1" else psycopg.Connection
    hub.start_pg_listener(lambda: conn_cls.connect(db.url, autocommit=True))
    alive = {
        "connect_timeout": 5,
        "keepalives_idle": 5,
        "keepalives_interval": 5,
        "keepalives_count": 2,
        "tcp_user_timeout": 10000,
    }
    watch.start(lambda: conn_cls.connect(db.url, autocommit=True, **alive))
    jobs = JobLoop(db)
    jobs.start()
    try:
        yield
    finally:
        jobs.stop()
        watch.stop()
        hub.stop()


app = create_app("session-svc", ready=lambda: db.check(), lifespan=_lifespan)
db = Database()


class _ApprovalContextMiddleware:
    """Pure-ASGI middleware capturing approval headers, scope, and JSON body for server-side promoted-tool verification (H1/H-7/Pass3-#7)."""

    def __init__(self, asgi_app) -> None:
        self.app = asgi_app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            return await self.app(scope, receive, send)
        raw_headers = {k.lower(): v.decode("latin-1") for k, v in (scope.get("headers") or ())}
        approval_id = raw_headers.get(b"x-conclave-approval-id", "").strip()
        call_id = raw_headers.get(b"x-conclave-call-id", "").strip()
        body_dict: dict | None = None
        body_error = ""
        inner_receive = receive
        method = str(scope.get("method") or "").upper()
        path = str(scope.get("path") or "")
        if (
            approval_id
            and method in ("POST", "PUT", "PATCH", "DELETE")
            and (path.startswith("/v1/tasks/") or path == "/v1/bus-events/emit")
        ):
            chunks: list[bytes] = []
            total = 0
            more = True
            while more and total <= 2_000_000:
                msg = await receive()
                if msg.get("type") != "http.request":
                    break
                data = msg.get("body") or b""
                chunks.append(data)
                total += len(data)
                more = bool(msg.get("more_body"))
            full_body = b"".join(chunks)
            if total > 2_000_000 or more:
                body_error = "request body exceeds maximum verifiable size (2 MB)"
            elif full_body.strip():
                try:
                    import json as _json

                    parsed = _json.loads(full_body)
                    if isinstance(parsed, dict):
                        body_dict = parsed
                    else:
                        body_error = "request body must be a JSON object"
                except (ValueError, RecursionError):
                    body_error = "request body could not be parsed as JSON"
            sent_replay = False

            async def _replay_receive():
                nonlocal sent_replay
                if not sent_replay:
                    sent_replay = True
                    return {"type": "http.request", "body": full_body, "more_body": more}
                return await receive()

            inner_receive = _replay_receive

        tok_a = CURRENT_APPROVAL_ID.set(approval_id)
        tok_c = CURRENT_CALL_ID.set(call_id)
        tok_s = CURRENT_REQUEST_SCOPE.set(scope)
        tok_b = CURRENT_REQUEST_BODY.set(body_dict)
        tok_e = CURRENT_REQUEST_BODY_ERROR.set(body_error)
        tok_u = CURRENT_CONSUMED_APPROVALS.set(set())
        try:
            return await self.app(scope, inner_receive, send)
        finally:
            CURRENT_APPROVAL_ID.reset(tok_a)
            CURRENT_CALL_ID.reset(tok_c)
            CURRENT_REQUEST_SCOPE.reset(tok_s)
            CURRENT_REQUEST_BODY.reset(tok_b)
            CURRENT_REQUEST_BODY_ERROR.reset(tok_e)
            CURRENT_CONSUMED_APPROVALS.reset(tok_u)


app.add_middleware(_ApprovalContextMiddleware)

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
app.include_router(build_scheduler_router(db, create_task_in_tx, post_task_message_in_tx))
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
app.include_router(build_launches_router(db, create_task_in_tx))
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
app.include_router(build_pages_router(db))
app.include_router(build_page_items_router(db))
app.include_router(build_widgets_router(db))
app.include_router(build_widget_making_router(db))
app.include_router(build_widget_shares_router(db))
app.include_router(build_team_boards_router(db))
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
        return JSONResponse(
            {"detail": "This room is closed, so nothing in it can be changed."}, status_code=409
        )
    raise exc
