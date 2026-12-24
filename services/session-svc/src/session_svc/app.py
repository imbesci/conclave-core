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

from .approvals_api import _decide_approval_in_tx, build_approvals_router
from .artifacts_api import build_artifacts_router
from .audit import build_audit_router
from .bridge import build_bridge_router
from .citations_api import build_citations_router
from .compliance import build_compliance_router
from .config_api import build_config_router
from .diffs import build_diffs_router
from .helpers import _ensure_personal_space, _rescope_principal_spaces, _space
from .live import hub
from .memory_history_api import build_memory_history_router
from .messages_api import build_messages_router
from .principals_api import build_principals_router
from .realtime_api import build_realtime_router
from .scheduler import build_scheduler_router
from .scim import build_scim_router
from .skills import build_skills_router
from .spaces_api import build_spaces_router
from .tasks_api import _create_task_in_tx, _post_task_message_in_tx, build_tasks_router
from .uploads import build_uploads_router

db = Database()


@asynccontextmanager
async def _lifespan(_app):
    conn_cls = IamConnection if os.environ.get("CONCLAVE_APP_DB_IAM") == "1" else psycopg.Connection
    hub.start_pg_listener(lambda: conn_cls.connect(db.url, autocommit=True))
    try:
        yield
    finally:
        hub.stop()


app = create_app("session-svc", lifespan=_lifespan)

app.include_router(build_principals_router(db))
app.include_router(build_spaces_router(db))
app.include_router(build_citations_router(db))
app.include_router(build_tasks_router(db))
app.include_router(build_messages_router(db))
app.include_router(build_memory_history_router(db))
app.include_router(build_approvals_router(db))
app.include_router(build_compliance_router(db))
app.include_router(build_audit_router(db))
app.include_router(build_scim_router(db, _ensure_personal_space, _rescope_principal_spaces))
app.include_router(build_config_router(db))
app.include_router(build_scheduler_router(db, _create_task_in_tx, _post_task_message_in_tx))
app.include_router(build_bridge_router(db, _decide_approval_in_tx))
app.include_router(build_uploads_router(db, _space))
app.include_router(build_artifacts_router(db, _space))
app.include_router(build_skills_router(db, _space))
app.include_router(build_diffs_router(db, _space))
app.include_router(build_realtime_router(db))
