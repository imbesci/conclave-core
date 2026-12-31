from __future__ import annotations

import contextvars
from typing import Any

CURRENT_APPROVAL_ID: contextvars.ContextVar[str] = contextvars.ContextVar("conclave_approval_id", default="")


CURRENT_CALL_ID: contextvars.ContextVar[str] = contextvars.ContextVar("conclave_call_id", default="")


CURRENT_REQUEST_SCOPE: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "conclave_req_scope", default=None
)


CURRENT_REQUEST_BODY: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "conclave_req_body", default=None
)


CURRENT_REQUEST_BODY_ERROR: contextvars.ContextVar[str] = contextvars.ContextVar(
    "conclave_req_body_error", default=""
)


CURRENT_CONSUMED_APPROVALS: contextvars.ContextVar[set[str] | None] = contextvars.ContextVar(
    "conclave_consumed_approvals", default=None
)
