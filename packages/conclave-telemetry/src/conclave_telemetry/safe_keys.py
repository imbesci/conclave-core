"""Structured JSON (and optional pretty TTY) logging with automatic W3C trace correlation and secret scrubbing.

Every log record emitted through Python's standard ``logging`` module automatically receives:
- ``ts``: UTC ISO-8601 timestamp with millisecond precision
- ``level``: uppercase log level
- ``service``: active service name
- ``logger``: logger name
- ``trace_id`` / ``span_id`` / ``trace_flags`` / ``xray_trace_id``: live W3C Trace Context from the active span
- bound domain context (``task_id``, ``root_task_id``, ``space_id``, ``session_id``, ``sandbox_id``, ``workflow_id``, etc.)
- structured ``http`` / ``error`` objects when present

Sensitive tokens, keys, credentials, webhook URLs, URL query strings, Postgres failing-row DETAIL lines,
and content-bearing fields are scrubbed automatically before emission.
"""

from __future__ import annotations

import re

SAFE_DOMAIN_KEYS: frozenset[str] = frozenset(
    {
        "service",
        "caller_service",
        "principal_id",
        "task_id",
        "root_task_id",
        "parent_task_id",
        "space_id",
        "epoch",
        "session_id",
        "sandbox_id",
        "workflow_id",
        "launch_id",
        "approval_id",
        "outbox_id",
        "delivery_id",
        "question_id",
        "review_id",
        "artifact_id",
        "run_id",
        "playbook_id",
        "request_id",
        "export_id",
        "jti",
        "tool",
        "role",
        "agent",
        "decision",
        "reason",
        "job",
        "kind",
        "source_id",
        "event_id",
        "bus_event_id",
        "causation_id",
        "batch_seq",
    }
)


SAFE_METRIC_KEYS: frozenset[str] = frozenset(
    {
        "tokens",
        "input_tokens",
        "output_tokens",
        "total_tokens",
        "prompt_tokens",
        "completion_tokens",
        "cache_read_tokens",
        "cache_write_tokens",
        "max_tokens",
        "token_budget",
        "token_count",
        "body_bytes",
        "message_count",
    }
)


_SAFE_METRIC_SUFFIXES = ("_tokens", "_count", "_bytes", "_budget", "_ms")


SENSITIVE_KEY_RE = re.compile(
    r"(authorization|cookie|api_key|apikey|secret|password|passwd|private_key|ciphertext|nonce|"
    r"signing_secret|broker_key|codec_key|access_token|refresh_token|id_token|auth_token|bearer|"
    r"token|prompt|completion|messages|arguments|body)",
    re.IGNORECASE,
)


_DSN_PASSWORD_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.\-]*://[^:\s/@]*:)[^@\s/]+(@)")


_WEBHOOK_PATH_RE = re.compile(r"(/(?:webhookb2|webhooks|IncomingWebhook|hooks))/[^\s\"'?#]+", re.IGNORECASE)


_URL_QUERY_IN_TEXT_RE = re.compile(r"(https?://[^\s\"'<>)}\]?#]+)\?[^\s\"'<>)}\]#]+")


_PG_DETAIL_LINE_RE = re.compile(r"(?im)((?:^|\\n)\s*(?:DETAIL|CONTEXT):\s*)[^\n\\]*")


_PG_KEY_DETAIL_RE = re.compile(r"(?i)(Key\s*)\([^)]*\)=\([^)]*\)")


_PG_FAILING_ROW_RE = re.compile(r"(?i)(Failing row contains\s*)\([^)]*\)")


_PYDANTIC_INPUT_RE = re.compile(r"(input_value=).*?(?=,\s*input_type=|\])", re.DOTALL)


_QUERY_SECRET_RE = re.compile(
    r"((?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|x-api-key|"
    r"sig|signature|password|passwd|secret|token)=)[^&\s\"']+",
    re.IGNORECASE,
)


SECRET_VALUE_RE = re.compile(
    r"(Bearer\s+[A-Za-z0-9._\-]{12,}|"
    r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}|"
    r"(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}|"
    r"sk-or-v1-[A-Za-z0-9]{10,}|"
    r"sk-[A-Za-z0-9_\-]{20,}|"
    r"gh[pousr]_[A-Za-z0-9]{20,}|"
    r"xox[baprs]-[A-Za-z0-9\-]{10,}|"
    r"-----BEGIN [A-Z ]+PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+PRIVATE KEY-----)"
)


_UUID_SEG_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


_PREFIXED_ID_SEG_RE = re.compile(r"^[a-z]{1,6}_[A-Za-z0-9_\-]{6,}$")


_NUMERIC_SEG_RE = re.compile(r"^\d+$")


_HEX_OR_OPAQUE_ID_RE = re.compile(r"^[A-Fa-f0-9]{16,}$|^[A-Za-z0-9_\-]{24,}$")
