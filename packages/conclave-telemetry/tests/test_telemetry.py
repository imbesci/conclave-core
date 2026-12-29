"""Unit tests for conclave-telemetry: W3C propagation, X-Ray IDs, OTLP export, sanitization, and structured logs."""

from __future__ import annotations

import asyncio
import http.server
import json
import logging
import threading
import time

import httpx
import pytest
from conclave_telemetry import (
    ConclaveJsonFormatter,
    ConclaveTracerProvider,
    XRayCompatibleIdGenerator,
    current_trace_headers,
    current_trace_id,
    domain_context,
    extract_env_trace_context,
    extract_trace_context,
    inject_env_trace_context,
    inject_trace_headers,
    instrument_asgi_app,
    is_valid_traceparent,
    sanitize_url,
    scrub_text,
    scrub_value,
    setup_telemetry,
    start_span,
    trace_id_from_traceparent,
)
from fastapi import FastAPI, WebSocket
from fastapi.testclient import TestClient
from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import SpanKind, StatusCode


def test_xray_compatible_w3c_id_generator():
    gen = XRayCompatibleIdGenerator()
    now = int(time.time())
    tid = gen.generate_trace_id()
    sid = gen.generate_span_id()
    assert tid > 0
    assert sid > 0
    hex_tid = f"{tid:032x}"
    assert len(hex_tid) == 32
    epoch = int(hex_tid[:8], 16)
    assert abs(epoch - now) <= 5


def test_amzn_trace_id_fallback_and_w3c_precedence_drops_tracestate_and_baggage():
    setup_telemetry("test-svc", instrument_httpx=False, instrument_psycopg=False, instrument_botocore=False)
    amzn = "Root=1-6770a1b2-abcdef0123456789abcdef01;Parent=1122334455667788;Sampled=1"
    ctx = extract_trace_context({"X-Amzn-Trace-Id": amzn, "tracestate": "evil=$(id)", "baggage": "k=v"})
    sc = trace.get_current_span(ctx).get_span_context()
    assert f"{sc.trace_id:032x}" == "6770a1b2abcdef0123456789abcdef01"
    assert f"{sc.span_id:016x}" == "1122334455667788"
    assert not sc.trace_state

    # Explicit W3C traceparent always wins over X-Amzn-Trace-Id.
    w3c_tid = "6952be24aabbccddeeff001122334455"
    w3c_tp = f"00-{w3c_tid}-0102030405060708-01"
    ctx2 = extract_trace_context({"traceparent": w3c_tp, "X-Amzn-Trace-Id": amzn, "tracestate": "x=y"})
    sc2 = trace.get_current_span(ctx2).get_span_context()
    assert f"{sc2.trace_id:032x}" == w3c_tid
    assert not sc2.trace_state
    assert is_valid_traceparent(w3c_tp)
    assert trace_id_from_traceparent(w3c_tp) == w3c_tid


def test_middleware_propagation_500_headers_404_cardinality_and_json_logs(caplog):
    provider = setup_telemetry(
        "test-svc", instrument_httpx=False, instrument_psycopg=False, instrument_botocore=False
    )
    exporter = InMemorySpanExporter()
    provider.add_span_processor(SimpleSpanProcessor(exporter))

    app = FastAPI(telemetry={"tracing": False, "operation_spans": False, "logs": False, "metrics": False})
    instrument_asgi_app(app, service_name="test-core")

    log = logging.getLogger("conclave.test")

    @app.get("/v1/items/{item_id}")
    def get_item(item_id: str):
        with domain_context(task_id="t_123", space_id="sp_abc"):
            log.info(
                "fetched item %s with Bearer supersecretTOKEN123456",
                item_id,
                extra={"input_tokens": 420, "output_tokens": 99, "api_key": "raw-secret"},
            )
            return {"trace_id": current_trace_id(), "headers": inject_trace_headers({"X-Custom": "1"})}

    @app.get("/v1/boom/{item_id}")
    def boom(item_id: str):
        raise RuntimeError(f"failed {item_id} with Bearer abcdefghijklmnop12345")

    @app.websocket("/v1/spaces/{space_id}/live")
    async def ws_live(ws: WebSocket, space_id: str):
        await ws.accept()
        # Inside the long-lived WS handler, connect-time trace must be detached (M5).
        await ws.send_json({"trace_id": current_trace_id()})
        await ws.close()

    incoming_tid = "6952be240102030405060708090a0b0c"
    incoming_tp = f"00-{incoming_tid}-1111222233334444-01"

    client = TestClient(app, raise_server_exceptions=False)
    with caplog.at_level(logging.INFO):
        res = client.get(
            "/v1/items/42",
            headers={"traceparent": incoming_tp, "tracestate": "drop=me", "X-Conclave-Service": "edge"},
        )
        res_500 = client.get("/v1/boom/99", headers={"traceparent": incoming_tp})
        res_404 = client.get("/wp-admin/x/123456", headers={"traceparent": incoming_tp})
        with client.websocket_connect("/v1/spaces/sp_abcdef123456/live", headers={"traceparent": incoming_tp}) as ws:
            ws_msg = ws.receive_json()

    # 200 OK propagation & headers
    assert res.status_code == 200
    assert res.headers["x-trace-id"] == incoming_tid
    assert res.headers["traceparent"].startswith(f"00-{incoming_tid}-")
    body = res.json()
    assert body["trace_id"] == incoming_tid
    assert body["headers"]["traceparent"].startswith(f"00-{incoming_tid}-")
    assert "tracestate" not in body["headers"]

    # M1: Unhandled 500 still carries X-Trace-Id and traceparent
    assert res_500.status_code == 500
    assert res_500.headers["x-trace-id"] == incoming_tid
    assert res_500.headers["traceparent"].startswith(f"00-{incoming_tid}-")

    # M5: Long-lived WS loop runs detached from connect trace
    assert ws_msg["trace_id"] is None

    spans = exporter.get_finished_spans()
    matching = [s for s in spans if f"{s.context.trace_id:032x}" == incoming_tid]
    by_name = {s.name: s for s in matching}

    assert "GET /v1/items/{item_id}" in by_name
    ok_span = by_name["GET /v1/items/{item_id}"]
    assert ok_span.attributes["http.route"] == "/v1/items/{item_id}"
    assert ok_span.attributes["conclave.service"] == "test-core"
    assert ok_span.attributes["conclave.caller_service"] == "edge"
    assert ok_span.attributes["conclave.task_id"] == "t_123"
    assert ok_span.attributes["conclave.space_id"] == "sp_abc"

    # M2 & N-H1: Exception recorded ONCE with type-only status (ZERO raw exception message or stacktrace on spans!)
    assert "GET /v1/boom/{item_id}" in by_name
    err_span = by_name["GET /v1/boom/{item_id}"]
    assert err_span.status.status_code == StatusCode.ERROR
    assert err_span.status.description == "RuntimeError"
    assert "abcdefghijklmnop12345" not in (err_span.status.description or "")
    exc_events = [e for e in err_span.events if e.name == "exception"]
    assert len(exc_events) == 1
    assert exc_events[0].attributes.get("exception.type") == "RuntimeError"
    assert "exception.message" not in (exc_events[0].attributes or {})
    assert "exception.stacktrace" not in (exc_events[0].attributes or {})

    # M3 & N-M4: Unrouted 404 uses <unrouted> and WS uses fixed WS <connect>
    assert res_404.status_code == 404
    assert "GET <unrouted>" in by_name
    assert all("/wp-admin/" not in s.name for s in matching)
    assert "WS <connect>" in by_name

    # Verify JSON formatter output embeds trace_id, xray_trace_id, preserves token counts, and scrubs secrets.
    formatter = ConclaveJsonFormatter("test-core")
    formatted = [json.loads(formatter.format(r)) for r in caplog.records if r.name == "conclave.test"]
    assert len(formatted) == 1
    rec = formatted[0]
    assert rec["trace_id"] == incoming_tid
    assert rec["xray_trace_id"] == f"1-{incoming_tid[:8]}-{incoming_tid[8:]}"
    assert len(rec["span_id"]) == 16
    assert rec["input_tokens"] == 420
    assert rec["output_tokens"] == 99
    assert rec["api_key"] == "[REDACTED]"
    assert "[REDACTED]" in rec["msg"]
    assert "supersecretTOKEN123456" not in rec["msg"]


def test_start_span_domain_kind_exports_via_real_otlp_and_rejects_bad_span_kind():
    """Regression test for H1: domain `kind="room"` must NEVER poison OTLP protobuf encoding."""
    received: list[tuple[str, bytes]] = []

    class _CollectorHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            received.append((self.path, self.rfile.read(length)))
            self.send_response(200)
            self.send_header("Content-Type", "application/x-protobuf")
            self.end_headers()
            self.wfile.write(b"")

        def log_message(self, format: str, *args: object) -> None:
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), _CollectorHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    local_provider = ConclaveTracerProvider(id_generator=XRayCompatibleIdGenerator())
    try:
        otlp = OTLPSpanExporter(endpoint=f"http://127.0.0.1:{port}/v1/traces", timeout=2)
        local_provider.add_span_processor(SimpleSpanProcessor(otlp))
        tracer = local_provider.get_tracer("conclave.test.otlp")

        # Verify start_span routes domain `kind="room"` to domain fields (not SpanKind) and encodes cleanly.
        with tracer.start_as_current_span("outer"), start_span(
            "notification.send.webhook", kind="room", delivery_id="dlv_1"
        ):
            pass
        # Also test direct export via local_provider using start_span with mocked global tracer
        orig_get_tracer = trace.get_tracer
        trace.get_tracer = local_provider.get_tracer  # type: ignore[assignment]
        try:
            with start_span("notification.send.webhook", kind="room", delivery_id="dlv_1"):
                pass
            with start_span("client.op", span_kind=SpanKind.CLIENT, kind="app"):
                pass
            with pytest.raises(TypeError), start_span("bad.kind", span_kind="room"):  # type: ignore[arg-type]
                pass
        finally:
            trace.get_tracer = orig_get_tracer

        local_provider.force_flush(2000)
        assert len(received) >= 3
        assert all(path == "/v1/traces" and len(body) > 0 for path, body in received)
    finally:
        local_provider.shutdown()
        srv.shutdown()
        srv.server_close()


def test_cancelled_error_not_marked_as_span_error_and_scrubber_patterns():
    provider = setup_telemetry(
        "test-cancel", instrument_httpx=False, instrument_psycopg=False, instrument_botocore=False
    )
    exporter = InMemorySpanExporter()
    provider.add_span_processor(SimpleSpanProcessor(exporter))

    async def _run() -> None:
        with pytest.raises(asyncio.CancelledError), start_span("cancel.op"):
            raise asyncio.CancelledError()

    asyncio.run(_run())
    cancel_spans = [s for s in exporter.get_finished_spans() if s.name == "cancel.op"]
    assert cancel_spans
    assert cancel_spans[-1].status.status_code != StatusCode.ERROR

    # Scrubber coverage: AWS key, DSN password (incl. empty-user redis://:pw@), URL queries, PG DETAIL, token metrics
    assert "[REDACTED]" in scrub_text("aws=AKIAIOSFODNN7EXAMPLE")
    assert "AKIAIOSFODNN7EXAMPLE" not in scrub_text("aws=AKIAIOSFODNN7EXAMPLE")
    assert "postgresql://appuser:[REDACTED]@db.internal:5432/conclave" == scrub_text(
        "postgresql://appuser:s3cr3t!@db.internal:5432/conclave"
    )
    assert "redis://:[REDACTED]@cache.internal:6379/0" == scrub_text("redis://:myredispass@cache.internal:6379/0")
    scrubbed_url_err = scrub_text(
        "HTTPStatusError: Client error '403' for url 'https://crm.internal/search?viewer=alice@bank.example&q=PROJECT-FALCON'"
    )
    assert "PROJECT-FALCON" not in scrubbed_url_err
    assert "alice@bank.example" not in scrubbed_url_err
    scrubbed_pg = scrub_text(
        "CheckViolation: violates check\nDETAIL: Failing row contains (m2, PROMPT: acquire Falcon Corp at $42/share)"
    )
    assert "Falcon Corp" not in scrubbed_pg
    assert "PROMPT" not in scrubbed_pg
    sanitized = sanitize_url(
        "https://outlook.office.com/webhookb2/SECRET-TENANT/IncomingWebhook/SECRETKEY123?viewer=alice@example.com&q=confidential"
    )
    assert "SECRET-TENANT" not in sanitized
    assert "SECRETKEY123" not in sanitized
    assert "alice@example.com" not in sanitized
    assert "confidential" not in sanitized
    assert scrub_value(1234, "input_tokens") == 1234
    assert scrub_value(56, "token_budget") == 56
    assert scrub_value("secret-val", "access_token") == "[REDACTED]"


def test_n_h1_n_m4_n_m5_n_l4_exception_content_cancelled_http_and_normalization(caplog):
    from conclave_telemetry import ObservabilityMiddleware, normalize_path

    provider = setup_telemetry(
        "test-hardening", instrument_httpx=False, instrument_psycopg=False, instrument_botocore=False
    )
    exporter = InMemorySpanExporter()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    exporter.clear()

    # N-M4: generic prefix IDs & collection-segment normalization
    assert normalize_path("/v1/spaces/zz-arbitrary-room-99/messages") == "/v1/spaces/:id/messages"
    assert normalize_path("/v1/items/ps_0123456789abcdef0123") == "/v1/items/:id"
    assert normalize_path("/v1/items/wc_0123456789abcdef0123") == "/v1/items/:id"
    assert normalize_path("/v1/items/fs_0123456789abcdef0123") == "/v1/items/:id"

    # N-H1 + N-L4: httpx HTTPStatusError inside start_span exports NO query string in span or logs, keeps gen_ai.tool.name
    req = httpx.Request("GET", "https://crm.internal/api/notes?viewer=p:alice@bank.example&q=PROJECT-FALCON-merger")
    resp = httpx.Response(403, request=req)
    with pytest.raises(httpx.HTTPStatusError), start_span(
        "crm.search", attributes={"gen_ai.tool.name": "crm.search", "gen_ai.prompt": "SECRET PROMPT", "http.target": "/api/notes?q=SECRET"}
    ):
        resp.raise_for_status()

    crm_spans = [s for s in exporter.get_finished_spans() if s.name == "crm.search"]
    assert crm_spans
    sp = crm_spans[-1]
    assert sp.status.status_code == StatusCode.ERROR
    assert sp.status.description == "HTTPStatusError"
    assert "PROJECT-FALCON" not in json.dumps(dict(sp.attributes or {}))
    assert "SECRET" not in json.dumps(dict(sp.attributes or {}))
    assert sp.attributes.get("gen_ai.tool.name") == "crm.search"
    assert "gen_ai.prompt" not in (sp.attributes or {})
    assert sp.attributes.get("http.target") == "/api/notes"
    assert all("exception.message" not in (e.attributes or {}) for e in sp.events)

    # N-M5: Cancelled HTTP request must NOT record 500 or ERROR span/log
    async def _cancel_app(scope, receive, send):
        raise asyncio.CancelledError()

    mw = ObservabilityMiddleware(_cancel_app, service_name="test-cancel-http")
    exporter.clear()
    caplog.clear()

    async def _invoke():
        with pytest.raises(asyncio.CancelledError):
            await mw({"type": "http", "method": "GET", "path": "/v1/slow", "headers": []}, lambda: None, lambda m: None)

    with caplog.at_level(logging.INFO):
        asyncio.run(_invoke())

    cancel_spans = [s for s in exporter.get_finished_spans() if s.name == "GET <unrouted>"]
    assert cancel_spans
    csp = cancel_spans[-1]
    assert csp.status.status_code != StatusCode.ERROR
    assert csp.attributes.get("conclave.cancelled") is True
    assert "http.response.status_code" not in (csp.attributes or {})
    http_recs = [r for r in caplog.records if r.name == "conclave.http"]
    assert http_recs and http_recs[-1].levelname == "INFO"
    assert getattr(http_recs[-1], "event", None) == "http.request.cancelled"

    # Verify P3-L3/L4/L5/L7: escaped DETAIL/Key, hand-built httpx.HTTPError without .request, pydantic ValidationError, static routes
    from conclave_telemetry import safe_error_summary
    from pydantic import BaseModel, ValidationError

    assert "alice@example.com" not in scrub_text(
        r"UniqueViolation('duplicate\nDETAIL:  Key (email)=(alice@example.com) already exists.')"
    )
    hand_built = httpx.ReadTimeout("timed out on https://vendor.example/x?q=SECRET")
    summary_ht = safe_error_summary(hand_built)
    assert "SECRET" not in summary_ht

    class _Model(BaseModel):
        secret_field: int

    try:
        _Model(secret_field="TOP-SECRET-DEAL-TEXT")  # type: ignore[arg-type]
    except ValidationError as ve:
        ve_summary = safe_error_summary(ve)
        assert "TOP-SECRET-DEAL-TEXT" not in ve_summary
        assert "secret_field" in ve_summary

    assert normalize_path("/v1/tasks/at-work") == "/v1/tasks/at-work"
    assert normalize_path("/v1/tasks/lost") == "/v1/tasks/lost"
    assert normalize_path("/v1/spaces/check-invite") == "/v1/spaces/check-invite"
    assert normalize_path("/v1/diagrams/templates") == "/v1/diagrams/templates"


def test_httpx_withholds_traceparent_on_external_hosts_only():
    """Verify P3-L2: internal hosts receive traceparent; external vendor hosts do NOT."""
    from conclave_telemetry.tracing import _is_internal_url

    assert _is_internal_url("http://127.0.0.1:8101/v1/tasks")
    assert _is_internal_url("http://session-svc.core.svc.cluster.local/v1/tasks")
    assert _is_internal_url("http://crm-mock:8290/api/notes")
    assert not _is_internal_url("https://crm.vendor-example.com/api/notes")
    assert not _is_internal_url("https://outlook.office.com/webhookb2/abc/def")

    seen_headers: list[dict[str, str]] = []

    class _CaptureHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen_headers.append({k.lower(): v for k, v in self.headers.items()})
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, format: str, *args: object) -> None:
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), _CaptureHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        setup_telemetry("test-p3l2", instrument_httpx=True, instrument_psycopg=False, instrument_botocore=False)
        with httpx.Client() as client, start_span("parent.p3l2"):
            # Internal call (127.0.0.1) MUST receive traceparent
            client.get(f"http://127.0.0.1:{port}/internal")
            # Simulate external host via Host header? Better: temporarily patch _is_internal_url to False
            import conclave_telemetry.tracing as tr_mod

            orig_fn = tr_mod._is_internal_url
            tr_mod._is_internal_url = lambda _u: False
            try:
                client.get(f"http://127.0.0.1:{port}/external")
            finally:
                tr_mod._is_internal_url = orig_fn
        assert len(seen_headers) == 2
        assert "traceparent" in seen_headers[0], "internal host should receive traceparent"
        assert "traceparent" not in seen_headers[1], "external host must NOT receive traceparent"
    finally:
        srv.shutdown()
        srv.server_close()


def test_httpx_instrumentation_sanitizes_urls_and_drops_query():
    class _OkHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

        def log_message(self, format: str, *args: object) -> None:
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), _OkHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        provider = setup_telemetry(
            "test-httpx", instrument_httpx=True, instrument_psycopg=False, instrument_botocore=False
        )
        exporter = InMemorySpanExporter()
        provider.add_span_processor(SimpleSpanProcessor(exporter))

        with httpx.Client() as client, start_span("parent.httpx"):
            r = client.get(
                f"http://127.0.0.1:{port}/webhookb2/SECRET-TENANT/IncomingWebhook/SECRETKEY123?viewer=alice@example.com&q=confidential+deal"
            )
            assert r.status_code == 200

        spans = [s for s in exporter.get_finished_spans() if s.kind == SpanKind.CLIENT]
        assert spans
        client_span = spans[-1]
        attrs_str = json.dumps(dict(client_span.attributes or {}))
        assert "SECRET-TENANT" not in attrs_str
        assert "SECRETKEY123" not in attrs_str
        assert "alice@example.com" not in attrs_str
        assert "confidential" not in attrs_str
        assert "url.query" not in (client_span.attributes or {})
        assert client_span.name == "GET /webhookb2/[REDACTED]"
    finally:
        srv.shutdown()
        srv.server_close()


def test_subprocess_env_propagation_and_start_span():
    setup_telemetry("test-svc", instrument_httpx=False, instrument_psycopg=False, instrument_botocore=False)
    with start_span("parent.op", task_id="t_env_1"):
        tid = current_trace_id()
        assert tid is not None
        env = inject_env_trace_context({"PATH": "/usr/bin"})
        assert env["TRACEPARENT"].startswith(f"00-{tid}-")
        assert "TRACESTATE" not in env
        extracted = extract_env_trace_context(env)
        sc = trace.get_current_span(extracted).get_span_context()
        assert f"{sc.trace_id:032x}" == tid
        assert current_trace_headers()["traceparent"].startswith(f"00-{tid}-")
