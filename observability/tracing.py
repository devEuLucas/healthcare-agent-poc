"""OpenTelemetry setup shared by the agent, the APIs and the frontend.

Traces go to Jaeger over OTLP/HTTP (Jaeger v2 accepts OTLP on :4318).
W3C trace context is propagated across HTTP calls by the httpx client
instrumentation and picked up by the FastAPI server instrumentation, so
one user request appears as one trace spanning agent -> API.

Never put tokens or medical record contents into span attributes. Neither
instrumentation records request headers or bodies by default; keep it that
way.
"""

from __future__ import annotations

import logging
import threading

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor

from config import get_settings

_lock = threading.Lock()
_configured = False
_httpx_instrumented = False
log = logging.getLogger(__name__)


def setup_tracing(service_name: str) -> None:
    """Configure the global tracer provider once per process (idempotent)."""
    global _configured
    with _lock:
        if _configured:
            return
        settings = get_settings()
        provider = TracerProvider(
            resource=Resource.create(
                {
                    "service.name": service_name,
                    "service.namespace": "healthcare-agent-poc",
                    "deployment.environment": "local",
                }
            )
        )
        if settings.otel_enabled:
            from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

            endpoint = settings.otel_exporter_otlp_endpoint.rstrip("/") + "/v1/traces"
            provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=endpoint, timeout=5)))
            log.info("tracing: exporting %s spans to %s", service_name, endpoint)
        trace.set_tracer_provider(provider)
        _configured = True


def instrument_httpx() -> None:
    """Inject trace context into every outgoing httpx request."""
    global _httpx_instrumented
    with _lock:
        if _httpx_instrumented:
            return
        from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor

        HTTPXClientInstrumentor().instrument()
        _httpx_instrumented = True


def instrument_fastapi(app) -> None:
    from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor

    # /watch is the security agent's idle poll; tracing it would bury the task traces.
    FastAPIInstrumentor.instrument_app(app, excluded_urls="health,/watch")


def get_tracer(name: str):
    return trace.get_tracer(name)


def trace_id_of(span) -> str | None:
    ctx = span.get_span_context()
    return format(ctx.trace_id, "032x") if ctx and ctx.is_valid else None


def flush() -> None:
    provider = trace.get_tracer_provider()
    if hasattr(provider, "force_flush"):
        provider.force_flush(timeout_millis=5000)
