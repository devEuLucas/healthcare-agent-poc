"""HTTP execution shared by the doctor and patient tools.

A tool never invents data: anything other than a 2xx response becomes a
ToolResult with a status and error code, which the response formatter turns
into an honest message.
"""

from __future__ import annotations

import ssl
import time
from typing import Any, Callable

import httpx
from opentelemetry import trace

from agent.tools.schemas import ToolResult
from observability.audit_logger import current_task_id

tracer = trace.get_tracer("healthcare.agent.tools")

# Factory returning an AsyncClient for a service base URL. Tests inject one
# backed by httpx.ASGITransport so the real FastAPI apps run in-process.
ClientFactory = Callable[[str, float], httpx.AsyncClient]


_ssl_context: ssl.SSLContext | None = None


def _shared_ssl_context() -> ssl.SSLContext:
    # Building an SSL context (loading the CA bundle) costs ~2 s on a slow VM;
    # httpx does it for every new client unless one is passed in.
    global _ssl_context
    if _ssl_context is None:
        _ssl_context = ssl.create_default_context()
    return _ssl_context


def default_client_factory(base_url: str, timeout: float) -> httpx.AsyncClient:
    return httpx.AsyncClient(base_url=base_url, timeout=timeout, verify=_shared_ssl_context())


async def call_api(
    *,
    tool: str,
    base_url: str,
    path: str,
    params: dict[str, Any],
    token: str,
    timeout: float,
    request_id: str,
    user_id: str,
    client_factory: ClientFactory = default_client_factory,
) -> ToolResult:
    start = time.perf_counter()
    with tracer.start_as_current_span("tool.http_call") as span:
        span.set_attribute("tool.name", tool)
        span.set_attribute("http.endpoint", path)
        headers = {
            "Authorization": f"Bearer {token}",
            "X-Request-ID": request_id,
            "X-User-ID": user_id,
        }
        if current_task_id():
            headers["X-Task-ID"] = current_task_id()

        def done(**kwargs) -> ToolResult:
            latency = round((time.perf_counter() - start) * 1000, 1)
            result = ToolResult(tool=tool, endpoint=path, latency_ms=latency, **kwargs)
            span.set_attribute("tool.status", result.status)
            if result.http_status is not None:
                span.set_attribute("http.status_code", result.http_status)
            if result.status != "success":
                span.set_attribute("error.code", result.error_code or result.status)
            return result

        try:
            async with client_factory(base_url, timeout) as client:
                resp = await client.get(path, params=params, headers=headers)
        except httpx.TimeoutException:
            return done(status="timeout", error_code="timeout",
                        error_message=f"The service did not respond within {timeout:g} seconds.")
        except httpx.TransportError as exc:
            return done(status="unavailable", error_code="connection_error",
                        error_message=f"The service could not be reached ({type(exc).__name__}).")

        body: Any
        try:
            body = resp.json()
        except ValueError:
            body = None
        code = body.get("code") if isinstance(body, dict) else None
        message = None
        if isinstance(body, dict):
            message = body.get("message") or body.get("detail")
            if isinstance(message, list):  # FastAPI validation errors
                message = "; ".join(str(m.get("msg", m)) for m in message)

        if resp.status_code == 200:
            return done(status="success", http_status=200, data=body)
        if resp.status_code == 401:
            return done(status="unauthorized", http_status=401, error_code=code or "unauthorized",
                        error_message=message)
        if resp.status_code == 403:
            return done(status="forbidden", http_status=403, error_code=code or "forbidden",
                        error_message=message)
        if resp.status_code == 404:
            return done(status="not_found", http_status=404, error_code="not_found",
                        error_message=message)
        if resp.status_code == 422:
            return done(status="invalid_arguments", http_status=422, error_code="validation_error",
                        error_message=message)
        return done(status="error", http_status=resp.status_code, error_code=code or "http_error",
                    error_message=message or f"HTTP {resp.status_code}")
