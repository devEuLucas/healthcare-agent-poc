"""Shared building blocks for the protected APIs: auth dependency, audit
middleware and app factory."""

from __future__ import annotations

import time
from typing import Callable

from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse
from opentelemetry import trace

from observability.audit_logger import record_event, reset_task_id, set_task_id
from observability.tracing import instrument_fastapi, setup_tracing
from security.token_validator import (
    AuthenticationError,
    AuthorizationError,
    TokenValidator,
    ValidatedToken,
    extract_bearer,
    require_permission,
)


tracer = trace.get_tracer("healthcare.services")


def create_service_app(*, title: str, service_name: str, source: str) -> FastAPI:
    setup_tracing(service_name)
    app = FastAPI(title=title, version="0.1.0")
    app.state.source = source

    @app.exception_handler(AuthenticationError)
    async def _authn(request: Request, exc: AuthenticationError):
        request.state.auth_result = f"unauthenticated:{exc.code}"
        return JSONResponse(
            status_code=401,
            content={"error": "unauthorized", "code": exc.code, "message": exc.message},
            headers={"WWW-Authenticate": f'Bearer error="invalid_token", error_description="{exc.code}"'},
        )

    @app.exception_handler(AuthorizationError)
    async def _authz(request: Request, exc: AuthorizationError):
        request.state.auth_result = "forbidden"
        return JSONResponse(
            status_code=403,
            content={
                "error": "forbidden",
                "code": exc.code,
                "message": exc.message,
                "required_permission": exc.required,
            },
        )

    @app.middleware("http")
    async def _audit_access(request: Request, call_next):
        if not request.url.path.startswith(("/api/", "/governance/", "/identity/", "/monitor/")):
            return await call_next(request)
        task_ctx = set_task_id(request.headers.get("x-task-id"))
        try:
            return await _handle(request, call_next)
        finally:
            reset_task_id(task_ctx)

    async def _handle(request: Request, call_next):
        start = time.perf_counter()
        request.state.auth_result = None
        request.state.agent_id = None
        request.state.user_id = None  # set from a delegated token, never from a header
        response = await call_next(request)
        latency_ms = round((time.perf_counter() - start) * 1000, 1)
        route = request.scope.get("route")
        endpoint = getattr(route, "path", request.url.path)
        auth_result = request.state.auth_result or ("granted" if response.status_code < 400 else "n/a")
        span = trace.get_current_span()
        span.set_attribute("auth.result", auth_result)
        if request.state.agent_id:
            span.set_attribute("agent.id", request.state.agent_id)
        # A user named in the token is proven; the header is only a label.
        user_id = request.state.user_id or request.headers.get("x-user-id")
        if user_id:
            span.set_attribute("user.id", user_id[:60])
        span.set_attribute("auth.delegated", bool(request.state.user_id))
        # The security agent's idle poll is not audited when it simply succeeds;
        # a refused poll (401 / 403) still is. The route decides, not the caller.
        if getattr(route, "path", "").endswith("/watch") and response.status_code == 200:
            return response
        record_event(
            "api.access",
            source=source,
            outcome=auth_result,
            request_id=request.headers.get("x-request-id"),
            agent_id=request.state.agent_id,
            user_id=user_id,
            details={
                "token_use": "delegated" if request.state.user_id else "app_only",
                "method": request.method,
                "endpoint": endpoint,
                "status_code": response.status_code,
                "latency_ms": latency_ms,
            },
        )
        return response

    @app.get("/health", include_in_schema=False)
    async def health():
        return {"status": "ok", "service": service_name}

    instrument_fastapi(app)
    return app


def build_auth_dependency(
    audience_getter: Callable[[], str],
    permission: str,
    allowed_callers: Callable[[], set[str]] | None = None,
):
    """FastAPI dependency: validate the bearer token for this API, the caller
    (when the service serves only named agents), then the permission."""

    def dependency(request: Request) -> ValidatedToken:
        with tracer.start_as_current_span("api.authorize") as span:
            span.set_attribute("auth.required_permission", permission)
            validator = TokenValidator(
                audience_getter(), allowed_callers=allowed_callers() if allowed_callers else None
            )
            try:
                token = validator.validate(extract_bearer(request.headers.get("authorization")))
            except AuthenticationError as exc:
                span.set_attribute("auth.result", f"unauthenticated:{exc.code}")
                raise
            except AuthorizationError as exc:
                span.set_attribute("auth.result", exc.code)
                raise
            request.state.agent_id = token.agent_id
            request.state.user_id = token.user_id
            span.set_attribute("agent.id", token.agent_id)
            trace.get_current_span().set_attribute("agent.id", token.agent_id)
            try:
                require_permission(token, permission)
            except AuthorizationError:
                span.set_attribute("auth.result", "forbidden")
                raise
            span.set_attribute("auth.result", "granted")
        request.state.auth_result = "granted"
        return token

    return Depends(dependency)
