"""Audit trail for governance events.

Writes to the ``audit_events`` table and to the ``healthcare.audit`` logger
as one JSON line. Details are sanitised: anything that looks like a
credential or a medical record is dropped before it is stored or logged.
"""

from __future__ import annotations

import json
import logging
from contextvars import ContextVar
from typing import Any

from database.connection import session_scope
from database.models import AuditEvent

logger = logging.getLogger("healthcare.audit")

# Request ID of the agent request being processed, so events raised deeper in
# the stack (e.g. token issuance) are correlated without passing it around.
_request_id_var: ContextVar[str | None] = ContextVar("request_id", default=None)
# Task ID shared by both agents and every API call made for one task.
_task_id_var: ContextVar[str | None] = ContextVar("task_id", default=None)


def set_request_id(request_id: str | None):
    return _request_id_var.set(request_id)


def reset_request_id(token) -> None:
    _request_id_var.reset(token)


def set_task_id(task_id: str | None):
    return _task_id_var.set(task_id)


def reset_task_id(token) -> None:
    _task_id_var.reset(token)


def current_task_id() -> str | None:
    return _task_id_var.get()

# Keys that must never reach the audit store or logs.
_FORBIDDEN_KEYS = {
    "token",
    "access_token",
    "authorization",
    "bearer",
    "jwt",
    "private_key",
    "secret",
    "password",
    "passcode",
    "records",
    "record",
    "data",
    "tool_result",
    "history",
    "notes",
    "body",
    "signed_decision",
    "client_secret",
    "user_query",
    "prompt",
    "user_assertion",
    "assertion",
}


def sanitize(details: dict[str, Any] | None) -> dict[str, Any]:
    if not details:
        return {}
    clean: dict[str, Any] = {}
    for key, value in details.items():
        if key.lower() in _FORBIDDEN_KEYS:
            clean[key] = "[redacted]"
        elif isinstance(value, dict):
            clean[key] = sanitize(value)
        elif isinstance(value, (str, int, float, bool)) or value is None:
            if isinstance(value, str) and value.lower().startswith("bearer "):
                clean[key] = "[redacted]"
            elif isinstance(value, str) and value.count(".") == 2 and len(value) > 100:
                clean[key] = "[redacted]"  # looks like a JWT
            else:
                clean[key] = value
        elif isinstance(value, (list, tuple)) and all(isinstance(v, (str, int, float, bool)) for v in value):
            clean[key] = list(value)
        else:
            clean[key] = f"[{type(value).__name__}]"
    return clean


def current_trace_id() -> str | None:
    try:
        from opentelemetry import trace

        ctx = trace.get_current_span().get_span_context()
        if ctx and ctx.is_valid:
            return format(ctx.trace_id, "032x")
    except Exception:  # pragma: no cover - otel missing
        pass
    return None


def record_event(
    event_type: str,
    *,
    source: str,
    outcome: str,
    request_id: str | None = None,
    agent_id: str | None = None,
    user_id: str | None = None,
    actor: str | None = None,
    details: dict[str, Any] | None = None,
    task_id: str | None = None,
) -> None:
    """Persist one audit event. Failures are logged, never raised to the caller."""
    clean = sanitize(details)
    trace_id = current_trace_id()
    request_id = request_id or _request_id_var.get()
    task_id = task_id or _task_id_var.get()
    payload = {
        "event_type": event_type,
        "source": source,
        "outcome": outcome,
        "request_id": request_id,
        "task_id": task_id,
        "trace_id": trace_id,
        "agent_id": agent_id,
        "user_id": user_id,
        "actor": actor,
        "details": clean,
    }
    logger.info(json.dumps(payload, default=str))
    try:
        with session_scope() as s:
            s.add(
                AuditEvent(
                    event_type=event_type,
                    source=source,
                    outcome=outcome,
                    request_id=request_id,
                    task_id=task_id,
                    trace_id=trace_id,
                    agent_id=agent_id,
                    user_id=user_id,
                    actor=actor,
                    details=json.dumps(clean, default=str) if clean else None,
                )
            )
    except Exception:  # pragma: no cover - audit must not break the request path
        logger.exception("failed to persist audit event %s", event_type)


def _row(r) -> dict[str, Any]:
    return {
        "id": r.id,
        "timestamp": r.timestamp.isoformat() if r.timestamp else None,
        "event_type": r.event_type,
        "source": r.source,
        "outcome": r.outcome,
        "request_id": r.request_id,
        "task_id": r.task_id,
        "trace_id": r.trace_id,
        "agent_id": r.agent_id,
        "user_id": r.user_id,
        "actor": r.actor,
        "details": r.details,
    }


def recent_events(limit: int = 50) -> list[dict[str, Any]]:
    from sqlalchemy import select

    with session_scope() as s:
        rows = s.scalars(select(AuditEvent).order_by(AuditEvent.id.desc()).limit(limit)).all()
        return [_row(r) for r in rows]


def events_for_task(task_id: str) -> list[dict[str, Any]]:
    """All audit events of one task, oldest first (both agents and every API)."""
    from sqlalchemy import select

    with session_scope() as s:
        rows = s.scalars(
            select(AuditEvent).where(AuditEvent.task_id == task_id).order_by(AuditEvent.id)
        ).all()
        return [_row(r) for r in rows]


# Audit sources written server-side by trusted services. Agents have no
# endpoint to write audit events, so these cannot be forged by an agent.
TRUSTED_SIGNAL_SOURCES = ("security-agent", "doctor-api", "patient-api")


def count_trusted_denials(agent_id: str, since) -> dict[str, int]:
    """Count trusted denial signals for ``agent_id`` after ``since``.

    * governance denials for a missing permission (recorded by Agent B)
    * HTTP 403 / 401 answers from the Doctor and Patient APIs
    """
    from sqlalchemy import func, select

    with session_scope() as s:
        def count(*conditions) -> int:
            return s.scalar(
                select(func.count()).select_from(AuditEvent).where(
                    AuditEvent.agent_id == agent_id, AuditEvent.timestamp > since, *conditions
                )
            ) or 0

        return {
            "governance_denied": count(
                AuditEvent.source == "security-agent",
                AuditEvent.event_type == "governance.decision",
                AuditEvent.outcome == "deny:MISSING_PERMISSION",
            ),
            "api_forbidden": count(
                AuditEvent.source.in_(("doctor-api", "patient-api")),
                AuditEvent.event_type == "api.access",
                AuditEvent.outcome == "forbidden",
            ),
            "api_unauthenticated": count(
                AuditEvent.source.in_(("doctor-api", "patient-api")),
                AuditEvent.event_type == "api.access",
                AuditEvent.outcome.like("unauthenticated:%"),
            ),
        }
