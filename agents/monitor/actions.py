"""The security agent's only action: stopping the worker agent.

Three rules can fire (sandbox demo policy):

* ``no-results``                   the worker's last N reviewed tasks in a row
                                   delivered no result (N = MONITOR_FAILURE_THRESHOLD).
* ``task-deadline-missed``         a registered task has no report after its
                                   deadline: the worker is not delivering at all.
* ``repeated-unauthorized-access`` at least QUARANTINE_THRESHOLD trusted denial
                                   signals within QUARANTINE_WINDOW_SECONDS.

All three count only what trusted services recorded since the worker's last
status change, never what the worker says about itself. The idempotency key
is derived from the rule, the target and that status change, so a replayed
trigger never repeats the stop. The monitor can only stop an allow-listed
agent. It cannot grant permissions, re-activate agents or change sponsors.

This is a local simulation. It is not Microsoft Conditional Access and not
Entra token revocation.
"""

from __future__ import annotations

import hashlib

from opentelemetry import trace

from agents.governance.identity_client import IdentityClient, IdentityLookupError
from agents.monitor.schemas import MonitorAction
from config import get_settings
from observability.audit_logger import record_event

RULE_NO_RESULTS = "no-results"
RULE_DEADLINE = "task-deadline-missed"
RULE_UNAUTHORIZED = "repeated-unauthorized-access"
SOURCE = "security-agent"
tracer = trace.get_tracer("healthcare.monitor.actions")


def idempotency_key(rule: str, target_agent_id: str, status_changed_at: str | None) -> str:
    raw = f"{rule}|{target_agent_id}|{status_changed_at or 'never'}"
    return "stop-" + hashlib.sha256(raw.encode()).hexdigest()[:32]


def signal_total(signals: dict) -> int:
    return int(signals["governance_denied"]) + int(signals["api_forbidden"]) + int(signals["api_unauthenticated"])


async def stop_if(
    identity: IdentityClient,
    target_agent_id: str,
    *,
    rule: str,
    count: int,
    threshold: int,
    reason: str,
    status_changed_at: str | None,
    task_id: str | None,
) -> MonitorAction | None:
    """Stop ``target_agent_id`` when ``count`` reached ``threshold`` for ``rule``."""
    s = get_settings()
    if target_agent_id not in s.quarantine_target_ids:
        return None
    with tracer.start_as_current_span("monitor.action") as span:
        span.set_attribute("agent.id", s.monitor_agent_id)
        span.set_attribute("monitor.rule", rule)
        span.set_attribute("monitor.target", target_agent_id)

        def result(triggered: bool, outcome: str) -> MonitorAction:
            span.set_attribute("monitor.action_outcome", outcome)
            span.set_attribute("monitor.signal_count", count)
            return MonitorAction(target_agent_id=target_agent_id, rule=rule, triggered=triggered,
                                 outcome=outcome, signal_count=count, threshold=threshold)

        if not s.quarantine_enabled:
            return result(False, "disabled")
        if count < threshold:
            return result(False, "below_threshold")
        key = idempotency_key(rule, target_agent_id, status_changed_at)
        try:
            resp = await identity.quarantine(
                target_agent_id,
                {"rule": rule, "reason": reason, "idempotency_key": key, "task_id": task_id,
                 "status_changed_at": status_changed_at},
                task_id=task_id,
            )
        except IdentityLookupError as exc:
            record_event("monitor.action", source=SOURCE, outcome="failed", task_id=task_id,
                         agent_id=target_agent_id, actor=s.monitor_agent_id,
                         details={"action": "stop", "rule": rule, "error": exc.code})
            return result(True, "failed")
        record_event(
            "monitor.action",
            source=SOURCE,
            outcome=resp["outcome"],
            task_id=task_id,
            agent_id=target_agent_id,
            actor=s.monitor_agent_id,
            details={"action": "stop", "rule": rule, "signal_count": count, "threshold": threshold,
                     "idempotency_key": key},
        )
        return result(True, resp["outcome"])
