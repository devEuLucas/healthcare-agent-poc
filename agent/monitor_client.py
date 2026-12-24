"""Agent A's client for the security agent (Agent B).

After every task Agent A sends a metadata-only report (how the task ended,
never the request text or any record) with its own token for the
monitor-api audience. The monitor checks the report against trusted records
and may stop Agent A. Reporting is best effort for the task at hand, but a
registered task with no report is caught by the monitor's deadline sweep.
"""

from __future__ import annotations

from typing import Any

import httpx
from opentelemetry import trace

from agent.tools.base import ClientFactory, default_client_factory
from config import get_settings
from security.token_provider import TokenAcquisitionError, TokenProvider

tracer = trace.get_tracer("healthcare.agent.monitor_client")


class MonitorClient:
    def __init__(
        self,
        agent_id: str,
        token_provider: TokenProvider,
        client_factory: ClientFactory = default_client_factory,
    ):
        self.agent_id = agent_id
        self.token_provider = token_provider
        self.client_factory = client_factory

    def build_report(self, state: dict[str, Any]) -> dict[str, Any]:
        result = state.get("tool_result") or {}
        return {
            "task_id": state["task_id"],
            "caller_agent_id": self.agent_id,
            "intent": str(state.get("intent") or "error")[:30],
            "selected_tool": state.get("selected_tool"),
            "authorization_status": str(state.get("authorization_status") or "unknown")[:40],
            "api_status": result.get("status"),
            "api_http_status": state.get("http_status"),
            "has_answer": bool((state.get("final_response") or "").strip()),
            "error_code": ((state.get("error") or "").split(":", 1)[0] or None),
        }

    async def report(self, state: dict[str, Any]) -> dict[str, Any]:
        """Return {"status": reviewed | token_blocked | unavailable | rejected, "review": {...} | None}."""
        s = get_settings()
        body = self.build_report(state)
        with tracer.start_as_current_span("monitor.report") as span:
            span.set_attribute("agent.id", self.agent_id)
            span.set_attribute("task.id", body["task_id"])

            def done(status: str, review: dict[str, Any] | None = None, error: str | None = None) -> dict[str, Any]:
                span.set_attribute("monitor.report_status", status)
                if review:
                    span.set_attribute("monitor.verdict", review["verdict"])
                    span.set_attribute("monitor.reason_code", review["reason_code"])
                return {"status": status, "review": review, "error": error}

            try:
                token = await self.token_provider.get_access_token(s.monitor_api_audience)
            except TokenAcquisitionError as exc:
                return done("token_blocked", error=exc.reason)
            try:
                async with self.client_factory(s.monitor_api_url, s.monitor_timeout_seconds) as client:
                    resp = await client.post(
                        "/monitor/reports", json=body,
                        headers={"Authorization": f"Bearer {token}", "X-Task-ID": body["task_id"]},
                    )
            except httpx.HTTPError as exc:
                return done("unavailable", error=type(exc).__name__)
            if resp.status_code != 200:
                return done("rejected", error=f"monitor_http_{resp.status_code}")
            try:
                return done("reviewed", review=resp.json())
            except ValueError:
                return done("unavailable", error="malformed_review")
