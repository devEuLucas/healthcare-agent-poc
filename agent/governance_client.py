"""Agent A's client for the security agent (Agent B).

Sends a typed, metadata-only check request with Agent A's own token for the
governance-api audience, then validates the answer before acting on it:

* response schema (pydantic),
* signature of the decision with Agent B's key, issuer = Agent B,
  audience = Agent A,
* the signed body matches the plain body, the task and request IDs match,
  and the decision has not expired.

Anything else fails closed: no decision means no tool call. Retries happen
only for transient failures (timeout, connection error, HTTP 5xx), with the
same request ID so Agent B answers idempotently. A per-task exchange
counter stops agent-to-agent loops.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import httpx
from opentelemetry import trace
from pydantic import ValidationError

from agent.tools.base import ClientFactory, default_client_factory
from agents.governance.schemas import GovernanceCheckResponse, GovernanceDecision
from agents.governance.signing import DecisionVerificationError, verify_decision
from config import get_settings
from security.permissions import TOOL_POLICIES
from security.token_provider import TokenAcquisitionError, TokenProvider

tracer = trace.get_tracer("healthcare.agent.governance_client")


@dataclass
class GovernanceOutcome:
    # allow | deny | token_blocked | unavailable | rejected | invalid_response
    status: str
    decision: dict[str, Any] | None = None
    action: dict[str, Any] | None = None
    error: str | None = None
    http_status: int | None = None
    attempts: int = 0
    latency_ms: float = 0.0
    request: dict[str, Any] = field(default_factory=dict)


class GovernanceClient:
    def __init__(
        self,
        agent_id: str,
        token_provider: TokenProvider,
        client_factory: ClientFactory = default_client_factory,
    ):
        self.agent_id = agent_id
        self.token_provider = token_provider
        self.client_factory = client_factory
        self._exchanges: dict[str, int] = defaultdict(int)

    # ------------------------------------------------------------------ helpers
    def forget(self, task_id: str) -> None:
        """Release the per-task exchange counter once the task is finished."""
        self._exchanges.pop(task_id, None)

    def _take_exchange(self, task_id: str) -> bool:
        self._exchanges[task_id] += 1
        return self._exchanges[task_id] <= get_settings().max_agent_exchanges

    def build_request(self, *, task_id: str, request_id: str, tool: str, request_type: str) -> dict[str, Any]:
        policy = TOOL_POLICIES.get(tool)
        return {
            "task_id": task_id,
            "request_id": request_id,
            "caller_agent_id": self.agent_id,
            "requested_tool": tool,
            "resource": policy.resource if policy else "unknown",
            "operation": policy.operation if policy else "unknown",
            "required_permission": policy.permission if policy else None,
            "request_type": request_type,
            "issued_at": datetime.now(timezone.utc).isoformat(),
        }

    def validate_response(self, body: Any, sent: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any] | None]:
        """Return (decision, None) or raise ValueError with a short code."""
        s = get_settings()
        try:
            parsed = GovernanceCheckResponse.model_validate(body)
        except ValidationError as exc:
            raise ValueError("malformed_decision") from exc
        try:
            signed = verify_decision(
                parsed.signed_decision, expected_issuer=s.governance_agent_id, expected_audience=self.agent_id
            )
        except DecisionVerificationError as exc:
            raise ValueError(exc.code) from exc
        try:
            signed_model = GovernanceDecision.model_validate(signed)
        except ValidationError as exc:
            raise ValueError("malformed_decision") from exc
        if signed_model != parsed.decision:  # the readable copy must match what Agent B signed
            raise ValueError("decision_tampered")
        plain = signed_model.model_dump(mode="json")
        if plain["task_id"] != sent["task_id"] or plain["request_id"] != sent["request_id"]:
            raise ValueError("decision_wrong_task")
        if plain["evaluated_agent_id"] != self.agent_id or plain["governance_agent_id"] != s.governance_agent_id:
            raise ValueError("decision_wrong_identity")
        if plain["requested_tool"] != sent["requested_tool"]:
            raise ValueError("decision_wrong_tool")
        if parsed.decision.expires_at <= datetime.now(timezone.utc):
            raise ValueError("decision_expired")
        return plain, None

    # ------------------------------------------------------------------ calls
    async def check(self, *, task_id: str, tool: str, request_type: str = "manual",
                    request_id: str | None = None) -> GovernanceOutcome:
        s = get_settings()
        request_id = request_id or f"req-{uuid.uuid4().hex[:16]}"
        sent = self.build_request(task_id=task_id, request_id=request_id, tool=tool, request_type=request_type)
        start = time.perf_counter()
        with tracer.start_as_current_span("governance.request") as span:
            span.set_attribute("agent.id", self.agent_id)
            span.set_attribute("task.id", task_id)
            span.set_attribute("tool.requested", tool)

            def done(**kw) -> GovernanceOutcome:
                out = GovernanceOutcome(latency_ms=round((time.perf_counter() - start) * 1000, 1),
                                        request=sent, **kw)
                span.set_attribute("governance.status", out.status)
                if out.decision:
                    span.set_attribute("governance.decision_id", out.decision["decision_id"])
                    span.set_attribute("governance.reason_code", out.decision["reason_code"])
                if out.error:
                    span.set_attribute("error.code", out.error)
                return out

            try:
                token = await self.token_provider.get_access_token(s.governance_api_audience)
            except TokenAcquisitionError as exc:
                return done(status="token_blocked", error=f"{exc.reason}: {exc.message}")

            attempts = 0
            last_error = "unavailable"
            last_status: int | None = None
            while attempts <= s.governance_max_retries:
                if not self._take_exchange(task_id):
                    return done(status="rejected", error="exchange_limit", attempts=attempts)
                attempts += 1
                try:
                    async with self.client_factory(s.governance_api_url, s.governance_timeout_seconds) as client:
                        resp = await client.post(
                            "/governance/check",
                            json=sent,
                            headers={"Authorization": f"Bearer {token}", "X-Request-ID": request_id,
                                     "X-Task-ID": task_id},
                        )
                except httpx.TimeoutException:
                    last_error, last_status = "governance_timeout", None
                    continue
                except httpx.TransportError:
                    last_error, last_status = "governance_unreachable", None
                    continue
                if resp.status_code >= 500:
                    last_error, last_status = f"governance_http_{resp.status_code}", resp.status_code
                    await asyncio.sleep(0.2)
                    continue
                if resp.status_code != 200:
                    code = None
                    try:
                        code = resp.json().get("code")
                    except ValueError:
                        pass
                    return done(status="rejected", http_status=resp.status_code, attempts=attempts,
                                error=f"governance_http_{resp.status_code}" + (f":{code}" if code else ""))
                try:
                    body = resp.json()
                except ValueError:
                    return done(status="invalid_response", error="malformed_decision", attempts=attempts,
                                http_status=200)
                try:
                    decision, action = self.validate_response(body, sent)
                except ValueError as exc:
                    return done(status="invalid_response", error=str(exc), attempts=attempts, http_status=200)
                return done(status=decision["decision"], decision=decision, action=action,
                            attempts=attempts, http_status=200)
            return done(status="unavailable", error=last_error, attempts=attempts, http_status=last_status)

    async def report_outcome(self, *, decision: dict[str, Any], api_status: str,
                             api_http_status: int | None) -> dict[str, Any] | None:
        """Tell Agent B what the API answered (this ends the task's grant).
        Best effort; never changes the result."""
        s = get_settings()
        task_id = decision["task_id"]
        if not self._take_exchange(task_id):
            return None
        with tracer.start_as_current_span("governance.report_outcome") as span:
            span.set_attribute("agent.id", self.agent_id)
            span.set_attribute("task.id", task_id)
            try:
                token = await self.token_provider.get_access_token(s.governance_api_audience)
                async with self.client_factory(s.governance_api_url, s.governance_timeout_seconds) as client:
                    resp = await client.post(
                        "/governance/outcomes",
                        json={"task_id": task_id, "request_id": decision["request_id"],
                              "decision_id": decision["decision_id"], "caller_agent_id": self.agent_id,
                              "api_status": api_status, "api_http_status": api_http_status},
                        headers={"Authorization": f"Bearer {token}", "X-Task-ID": task_id},
                    )
            except (TokenAcquisitionError, httpx.HTTPError):
                span.set_attribute("governance.outcome_reported", False)
                return None
            span.set_attribute("governance.outcome_reported", resp.status_code == 200)
            return resp.json() if resp.status_code == 200 else None
