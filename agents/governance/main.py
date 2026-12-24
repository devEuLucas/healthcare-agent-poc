"""Security and Governance Agent service (Agent B, port 8003).

    POST /governance/check     Agent A asks for access; Agent B decides and,
                               when its policy allows, grants the permission
                               for this one task                (Governance.Check)
    POST /governance/outcomes  Agent A reports the API result; Agent B ends
                               the grant                        (Governance.Check)
    POST /monitor/reports      Agent A reports how a task ended; Agent B checks
                               the report against trusted records, gives a
                               verdict and stops Agent A when a rule fires
                                                                (Monitor.Report)

A background sweep runs every MONITOR_SWEEP_SECONDS and does not depend on
Agent A reporting: it catches missed task deadlines and repeated
unauthorized access.

Callers authenticate with their own short-lived token for the
governance-api audience. The service runs under its own identity
(security-agent-001) and uses its own token to read the Identity API.

    uvicorn agents.governance.main:app --port 8003
"""

from __future__ import annotations

import asyncio
import logging

from fastapi import HTTPException

from agent.tools.base import ClientFactory, default_client_factory
from agents.governance.graph import GovernanceAgent, ReplayConflictError
from agents.governance.identity_client import IdentityClient
from agents.governance.schemas import GovernanceCheckRequest, GovernanceCheckResponse, OutcomeAck, OutcomeReport
from agents.governance.signing import ensure_decision_keys
from agents.monitor.graph import MonitorAgent, ReportRejectedError
from agents.monitor.schemas import ReviewResponse, TaskReport
from config import get_settings
from observability.tracing import instrument_httpx
from security.permissions import Permission
from security.token_provider import CachingTokenProvider, LocalTokenProvider, TokenProvider
from services.common import build_auth_dependency, create_service_app

log = logging.getLogger("healthcare.security_agent")

app = create_service_app(title="Security and Governance Agent (Agent B)", service_name="security-agent",
                         source="security-agent")
instrument_httpx()  # propagate trace context into the Identity API calls

require_check = build_auth_dependency(lambda: get_settings().governance_api_audience, Permission.GOVERNANCE_CHECK.value)
require_report = build_auth_dependency(lambda: get_settings().governance_api_audience, Permission.MONITOR_REPORT.value)

_agent: GovernanceAgent | None = None
_monitor: MonitorAgent | None = None
_sweeper: asyncio.Task | None = None


def configure(
    *,
    client_factory: ClientFactory = default_client_factory,
    token_provider: TokenProvider | None = None,
    monitor_token_provider: TokenProvider | None = None,
) -> GovernanceAgent:
    """(Re)build Agent B: its access workflow and its monitoring workflow.

    Both run under the same identity. The monitoring workflow polls the
    Identity API every few seconds, so by default it caches its token.
    Tests call this to route Identity API calls in-process.
    """
    global _agent, _monitor
    ensure_decision_keys()
    agent_id = get_settings().governance_agent_id
    _agent = GovernanceAgent(IdentityClient(token_provider or LocalTokenProvider(agent_id), client_factory))
    _monitor = MonitorAgent(IdentityClient(
        monitor_token_provider or CachingTokenProvider(LocalTokenProvider(agent_id)), client_factory))
    return _agent


def governance_agent() -> GovernanceAgent:
    if _agent is None:
        configure()
    return _agent


def monitor_agent() -> MonitorAgent:
    if _monitor is None:
        configure()
    return _monitor


@app.post("/governance/check", response_model=GovernanceCheckResponse)
async def check(body: GovernanceCheckRequest, token=require_check):
    try:
        return await governance_agent().check(body, token_agent_id=token.agent_id)
    except ReplayConflictError as exc:
        raise HTTPException(
            status_code=409,
            detail="request_id was already used with a different request (replay rejected).",
        ) from exc


@app.post("/governance/outcomes", response_model=OutcomeAck)
async def outcomes(body: OutcomeReport, token=require_check):
    ack = await governance_agent().record_outcome(body, token_agent_id=token.agent_id)
    if not ack.recorded:
        raise HTTPException(status_code=403, detail="The outcome does not match a decision issued to this caller.")
    return ack


@app.post("/monitor/reports", response_model=ReviewResponse)
async def reports(body: TaskReport, token=require_report):
    try:
        return await monitor_agent().review(body, token_agent_id=token.agent_id)
    except ReportRejectedError as exc:
        raise HTTPException(status_code=403, detail=f"The report was not accepted ({exc.code}).") from exc


async def _sweep_forever() -> None:
    while True:
        await asyncio.sleep(get_settings().monitor_sweep_seconds)
        try:
            for action in await monitor_agent().sweep():
                if action.triggered:
                    log.warning("stopped %s (rule %s, %s)", action.target_agent_id, action.rule, action.outcome)
        except Exception:  # noqa: BLE001 - the sweep must keep running
            log.exception("monitoring sweep failed")


@app.on_event("startup")
async def _start_sweeper() -> None:
    global _sweeper
    if _sweeper is None:
        _sweeper = asyncio.create_task(_sweep_forever())


@app.on_event("shutdown")
async def _stop_sweeper() -> None:
    global _sweeper
    if _sweeper is not None:
        _sweeper.cancel()
        _sweeper = None
