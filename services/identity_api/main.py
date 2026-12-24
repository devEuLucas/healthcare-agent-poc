"""Identity API (port 8004): the trusted identity, task and policy store.

Only the security and governance agent (Agent B) may call it,
each with its own token for the identity-api audience:

* GET  /identity/agents/{id}                 identity facts          Identity.Read (B)
* GET  /identity/agents/{id}/signals         trusted denial counts   Identity.Read (B)
* GET  /identity/agents/{id}/watch           status, signals, overdue tasks (monitor poll)
                                                                     Identity.Read (B)
* GET  /identity/agents/{id}/tasks/{task}/evidence  what trusted services recorded for a task
                                                                     Identity.Read (B)
* GET  /identity/tasks/{task_id}             task purpose + evidence Identity.Read (B)
* POST /identity/agents/{id}/grants          grant for one task      Access.Grant (C only)
* POST /identity/agents/{id}/grants/release  end a task's grants     Access.Grant (C only)
* POST /identity/agents/{id}/quarantine      stop the agent          Governance.Quarantine (B only)

The split is deliberate: the agent that grants access cannot stop agents,
and the agent that stops agents cannot grant access. The worker agent
(Agent A) holds no identity-api permission, so every call it makes here
gets 403. There is no endpoint to re-activate an agent, change a sponsor or
give a standing permission.

This is a local simulation of an identity service; it is not Microsoft
Entra ID.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import HTTPException, Path, Query
from opentelemetry import trace
from pydantic import BaseModel, ConfigDict, Field

from config import get_settings
from observability.audit_logger import count_trusted_denials
from security import lifecycle, tasks
from security.permissions import Permission
from services.common import build_auth_dependency, create_service_app

tracer = trace.get_tracer("healthcare.identity_api")
AGENT_ID_PATTERN = r"^[A-Za-z0-9._-]{1,60}$"

app = create_service_app(title="Identity API (local simulation)", service_name="identity-api", source="identity-api")


def _control_agents() -> set[str]:
    s = get_settings()
    return {s.governance_agent_id}


require_identity_read = build_auth_dependency(
    lambda: get_settings().identity_api_audience, Permission.IDENTITY_READ.value, _control_agents
)
require_quarantine = build_auth_dependency(
    lambda: get_settings().identity_api_audience, Permission.GOVERNANCE_QUARANTINE.value, _control_agents
)
require_grant = build_auth_dependency(
    lambda: get_settings().identity_api_audience, Permission.ACCESS_GRANT.value, _control_agents
)


def as_utc(value: datetime | None) -> datetime | None:
    """SQLite returns naive datetimes; everything here is stored in UTC."""
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


class AgentFacts(BaseModel):
    id: str
    display_name: str
    blueprint_id: str
    sponsor_id: str | None
    status: str
    policy_blocked: bool
    policy_block_reason: str | None
    permissions: list[str]
    granted_permissions: list[str]
    status_changed_at: datetime | None


class Signals(BaseModel):
    agent_id: str
    since: datetime
    window_seconds: int
    governance_denied: int
    api_forbidden: int
    api_unauthenticated: int

    @property
    def total(self) -> int:
        return self.governance_denied + self.api_forbidden + self.api_unauthenticated


class QuarantineRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rule: str = Field(min_length=1, max_length=60)
    reason: str = Field(min_length=1, max_length=300)
    idempotency_key: str = Field(min_length=8, max_length=120)
    task_id: str | None = Field(default=None, max_length=64)
    # The agent's status timestamp the caller based its decision on.
    status_changed_at: datetime | None = None


class GrantRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    permission: str = Field(min_length=1, max_length=60)
    task_id: str = Field(pattern=r"^[A-Za-z0-9._:-]{1,64}$")
    ttl_seconds: int = Field(ge=1, le=900)
    rule: str = Field(min_length=1, max_length=60)
    idempotency_key: str = Field(min_length=8, max_length=120)


class GrantResponse(BaseModel):
    agent_id: str
    permission: str
    task_id: str
    applied: bool
    outcome: str
    expires_at: datetime


class ReleaseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    task_id: str = Field(pattern=r"^[A-Za-z0-9._:-]{1,64}$")


class ReleaseResponse(BaseModel):
    agent_id: str
    task_id: str
    released: int


class TaskFacts(BaseModel):
    task_id: str
    agent_id: str
    purpose: str
    source: str
    created_at: datetime
    deadline_at: datetime
    # What trusted services recorded for the task
    api_granted: int
    api_denied: int
    access_decision: str | None


class QuarantineResponse(BaseModel):
    agent_id: str
    applied: bool
    outcome: str
    status: str


def _facts(agent_id: str) -> AgentFacts:
    snap = lifecycle.get_agent(agent_id)
    if snap is None:
        raise HTTPException(status_code=404, detail=f"Agent {agent_id} is not registered.")
    return AgentFacts(
        id=snap.id,
        display_name=snap.display_name,
        blueprint_id=snap.blueprint_id,
        sponsor_id=snap.sponsor_id,
        status=snap.status,
        policy_blocked=snap.policy_blocked,
        policy_block_reason=snap.policy_block_reason,
        permissions=snap.permissions,
        granted_permissions=snap.granted_permissions,
        status_changed_at=as_utc(snap.status_changed_at),
    )


@app.get("/identity/agents/{agent_id}", response_model=AgentFacts)
def get_agent_facts(agent_id: str = Path(pattern=AGENT_ID_PATTERN), _token=require_identity_read):
    return _facts(agent_id)


@app.get("/identity/agents/{agent_id}/signals", response_model=Signals)
def get_signals(
    agent_id: str = Path(pattern=AGENT_ID_PATTERN),
    window_seconds: int = Query(default=300, ge=30, le=86400),
    _token=require_identity_read,
):
    facts = _facts(agent_id)
    window_start = datetime.now(timezone.utc) - timedelta(seconds=window_seconds)
    since = max(window_start, facts.status_changed_at or window_start)
    counts = count_trusted_denials(agent_id, since)
    return Signals(agent_id=agent_id, since=since, window_seconds=window_seconds, **counts)


@app.post("/identity/agents/{agent_id}/quarantine", response_model=QuarantineResponse)
def quarantine(
    body: QuarantineRequest,
    agent_id: str = Path(pattern=AGENT_ID_PATTERN),
    token=require_quarantine,
):
    with tracer.start_as_current_span("identity.quarantine") as span:
        span.set_attribute("agent.id", token.agent_id)
        span.set_attribute("quarantine.target", agent_id)
        span.set_attribute("quarantine.rule", body.rule)
        if lifecycle.get_agent(agent_id) is None:
            raise HTTPException(status_code=404, detail=f"Agent {agent_id} is not registered.")
        try:
            result = lifecycle.quarantine_agent(
                agent_id,
                actor_agent_id=token.agent_id,
                rule=body.rule,
                reason=body.reason,
                idempotency_key=body.idempotency_key,
                task_id=body.task_id,
                expected_status_changed_at=body.status_changed_at,
            )
        except lifecycle.LifecycleError as exc:
            span.set_attribute("quarantine.outcome", "refused")
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        span.set_attribute("quarantine.outcome", result.outcome)
        return QuarantineResponse(
            agent_id=agent_id, applied=result.applied, outcome=result.outcome, status=result.agent.status
        )


# --------------------------------------------------------------------------
# Task registry (read only)
# --------------------------------------------------------------------------
def _task_facts(info: tasks.TaskInfo) -> TaskFacts:
    return TaskFacts(task_id=info.task_id, agent_id=info.agent_id, purpose=info.purpose, source=info.source,
                     created_at=info.created_at, deadline_at=info.deadline_at,
                     **tasks.task_evidence(info.task_id, info.agent_id))


@app.get("/identity/tasks/{task_id}", response_model=TaskFacts)
def get_task(task_id: str = Path(pattern=r"^[A-Za-z0-9._:-]{1,64}$"), _token=require_identity_read):
    info = tasks.get_task(task_id)
    if info is None:
        raise HTTPException(status_code=404, detail=f"Task {task_id} is not registered.")
    return _task_facts(info)


class TaskEvidence(BaseModel):
    task_id: str
    agent_id: str
    registered: bool
    purpose: str | None
    api_granted: int
    api_denied: int
    access_decision: str | None


@app.get("/identity/agents/{agent_id}/tasks/{task_id}/evidence", response_model=TaskEvidence)
def get_task_evidence(
    agent_id: str = Path(pattern=AGENT_ID_PATTERN),
    task_id: str = Path(pattern=r"^[A-Za-z0-9._:-]{1,64}$"),
    _token=require_identity_read,
):
    """Evidence for a task, whether or not a dispatcher registered it."""
    info = tasks.get_task(task_id)
    mine = info is not None and info.agent_id == agent_id
    return TaskEvidence(task_id=task_id, agent_id=agent_id, registered=mine,
                        purpose=info.purpose if mine else None, **tasks.task_evidence(task_id, agent_id))


class Watch(BaseModel):
    agent_id: str
    status: str
    status_changed_at: datetime | None
    signals: Signals
    overdue: list[TaskFacts]


@app.get("/identity/agents/{agent_id}/watch", response_model=Watch)
def watch(
    agent_id: str = Path(pattern=AGENT_ID_PATTERN),
    window_seconds: int = Query(default=300, ge=30, le=86400),
    _token=require_identity_read,
):
    """Everything the security agent polls for, in one read-only call."""
    facts = _facts(agent_id)
    now = datetime.now(timezone.utc)
    window_start = now - timedelta(seconds=window_seconds)
    since = max(window_start, facts.status_changed_at or window_start)
    signals = Signals(agent_id=agent_id, since=since, window_seconds=window_seconds,
                      **count_trusted_denials(agent_id, since))
    overdue = []
    if facts.status == "active":
        epoch = facts.status_changed_at or datetime.fromtimestamp(0, tz=timezone.utc)
        overdue = [_task_facts(t) for t in tasks.tasks_past_deadline(agent_id, epoch)]
    return Watch(agent_id=agent_id, status=facts.status, status_changed_at=facts.status_changed_at,
                 signals=signals, overdue=overdue)


# --------------------------------------------------------------------------
# Just-in-time grants (security agent only)
# --------------------------------------------------------------------------
@app.post("/identity/agents/{agent_id}/grants", response_model=GrantResponse)
def grant(body: GrantRequest, agent_id: str = Path(pattern=AGENT_ID_PATTERN), token=require_grant):
    with tracer.start_as_current_span("identity.grant") as span:
        span.set_attribute("agent.id", token.agent_id)
        span.set_attribute("grant.target", agent_id)
        span.set_attribute("grant.permission", body.permission)
        span.set_attribute("task.id", body.task_id)
        if lifecycle.get_agent(agent_id) is None:
            raise HTTPException(status_code=404, detail=f"Agent {agent_id} is not registered.")
        try:
            result = lifecycle.grant_task_access(
                agent_id, body.permission, actor_agent_id=token.agent_id, task_id=body.task_id,
                ttl_seconds=body.ttl_seconds, rule=body.rule, idempotency_key=body.idempotency_key,
            )
        except lifecycle.LifecycleError as exc:
            span.set_attribute("grant.outcome", "refused")
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        span.set_attribute("grant.outcome", result.outcome)
        return GrantResponse(agent_id=agent_id, permission=result.permission, task_id=result.task_id,
                             applied=result.applied, outcome=result.outcome, expires_at=result.expires_at)


@app.post("/identity/agents/{agent_id}/grants/release", response_model=ReleaseResponse)
def release(body: ReleaseRequest, agent_id: str = Path(pattern=AGENT_ID_PATTERN), token=require_grant):
    with tracer.start_as_current_span("identity.release") as span:
        span.set_attribute("agent.id", token.agent_id)
        span.set_attribute("grant.target", agent_id)
        span.set_attribute("task.id", body.task_id)
        if lifecycle.get_agent(agent_id) is None:
            raise HTTPException(status_code=404, detail=f"Agent {agent_id} is not registered.")
        released = lifecycle.release_task_access(agent_id, body.task_id, actor_agent_id=token.agent_id)
        span.set_attribute("grant.released", released)
        return ReleaseResponse(agent_id=agent_id, task_id=body.task_id, released=released)
