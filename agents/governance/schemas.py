"""Typed messages between Agent A (worker agent) and Agent B (security agent).

The request carries only routing metadata: no user text, no patient names,
no medical history, no access tokens. ``extra="forbid"`` rejects any other
field, so arbitrary payloads cannot be smuggled in.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

ID_PATTERN = r"^[A-Za-z0-9._:-]{1,64}$"
AGENT_PATTERN = r"^[A-Za-z0-9._-]{1,60}$"


class ReasonCode:
    PERMISSION_PRESENT = "PERMISSION_PRESENT"  # the agent already holds the permission
    ACCESS_GRANTED = "ACCESS_GRANTED"  # Agent B granted it for this task
    GRANT_FAILED = "GRANT_FAILED"  # policy allowed a grant but it could not be made
    MISSING_PERMISSION = "MISSING_PERMISSION"
    UNKNOWN_TOOL = "UNKNOWN_TOOL"
    REQUEST_INCONSISTENT = "REQUEST_INCONSISTENT"
    CALLER_MISMATCH = "CALLER_MISMATCH"
    UNKNOWN_AGENT = "UNKNOWN_AGENT"
    AGENT_INACTIVE = "AGENT_INACTIVE"
    ACCESS_POLICY_BLOCK = "ACCESS_POLICY_BLOCK"
    NO_SPONSOR = "NO_SPONSOR"
    REQUEST_EXPIRED = "REQUEST_EXPIRED"
    EXCHANGE_LIMIT = "EXCHANGE_LIMIT"
    GOVERNANCE_NOT_AUTHORIZED = "GOVERNANCE_NOT_AUTHORIZED"
    POLICY_EVALUATION_ERROR = "POLICY_EVALUATION_ERROR"


class GovernanceCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    task_id: str = Field(pattern=ID_PATTERN)
    request_id: str = Field(pattern=ID_PATTERN)
    caller_agent_id: str = Field(pattern=AGENT_PATTERN)
    requested_tool: str = Field(min_length=1, max_length=60)
    resource: str = Field(min_length=1, max_length=60)
    operation: str = Field(min_length=1, max_length=20)
    # Informational only: Agent B takes the required permission from its own
    # trusted tool mapping and flags a mismatch.
    required_permission: str | None = Field(default=None, max_length=60)
    request_type: Literal["autonomous", "manual", "test"] = "manual"
    issued_at: datetime


class GovernanceDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    task_id: str
    request_id: str
    decision_id: str
    decision: Literal["allow", "deny"]
    reason_code: str
    reason: str
    policy_version: str
    evaluated_agent_id: str
    governance_agent_id: str
    requested_tool: str
    required_permission: str | None
    issued_at: datetime
    expires_at: datetime
    # Set when Agent B granted the permission for this task (just in time).
    granted_permission: str | None = None
    grant_rule: str | None = None
    grant_expires_at: datetime | None = None


class GovernanceCheckResponse(BaseModel):
    decision: GovernanceDecision
    # JWS signed by Agent B. Agent A trusts only what is inside it.
    signed_decision: str
    idempotent_replay: bool = False


class OutcomeReport(BaseModel):
    """Agent A tells Agent B what the downstream API actually answered, which
    also ends the access granted for the task."""

    model_config = ConfigDict(extra="forbid")

    task_id: str = Field(pattern=ID_PATTERN)
    request_id: str = Field(pattern=ID_PATTERN)
    decision_id: str = Field(pattern=ID_PATTERN)
    caller_agent_id: str = Field(pattern=AGENT_PATTERN)
    api_status: str = Field(max_length=30)  # success | forbidden | unauthorized | not_found | ...
    api_http_status: int | None = Field(default=None, ge=100, le=599)


class OutcomeAck(BaseModel):
    recorded: bool
    disagreement: bool
    released: int = 0  # task grants ended by this report
