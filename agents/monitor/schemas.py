"""Typed messages between Agent A (worker agent) and Agent B (security agent).

The report carries only metadata about how a task ended: no request text,
no patient names, no record contents, no tokens. ``extra="forbid"`` rejects
any other field.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

ID_PATTERN = r"^[A-Za-z0-9._:-]{1,64}$"
AGENT_PATTERN = r"^[A-Za-z0-9._-]{1,60}$"


class Verdict:
    OK = "ok"  # the worker delivered a result (an answer, or a correct stop)
    NO_RESULT = "no_result"  # the worker did not deliver


class ReviewCode:
    RESULT_VERIFIED = "RESULT_VERIFIED"  # the data API confirms the call behind the answer
    ANSWERED_WITHOUT_TOOL = "ANSWERED_WITHOUT_TOOL"  # clarification or out-of-scope answer
    ACCESS_DENIED_HANDLED = "ACCESS_DENIED_HANDLED"  # denied, and the worker stopped correctly
    STOPPED_SAFELY = "STOPPED_SAFELY"  # no valid access decision or token: failed closed
    NO_ANSWER = "NO_ANSWER"
    ROUTING_FAILED = "ROUTING_FAILED"
    INVALID_ARGUMENTS = "INVALID_ARGUMENTS"
    TOOL_FAILED = "TOOL_FAILED"
    RESULT_NOT_VERIFIED = "RESULT_NOT_VERIFIED"  # claims a result no trusted record backs
    REPORT_NOT_VERIFIED = "REPORT_NOT_VERIFIED"  # claims a denial no trusted record backs
    DEADLINE_MISSED = "DEADLINE_MISSED"  # no report by the task's deadline


class TaskReport(BaseModel):
    """Agent A tells Agent B how a task ended."""

    model_config = ConfigDict(extra="forbid")

    task_id: str = Field(pattern=ID_PATTERN)
    caller_agent_id: str = Field(pattern=AGENT_PATTERN)
    intent: str = Field(max_length=30)  # doctor_tool | patient_tool | clarify | out_of_scope | error
    selected_tool: str | None = Field(default=None, max_length=60)
    authorization_status: str = Field(max_length=40)
    api_status: str | None = Field(default=None, max_length=30)  # success | not_found | forbidden | ...
    api_http_status: int | None = Field(default=None, ge=100, le=599)
    has_answer: bool
    error_code: str | None = Field(default=None, max_length=60)


class MonitorAction(BaseModel):
    """An automatic stop Agent B applied (or evaluated)."""

    action: Literal["stop"] = "stop"
    target_agent_id: str
    rule: str
    triggered: bool
    outcome: str  # quarantined | duplicate | already_inactive | below_threshold | failed | disabled
    signal_count: int
    threshold: int


class ReviewResponse(BaseModel):
    review_id: str
    task_id: str
    reviewed_agent_id: str
    monitor_agent_id: str
    verdict: Literal["ok", "no_result"]
    reason_code: str
    reason: str
    consecutive_failures: int
    failure_threshold: int
    action: MonitorAction | None = None
    idempotent_replay: bool = False
