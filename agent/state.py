"""LangGraph state for one Agent A task."""

from __future__ import annotations

import operator
from typing import Annotated, Any, TypedDict


class AgentState(TypedDict, total=False):
    # Required by the original plan
    request_id: str
    user_id: str
    agent_id: str
    user_query: str
    selected_tool: str | None
    tool_arguments: dict[str, Any] | None
    tool_result: dict[str, Any] | None
    authorization_status: str
    final_response: str
    error: str | None

    # Supporting fields
    intent: str  # doctor_tool | patient_tool | clarify | out_of_scope | error
    clarification_question: str | None
    http_status: int | None
    endpoint: str | None
    trace_id: str | None
    llm_provider: str

    # Three-agent workflow
    task_id: str
    request_type: str  # autonomous | manual | test
    governance_mode: str  # required | bypass (API-enforcement test only)
    # Decision from the security agent (Agent B) as validated by Agent A (no
    # token, no signature); includes the grant made for this task, if any.
    governance: dict[str, Any] | None
    disagreement: bool
    # Review of this task by the security agent (Agent B)
    monitor: dict[str, Any] | None
    # Conversation / event timeline shown by the UI (appended by each node)
    timeline: Annotated[list[dict[str, Any]], operator.add]

    # Held only between acquire_token and execute_tool; cleared afterwards and
    # never returned to callers, logged or traced.
    access_token: str | None
    # The signed-in user's assertion when the agent acts on behalf of a user.
    # Never returned, logged or traced.
    user_assertion: str | None
    # "delegated" (on behalf of the user) or "app_only" (the agent as itself)
    token_use: str | None


# authorization_status values
AUTH_NOT_APPLICABLE = "not_applicable"  # no tool was executed
AUTH_GRANTED = "granted"  # API accepted the token and permission (2xx / 404)
AUTH_DENIED = "denied"  # API returned 403
AUTH_UNAUTHENTICATED = "unauthenticated"  # API returned 401
AUTH_TOKEN_BLOCKED = "token_blocked"  # identity refused to issue a token
AUTH_GOVERNANCE_DENIED = "governance_denied"  # the security agent said deny; no API call was made
AUTH_GOVERNANCE_UNAVAILABLE = "governance_unavailable"  # no valid decision; failed closed
AUTH_ERROR = "error"  # service unreachable / timeout before an auth decision

PUBLIC_FIELDS = (
    "task_id",
    "request_id",
    "request_type",
    "user_id",
    "agent_id",
    "user_query",
    "intent",
    "selected_tool",
    "tool_arguments",
    "tool_result",
    "authorization_status",
    "http_status",
    "endpoint",
    "clarification_question",
    "final_response",
    "error",
    "trace_id",
    "llm_provider",
    "governance_mode",
    "governance",
    "disagreement",
    "monitor",
    "token_use",
    "timeline",
)


def public_view(state: dict[str, Any]) -> dict[str, Any]:
    """State without internal fields (notably the access token)."""
    return {k: state.get(k) for k in PUBLIC_FIELDS}
