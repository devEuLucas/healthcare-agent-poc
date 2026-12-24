"""LangGraph workflow of Agent A, the worker agent.

    classify_intent ─┬─ doctor_tool / patient_tool ─> validate_arguments ─> request_access (Agent B)
                     │                                      │ (invalid)          │ allow (+ grant)
                     ├─ clarify ────────────────┐           │                    ▼
                     ├─ out_of_scope ───────────┤           │   deny /      acquire_token ─(blocked)─┐
                     └─ error (LLM down) ───────┤           │   no valid         │                   │
                                                │           │   decision         ▼                   │
                                                ▼           ▼       │       execute_tool             │
                                         format_response <──────────┘            ▼                   │
                                                │   ▲                     handle_result <────────────┘
                                                │   └──────── report_outcome <──────┘
                                                ▼
                                         report_to_monitor (Agent B) ─> END

* The router chooses the tool from the request alone, never from permissions.
* Agent A holds no medical permission of its own. It asks the security agent
  (Agent B) over authenticated HTTP; when the access policy allows, Agent B
  grants the permission for this one task and signs an ``allow``. Deny,
  timeout, bad signature or anything unexpected stops the task (fail closed).
* The Doctor / Patient API still authorizes every call independently with
  Agent A's own token: an ``allow`` is not an access token.
* After the API call Agent A tells Agent B, which ends the grant.
* Every task, whatever its outcome, is reported to the security agent
  (Agent B), which checks the report against trusted records and can stop
  Agent A.
* Every node is a span in the task trace and adds to the task timeline.
"""

from __future__ import annotations

import functools
import time
import uuid
from typing import Any, Awaitable, Callable

from langgraph.graph import END, START, StateGraph
from opentelemetry import trace
from opentelemetry.trace import Status, StatusCode
from pydantic import ValidationError

from agent.governance_client import GovernanceClient
from agent.llm_provider import LLMUnavailableError, RouterLLM, get_router_llm
from agent.monitor_client import MonitorClient
from agent.responses import format_response
from agent.router import Router
from agent.state import (
    AUTH_DENIED,
    AUTH_ERROR,
    AUTH_GOVERNANCE_DENIED,
    AUTH_GOVERNANCE_UNAVAILABLE,
    AUTH_GRANTED,
    AUTH_NOT_APPLICABLE,
    AUTH_TOKEN_BLOCKED,
    AUTH_UNAUTHENTICATED,
    AgentState,
    public_view,
)
from agent.tools import TOOLS
from agent.tools.base import ClientFactory, default_client_factory
from config import get_settings
from observability.audit_logger import (
    record_event,
    reset_request_id,
    reset_task_id,
    set_request_id,
    set_task_id,
)
from observability.tracing import instrument_httpx, setup_tracing, trace_id_of
from security.token_provider import LocalTokenProvider, TokenAcquisitionError, TokenProvider

tracer = trace.get_tracer("healthcare.agent")
Node = Callable[[AgentState], Awaitable[dict[str, Any]]]

GOVERNANCE_REQUIRED = "required"
# Only for the controlled API-enforcement test: skips Agent B to prove the
# APIs still refuse on their own. Never used by the normal execution path.
GOVERNANCE_BYPASS_FOR_API_TEST = "bypass-api-enforcement-test"

SERVICE_ACTOR = {"doctor_tool": "Doctor API", "patient_tool": "Patient API"}


def event(actor: str, kind: str, text: str, **data: Any) -> dict[str, Any]:
    """One line of the task timeline (no tokens, no record contents)."""
    return {"ts": round(time.time(), 3), "actor": actor, "kind": kind, "text": text, "data": data}


def traced(name: str) -> Callable[[Node], Node]:
    def wrap(fn: Node) -> Node:
        @functools.wraps(fn)
        async def inner(state: AgentState) -> dict[str, Any]:
            with tracer.start_as_current_span(f"healthcare.{name}") as span:
                span.set_attribute("agent.id", state.get("agent_id", ""))
                span.set_attribute("task.id", state.get("task_id", ""))
                span.set_attribute("request.id", state.get("request_id", ""))
                update = await fn(state)
                for key in ("intent", "selected_tool", "authorization_status", "http_status", "endpoint"):
                    if update.get(key) is not None:
                        span.set_attribute(f"agent.{key}", update[key])
                if update.get("error"):
                    span.set_attribute("error.code", str(update["error"]).split(":", 1)[0])
                return update

        return inner

    return wrap


def build_graph(
    router: Router,
    token_provider: TokenProvider,
    client_factory: ClientFactory = default_client_factory,
    governance: GovernanceClient | None = None,
    monitor: MonitorClient | None = None,
):
    # ---------------------------------------------------------------- nodes
    @traced("route")
    async def classify_intent(state: AgentState) -> dict[str, Any]:
        try:
            outcome = await router.route(state["user_query"])
        except LLMUnavailableError as exc:
            return {"intent": "error", "selected_tool": None, "error": f"llm_unavailable: {exc}",
                    "authorization_status": AUTH_NOT_APPLICABLE,
                    "timeline": [event("Agent A", "route", "Routing model unavailable; no tool will run.")]}
        update: dict[str, Any] = {
            "intent": outcome.intent,
            "selected_tool": outcome.selected_tool,
            "tool_arguments": outcome.tool_arguments if outcome.selected_tool else None,
            "clarification_question": outcome.clarification_question,
            "authorization_status": AUTH_NOT_APPLICABLE,
        }
        if outcome.selected_tool:
            text = f"Selected {outcome.selected_tool} with {outcome.tool_arguments or {}}"
        elif outcome.intent == "clarify":
            text = "Request is ambiguous: asking a clarifying question (no tool, no token)."
        else:
            text = "Request is out of scope: no tool, no token."
        update["timeline"] = [event("Agent A", "route", text, intent=outcome.intent,
                                    tool=outcome.selected_tool, router=router.provider_name)]
        return update

    @traced("validate_arguments")
    async def validate_arguments(state: AgentState) -> dict[str, Any]:
        tool = TOOLS[state["selected_tool"]]
        try:
            args = tool.ARGS_SCHEMA.model_validate(state.get("tool_arguments") or {})
        except ValidationError as exc:
            msgs = "; ".join(
                f"{'.'.join(str(p) for p in e['loc'])}: {e['msg'].removeprefix('Value error, ')}"
                for e in exc.errors()
            )
            return {"error": f"invalid_arguments: {msgs}",
                    "timeline": [event("Agent A", "validate", f"Tool arguments rejected: {msgs}")]}
        dumped = args.model_dump(exclude_none=True)
        if dumped.get("include_history") is False:
            dumped.pop("include_history")
        return {"tool_arguments": dumped}

    @traced("governance_check")
    async def governance_check(state: AgentState) -> dict[str, Any]:
        tool = state["selected_tool"]
        if governance is None:
            return {"governance": {"status": "bypassed"},
                    "timeline": [event("Agent A", "governance",
                                       "Access pre-check bypassed (API-enforcement test only).")]}
        sent_event = event(
            "Agent A → Agent B", "message",
            f"POST /governance/check: asks for access to {SERVICE_ACTOR.get(tool, tool)} ({tool})",
            tool=tool,
        )
        out = await governance.check(task_id=state["task_id"], tool=tool,
                                     request_type=state.get("request_type", "manual"))
        gov = {
            "status": out.status,
            "decision": (out.decision or {}).get("decision"),
            "reason_code": (out.decision or {}).get("reason_code"),
            "reason": (out.decision or {}).get("reason"),
            "decision_id": (out.decision or {}).get("decision_id"),
            "policy_version": (out.decision or {}).get("policy_version"),
            "governance_agent_id": (out.decision or {}).get("governance_agent_id"),
            "required_permission": (out.decision or {}).get("required_permission"),
            "granted_permission": (out.decision or {}).get("granted_permission"),
            "grant_rule": (out.decision or {}).get("grant_rule"),
            "grant_expires_at": (out.decision or {}).get("grant_expires_at"),
            "error": out.error,
            "attempts": out.attempts,
            "latency_ms": out.latency_ms,
            "http_status": out.http_status,
            "request_id": out.request.get("request_id"),
        }
        sent_event["data"]["request"] = {k: out.request.get(k) for k in
                                        ("task_id", "request_id", "requested_tool", "resource", "operation")}
        events = [sent_event]
        update: dict[str, Any] = {"governance": gov}
        if out.status in ("allow", "deny"):
            events.append(event(
                "Agent B", "decision",
                f"{out.status.upper()} {gov['reason_code']}: {gov['reason']}",
                decision_id=gov["decision_id"], policy_version=gov["policy_version"],
            ))
        if gov["granted_permission"]:
            events.append(event(
                "Agent B → Identity", "grant",
                f"Granted {gov['granted_permission']} to Agent A for this task only "
                f"(rule {gov['grant_rule']}, expires by itself).",
                permission=gov["granted_permission"], rule=gov["grant_rule"]))
        if out.status == "allow":
            pass
        elif out.status == "deny":
            update.update(authorization_status=AUTH_GOVERNANCE_DENIED,
                          error=f"governance_denied: {gov['reason_code']}")
        elif out.status == "token_blocked":
            events[0] = event("Identity", "token",
                              f"Token for the security agent refused ({(out.error or '').split(':')[0]}); "
                              "Agent B was not contacted.")
            update.update(authorization_status=AUTH_TOKEN_BLOCKED, error=out.error)
        else:
            events.append(event("Agent A", "fail-closed",
                                f"No valid access decision ({out.error}); stopping before any API call."))
            update.update(authorization_status=AUTH_GOVERNANCE_UNAVAILABLE,
                          error=f"governance_unavailable: {out.error}")
        update["timeline"] = events
        return update

    @traced("acquire_token")
    async def acquire_token(state: AgentState) -> dict[str, Any]:
        tool = TOOLS[state["selected_tool"]]
        assertion = state.get("user_assertion")
        try:
            if assertion:
                token = await token_provider.get_delegated_token(tool.audience(), assertion)
            else:
                token = await token_provider.get_access_token(tool.audience())
        except TokenAcquisitionError as exc:
            return {"authorization_status": AUTH_TOKEN_BLOCKED, "error": f"{exc.reason}: {exc.message}",
                    "access_token": None, "user_assertion": None,
                    "timeline": [event("Identity", "token",
                                       f"Token for the {SERVICE_ACTOR[tool.NAME]} refused ({exc.reason}).")]}
        how = (f"on behalf of user {state.get('user_id')} (delegated: limited to what both the agent and the "
               "user may see)") if assertion else "as itself (no user involved)"
        return {"access_token": token, "user_assertion": None,
                "token_use": "delegated" if assertion else "app_only",
                "timeline": [event("Identity", "token",
                                   f"Issued Agent A a short-lived token for the {SERVICE_ACTOR[tool.NAME]}, {how}.")]}

    @traced("execute_tool")
    async def execute_tool(state: AgentState) -> dict[str, Any]:
        tool = TOOLS[state["selected_tool"]]
        args = tool.ARGS_SCHEMA.model_validate(state.get("tool_arguments") or {})
        with tracer.start_as_current_span(f"tool.{tool.NAME}") as span:
            span.set_attribute("tool.name", tool.NAME)
            result = await tool.run(
                args,
                token=state["access_token"],
                request_id=state["request_id"],
                user_id=state["user_id"],
                client_factory=client_factory,
            )
        actor = SERVICE_ACTOR[tool.NAME]
        return {
            "tool_result": result.model_dump(),
            "http_status": result.http_status,
            "endpoint": result.endpoint,
            "access_token": None,  # drop the credential as soon as it is used
            "timeline": [
                event(f"Agent A → {actor}", "api", f"GET {result.endpoint}", endpoint=result.endpoint),
                event(actor, "api-result",
                      f"HTTP {result.http_status or '-'} ({result.status})"
                      + (f": {result.error_code}" if result.error_code and result.status != "success" else ""),
                      http_status=result.http_status, status=result.status),
            ],
        }

    @traced("handle_result")
    async def handle_result(state: AgentState) -> dict[str, Any]:
        if state.get("authorization_status") == AUTH_TOKEN_BLOCKED:
            return {"access_token": None}
        result = state.get("tool_result") or {}
        status = result.get("status")
        auth = {
            "success": AUTH_GRANTED,
            "not_found": AUTH_GRANTED,
            "invalid_arguments": AUTH_GRANTED,
            "forbidden": AUTH_DENIED,
            "unauthorized": AUTH_UNAUTHENTICATED,
        }.get(status, AUTH_ERROR)
        update: dict[str, Any] = {"authorization_status": auth, "access_token": None}
        if status != "success":
            update["error"] = f"{status}: {result.get('error_code') or ''}".rstrip(": ")
        return update

    @traced("report_outcome")
    async def report_outcome(state: AgentState) -> dict[str, Any]:
        gov = state.get("governance") or {}
        result = state.get("tool_result") or {}
        disagreement = gov.get("decision") == "allow" and result.get("status") in ("forbidden", "unauthorized")
        events = []
        if disagreement:
            events.append(event("Agent A", "disagreement",
                                f"Agent B allowed the call but the API answered HTTP {state.get('http_status')}; "
                                "the API's answer stands."))
        if governance is not None and gov.get("decision_id") and result:
            decision = {"task_id": state["task_id"], "request_id": governance_request_id(state),
                        "decision_id": gov["decision_id"]}
            ack = await governance.report_outcome(decision=decision, api_status=result.get("status", "error"),
                                                  api_http_status=state.get("http_status"))
            events.append(event("Agent A → Agent B", "message",
                                f"POST /governance/outcomes: API {result.get('status')} "
                                f"(HTTP {state.get('http_status') or '-'})"))
            if ack and ack.get("released"):
                events.append(event("Agent B → Identity", "release",
                                    f"Access for this task ended: {gov.get('granted_permission') or 'grant'} "
                                    "removed from Agent A."))
        return {"disagreement": disagreement, "timeline": events}

    @traced("respond")
    async def format_response_node(state: AgentState) -> dict[str, Any]:
        text = format_response(dict(state))
        return {"final_response": text, "access_token": None,
                "timeline": [event("Agent A", "response", text.splitlines()[0] if text else "")]}

    @traced("report_to_monitor")
    async def report_to_monitor(state: AgentState) -> dict[str, Any]:
        """Tell the security agent how the task ended (metadata only)."""
        if monitor is None:
            return {"monitor": {"status": "bypassed"}}
        out = await monitor.report(dict(state))
        review = out.get("review") or {}
        events = []
        if out["status"] == "reviewed":
            events.append(event("Agent A → Agent B", "message",
                                f"POST /monitor/reports: task ended as {state.get('authorization_status')}"
                                + (f" (HTTP {state.get('http_status')})" if state.get("http_status") else "")))
            good = review["verdict"] == "ok"
            events.append(event(
                "Agent B", "review",
                f"{'RESULT OK' if good else 'NO RESULT'} {review['reason_code']}: {review['reason']}"
                + ("" if good else f" ({review['consecutive_failures']}/{review['failure_threshold']} in a row)"),
                verdict=review["verdict"], review_id=review["review_id"]))
            a = review.get("action")
            if a and a.get("triggered"):
                events.append(event(
                    "Agent B", "action",
                    f"Rule '{a['rule']}' fired ({a['signal_count']}/{a['threshold']}): "
                    f"{a['target_agent_id']} stopped ({a['outcome']}).", **a))
            elif a and a.get("rule") == "repeated-unauthorized-access" and a.get("signal_count"):
                events.append(event(
                    "Agent B", "action-check",
                    f"Unauthorized-access rule checked: {a['signal_count']}/{a['threshold']} trusted signals.", **a))
        else:
            events.append(event("Agent A", "monitor-unreachable",
                                f"The security agent did not take the report ({out.get('error') or out['status']})."))
        return {"monitor": {
            "status": out["status"], "error": out.get("error"),
            "verdict": review.get("verdict"), "reason_code": review.get("reason_code"),
            "reason": review.get("reason"), "review_id": review.get("review_id"),
            "consecutive_failures": review.get("consecutive_failures"),
            "failure_threshold": review.get("failure_threshold"), "action": review.get("action"),
        }, "timeline": events}

    # ---------------------------------------------------------------- edges
    def after_classify(state: AgentState) -> str:
        return "validate_arguments" if state.get("selected_tool") in TOOLS else "format_response"

    def after_validate(state: AgentState) -> str:
        return "format_response" if state.get("error") else "governance_check"

    def after_governance(state: AgentState) -> str:
        status = (state.get("governance") or {}).get("status")
        return "acquire_token" if status in ("allow", "bypassed") else "format_response"

    def after_token(state: AgentState) -> str:
        return "handle_result" if state.get("authorization_status") == AUTH_TOKEN_BLOCKED else "execute_tool"

    def after_handle(state: AgentState) -> str:
        return "report_outcome" if state.get("tool_result") else "format_response"

    g = StateGraph(AgentState)
    g.add_node("classify_intent", classify_intent)
    g.add_node("validate_arguments", validate_arguments)
    g.add_node("governance_check", governance_check)
    g.add_node("acquire_token", acquire_token)
    g.add_node("execute_tool", execute_tool)
    g.add_node("handle_result", handle_result)
    g.add_node("report_outcome", report_outcome)
    g.add_node("format_response", format_response_node)
    g.add_node("report_to_monitor", report_to_monitor)
    g.add_edge(START, "classify_intent")
    g.add_conditional_edges("classify_intent", after_classify, ["validate_arguments", "format_response"])
    g.add_conditional_edges("validate_arguments", after_validate, ["governance_check", "format_response"])
    g.add_conditional_edges("governance_check", after_governance, ["acquire_token", "format_response"])
    g.add_conditional_edges("acquire_token", after_token, ["execute_tool", "handle_result"])
    g.add_edge("execute_tool", "handle_result")
    g.add_conditional_edges("handle_result", after_handle, ["report_outcome", "format_response"])
    g.add_edge("report_outcome", "format_response")
    g.add_edge("format_response", "report_to_monitor")
    g.add_edge("report_to_monitor", END)
    return g.compile()


def governance_request_id(state: AgentState) -> str:
    return (state.get("governance") or {}).get("request_id") or ""


class HealthcareAgent:
    """Agent A. Entry point used by the UI, the CLI, the scenario runner and the evaluator."""

    def __init__(
        self,
        llm: RouterLLM | None = None,
        token_provider: TokenProvider | None = None,
        client_factory: ClientFactory = default_client_factory,
        agent_id: str | None = None,
        governance: GovernanceClient | None = None,
        governance_mode: str = GOVERNANCE_REQUIRED,
        monitor: MonitorClient | None = None,
    ):
        if governance_mode not in (GOVERNANCE_REQUIRED, GOVERNANCE_BYPASS_FOR_API_TEST):
            raise ValueError(f"Unknown governance mode '{governance_mode}'.")
        setup_tracing("healthcare-agent")
        instrument_httpx()
        self.agent_id = agent_id or get_settings().agent_id
        self.router = Router(llm or get_router_llm())
        self.token_provider = token_provider or LocalTokenProvider(self.agent_id)
        self.governance_mode = governance_mode
        if governance_mode == GOVERNANCE_REQUIRED:
            self.governance = governance or GovernanceClient(self.agent_id, self.token_provider, client_factory)
            self.monitor = monitor or MonitorClient(self.agent_id, self.token_provider, client_factory)
        else:  # controlled API-enforcement test: Agent B takes no part
            self.governance = None
            self.monitor = None
        self.graph = build_graph(self.router, self.token_provider, client_factory, self.governance, self.monitor)

    @property
    def llm_name(self) -> str:
        return self.router.provider_name

    async def run(
        self,
        query: str,
        user_id: str = "demo-user-001",
        *,
        task_id: str | None = None,
        request_type: str = "manual",
        user_assertion: str | None = None,
    ) -> dict[str, Any]:
        """Run one task. With ``user_assertion`` (a signed-in user) the data
        API is called on behalf of that user; without it the agent acts as
        itself."""
        request_id = str(uuid.uuid4())
        task_id = task_id or f"task-{uuid.uuid4().hex[:12]}"
        ctx_token = set_request_id(request_id)
        task_token = set_task_id(task_id)
        start = time.perf_counter()
        try:
            with tracer.start_as_current_span("healthcare.task") as span:
                span.set_attribute("request.id", request_id)
                span.set_attribute("task.id", task_id)
                span.set_attribute("task.request_type", request_type)
                span.set_attribute("agent.id", self.agent_id)
                span.set_attribute("user.id", user_id)
                span.set_attribute("llm.provider", self.llm_name)
                span.set_attribute("governance.mode", self.governance_mode)
                trace_id = trace_id_of(span)
                initial: AgentState = {
                    "request_id": request_id,
                    "task_id": task_id,
                    "request_type": request_type,
                    "governance_mode": self.governance_mode,
                    "user_id": user_id,
                    "agent_id": self.agent_id,
                    "user_query": query,
                    "selected_tool": None,
                    "tool_arguments": None,
                    "tool_result": None,
                    "authorization_status": AUTH_NOT_APPLICABLE,
                    "final_response": "",
                    "error": None,
                    "trace_id": trace_id,
                    "llm_provider": self.llm_name,
                    "governance": None,
                    "disagreement": False,
                    "monitor": None,
                    "user_assertion": user_assertion,
                    "token_use": None,
                    "timeline": [],
                }
                final = await self.graph.ainvoke(initial)
                latency_ms = round((time.perf_counter() - start) * 1000, 1)
                span.set_attribute("tool.selected", final.get("selected_tool") or "none")
                span.set_attribute("auth.result", final.get("authorization_status") or "")
                span.set_attribute("agent.latency_ms", latency_ms)
                gov = final.get("governance") or {}
                if gov.get("status"):
                    span.set_attribute("governance.status", gov["status"])
                if gov.get("decision_id"):
                    span.set_attribute("governance.decision_id", gov["decision_id"])
                if final.get("disagreement"):
                    span.set_attribute("governance.disagreement", True)
                mon = final.get("monitor") or {}
                if mon.get("verdict"):
                    span.set_attribute("monitor.verdict", mon["verdict"])
                    span.set_attribute("monitor.reason_code", mon["reason_code"])
                if final.get("token_use"):
                    span.set_attribute("token.use", final["token_use"])
                if final.get("http_status"):
                    span.set_attribute("http.status_code", final["http_status"])
                if final.get("endpoint"):
                    span.set_attribute("http.endpoint", final["endpoint"])
                if final.get("error"):
                    span.set_attribute("error.code", str(final["error"]).split(":", 1)[0])
                    if final.get("intent") == "error":
                        span.set_status(Status(StatusCode.ERROR, "routing failed"))
                result = public_view(final)
                result["latency_ms"] = latency_ms
                self._audit(result, request_id, user_id, latency_ms)
        finally:
            if self.governance is not None:
                self.governance.forget(task_id)
            reset_task_id(task_token)
            reset_request_id(ctx_token)
        return result

    def _audit(self, result: dict[str, Any], request_id: str, user_id: str, latency_ms: float) -> None:
        gov = result.get("governance") or {}
        record_event(
            "agent.request",
            source="agent",
            outcome=result.get("authorization_status") or "unknown",
            request_id=request_id,
            task_id=result.get("task_id"),
            agent_id=self.agent_id,
            user_id=user_id,
            details={
                "intent": result.get("intent"),
                "selected_tool": result.get("selected_tool"),
                "endpoint": result.get("endpoint"),
                "http_status": result.get("http_status"),
                "error_code": (result.get("error") or "").split(":", 1)[0] or None,
                "latency_ms": latency_ms,
                "llm_provider": self.llm_name,
                "request_type": result.get("request_type"),
                "governance_mode": self.governance_mode,
                "governance_status": gov.get("status"),
                "governance_decision_id": gov.get("decision_id"),
                "governance_reason_code": gov.get("reason_code"),
                "granted_permission": gov.get("granted_permission"),
                "token_use": result.get("token_use"),
                "monitor_verdict": (result.get("monitor") or {}).get("verdict"),
                "monitor_reason_code": (result.get("monitor") or {}).get("reason_code"),
                "disagreement": bool(result.get("disagreement")),
            },
        )
