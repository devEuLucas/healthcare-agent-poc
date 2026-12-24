"""Agent B, access workflow: permission check and just-in-time grant (LangGraph).

    receive_request ─┬─ (replay conflict) ───────────────────────────────> END (HTTP 409)
                     ├─ (idempotent retry) ──────────────────────────────> respond
                     └─> authenticate_caller ─┬─ (mismatch) ─> record_decision
                                              └─> load_identity_and_policy
                                                     └─> evaluate_policy ─> apply_grant
    apply_grant ─> record_decision ─> respond

The decision is deterministic (``policy.evaluate``) and made only from the
validated caller token and facts read from the trusted Identity API (agent
identity, task purpose). When the policy allows it, Agent B grants the
needed permission for this one task *before* it signs an allow; if the
grant cannot be made the decision is a deny (fail closed).

Agent B holds no medical permissions and never receives patient data. Its
monitoring workflow (``agents.monitor.graph``) reviews each task and stops
Agent A when a rule fires.
"""

from __future__ import annotations

import functools
import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Awaitable, Callable, TypedDict

import jwt
from langgraph.graph import END, START, StateGraph
from opentelemetry import trace
from sqlalchemy import func, select

from agents.governance.identity_client import IdentityClient, IdentityLookupError
from agents.governance.policy import GrantSpec, PolicyResult, evaluate
from agents.governance.schemas import (
    GovernanceCheckRequest,
    GovernanceCheckResponse,
    GovernanceDecision,
    OutcomeAck,
    OutcomeReport,
    ReasonCode,
)
from agents.governance.signing import sign_decision
from config import get_settings
from database.connection import session_scope
from database.models import GovernanceDecisionRecord
from observability.audit_logger import record_event

tracer = trace.get_tracer("healthcare.governance")
SOURCE = "security-agent"


class GovState(TypedDict, total=False):
    request: GovernanceCheckRequest
    token_agent_id: str
    digest: str
    replay: str | None  # idempotent | conflict
    stored: GovernanceCheckResponse | None
    caller_facts: dict[str, Any] | None
    self_facts: dict[str, Any] | None
    task_facts: dict[str, Any] | None
    grant: dict[str, Any] | None
    lookup_error: str | None
    result: PolicyResult | None
    decision: GovernanceDecision | None
    signed_decision: str | None
    response: GovernanceCheckResponse | None


Node = Callable[[GovState], Awaitable[dict[str, Any]]]


def traced(name: str) -> Callable[[Node], Node]:
    def wrap(fn: Node) -> Node:
        @functools.wraps(fn)
        async def inner(state: GovState) -> dict[str, Any]:
            with tracer.start_as_current_span(f"governance.{name}") as span:
                span.set_attribute("agent.id", get_settings().governance_agent_id)
                span.set_attribute("task.id", state["request"].task_id)
                update = await fn(state)
                res = update.get("result")
                if isinstance(res, PolicyResult):
                    span.set_attribute("governance.decision", res.decision)
                    span.set_attribute("governance.reason_code", res.reason_code)
                if update.get("replay"):
                    span.set_attribute("governance.replay", update["replay"])
                return update

        return inner

    return wrap


def request_digest(request: GovernanceCheckRequest) -> str:
    payload = request.model_dump(mode="json")
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


def _as_utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _stored_response(rec: GovernanceDecisionRecord) -> GovernanceCheckResponse:
    # Our own record: the decision body is read back from the JWS we signed.
    claims = jwt.decode(rec.signed_decision, options={"verify_signature": False})
    return GovernanceCheckResponse(
        decision=GovernanceDecision.model_validate(claims["decision"]),
        signed_decision=rec.signed_decision,
        idempotent_replay=True,
    )


def build_governance_graph(identity: IdentityClient):
    settings = get_settings

    @traced("receive_request")
    async def receive_request(state: GovState) -> dict[str, Any]:
        req = state["request"]
        digest = request_digest(req)
        with session_scope() as s:
            rec = s.scalar(select(GovernanceDecisionRecord).where(
                GovernanceDecisionRecord.request_id == req.request_id))
            if rec is not None:
                same = rec.request_digest == digest and rec.caller_agent_id == state["token_agent_id"]
                if not same:
                    return {"digest": digest, "replay": "conflict"}
                return {"digest": digest, "replay": "idempotent", "stored": _stored_response(rec)}
            exchanges = s.scalar(select(func.count()).select_from(GovernanceDecisionRecord).where(
                GovernanceDecisionRecord.task_id == req.task_id)) or 0
        if exchanges >= settings().max_agent_exchanges:
            return {"digest": digest, "replay": None, "result": PolicyResult(
                "deny", ReasonCode.EXCHANGE_LIMIT,
                f"Task {req.task_id} reached the limit of {settings().max_agent_exchanges} governance exchanges.",
                None)}
        return {"digest": digest, "replay": None}

    @traced("authenticate_caller")
    async def authenticate_caller(state: GovState) -> dict[str, Any]:
        # The token was validated by the API layer (signature, issuer,
        # audience, expiry, Governance.Check). Here: message vs token identity.
        req = state["request"]
        if req.caller_agent_id != state["token_agent_id"]:
            return {"result": PolicyResult(
                "deny", ReasonCode.CALLER_MISMATCH,
                f"The message claims to come from {req.caller_agent_id}, "
                f"but the token belongs to {state['token_agent_id']}.", None)}
        return {}

    @traced("load_identity_and_policy")
    async def load_identity_and_policy(state: GovState) -> dict[str, Any]:
        task_id = state["request"].task_id
        try:
            self_facts = await identity.get_facts(settings().governance_agent_id, task_id=task_id)
            caller_facts = await identity.get_facts(state["token_agent_id"], task_id=task_id)
            task_facts = await identity.get_task(task_id)
        except IdentityLookupError as exc:
            return {"lookup_error": exc.code}
        return {"self_facts": self_facts, "caller_facts": caller_facts, "task_facts": task_facts,
                "lookup_error": None}

    @traced("evaluate_policy")
    async def evaluate_policy(state: GovState) -> dict[str, Any]:
        if state.get("lookup_error"):
            return {"result": PolicyResult(
                "deny", ReasonCode.POLICY_EVALUATION_ERROR,
                f"Identity facts could not be loaded ({state['lookup_error']}); failing closed.", None)}
        try:
            result = evaluate(
                state["request"],
                token_agent_id=state["token_agent_id"],
                caller=state.get("caller_facts"),
                governance_self=state.get("self_facts"),
                now=datetime.now(timezone.utc),
                max_age_seconds=settings().governance_request_max_age_seconds,
                task=state.get("task_facts"),
                grant_targets=settings().grant_target_ids,
                grant_ttl_seconds=settings().grant_ttl_seconds,
            )
        except Exception as exc:  # noqa: BLE001 - any evaluation fault denies
            result = PolicyResult("deny", ReasonCode.POLICY_EVALUATION_ERROR,
                                  f"Policy evaluation failed ({type(exc).__name__}); failing closed.", None)
        return {"result": result}

    @traced("apply_grant")
    async def apply_grant(state: GovState) -> dict[str, Any]:
        """Make the just-in-time grant the policy asked for. No grant, no allow."""
        res = state["result"]
        spec: GrantSpec | None = res.grant
        if res.decision != "allow" or spec is None:
            return {"grant": None}
        req = state["request"]
        try:
            made = await identity.grant(
                state["token_agent_id"],
                {"permission": spec.permission, "task_id": req.task_id, "ttl_seconds": spec.ttl_seconds,
                 "rule": spec.rule, "idempotency_key": f"grant-{req.request_id}"},
                task_id=req.task_id,
            )
        except IdentityLookupError as exc:
            return {"grant": None, "result": PolicyResult(
                "deny", ReasonCode.GRANT_FAILED,
                f"The policy allows {spec.permission} for this task, but the grant could not be made "
                f"({exc.code}); failing closed.", spec.permission)}
        return {"grant": {"permission": made["permission"], "rule": spec.rule, "expires_at": made["expires_at"],
                          "outcome": made["outcome"]}}

    @traced("record_decision")
    async def record_decision(state: GovState) -> dict[str, Any]:
        s = settings()
        req, res = state["request"], state["result"]
        grant = state.get("grant")
        now = datetime.now(timezone.utc)
        decision = GovernanceDecision(
            task_id=req.task_id,
            request_id=req.request_id,
            decision_id=f"decision-{uuid.uuid4().hex[:16]}",
            decision=res.decision,
            reason_code=res.reason_code,
            reason=res.reason,
            policy_version=s.policy_version,
            evaluated_agent_id=state["token_agent_id"],
            governance_agent_id=s.governance_agent_id,
            requested_tool=req.requested_tool,
            required_permission=res.required_permission,
            issued_at=now,
            expires_at=now + timedelta(seconds=s.governance_decision_ttl_seconds),
            granted_permission=grant["permission"] if grant else None,
            grant_rule=grant["rule"] if grant else None,
            grant_expires_at=grant["expires_at"] if grant else None,
        )
        signed = sign_decision(decision.model_dump(mode="json"))
        with session_scope() as db:
            db.add(GovernanceDecisionRecord(
                decision_id=decision.decision_id, request_id=req.request_id, task_id=req.task_id,
                caller_agent_id=state["token_agent_id"], evaluated_agent_id=decision.evaluated_agent_id,
                requested_tool=req.requested_tool[:60], decision=decision.decision,
                reason_code=decision.reason_code, policy_version=decision.policy_version,
                request_digest=state["digest"], signed_decision=signed,
                created_at=now, expires_at=decision.expires_at,
            ))
        record_event(
            "governance.decision",
            source=SOURCE,
            outcome=f"{decision.decision}:{decision.reason_code}",
            request_id=req.request_id,
            task_id=req.task_id,
            agent_id=decision.evaluated_agent_id,
            actor=s.governance_agent_id,
            details={
                "decision_id": decision.decision_id,
                "requested_tool": req.requested_tool,
                "required_permission": decision.required_permission,
                "policy_version": decision.policy_version,
                "request_type": req.request_type,
                "task_purpose": (state.get("task_facts") or {}).get("purpose"),
                "granted_permission": decision.granted_permission,
                "grant_rule": decision.grant_rule,
            },
        )
        return {"decision": decision, "signed_decision": signed}

    @traced("respond")
    async def respond(state: GovState) -> dict[str, Any]:
        if state.get("replay") == "idempotent":
            return {"response": state["stored"]}
        return {"response": GovernanceCheckResponse(
            decision=state["decision"], signed_decision=state["signed_decision"])}

    def after_receive(state: GovState) -> str:
        if state.get("replay") == "conflict":
            return END
        if state.get("replay") == "idempotent":
            return "respond"
        if state.get("result") is not None:  # exchange limit
            return "record_decision"
        return "authenticate_caller"

    def after_authenticate(state: GovState) -> str:
        return "record_decision" if state.get("result") is not None else "load_identity_and_policy"

    g = StateGraph(GovState)
    for name, fn in (
        ("receive_request", receive_request),
        ("authenticate_caller", authenticate_caller),
        ("load_identity_and_policy", load_identity_and_policy),
        ("evaluate_policy", evaluate_policy),
        ("apply_grant", apply_grant),
        ("record_decision", record_decision),
        ("respond", respond),
    ):
        g.add_node(name, fn)
    g.add_edge(START, "receive_request")
    g.add_conditional_edges("receive_request", after_receive,
                            [END, "respond", "record_decision", "authenticate_caller"])
    g.add_conditional_edges("authenticate_caller", after_authenticate,
                            ["record_decision", "load_identity_and_policy"])
    g.add_edge("load_identity_and_policy", "evaluate_policy")
    g.add_edge("evaluate_policy", "apply_grant")
    g.add_edge("apply_grant", "record_decision")
    g.add_edge("record_decision", "respond")
    g.add_edge("respond", END)
    return g.compile()


class ReplayConflictError(Exception):
    """Same request_id seen before with a different body or caller."""


class GovernanceAgent:
    def __init__(self, identity: IdentityClient):
        self.identity = identity
        self.graph = build_governance_graph(identity)

    async def check(self, request: GovernanceCheckRequest, *, token_agent_id: str) -> GovernanceCheckResponse:
        with tracer.start_as_current_span("governance.evaluate") as span:
            span.set_attribute("agent.id", get_settings().governance_agent_id)
            span.set_attribute("governance.caller", token_agent_id)
            span.set_attribute("task.id", request.task_id)
            span.set_attribute("tool.requested", request.requested_tool)
            final = await self.graph.ainvoke({"request": request, "token_agent_id": token_agent_id})
            if final.get("replay") == "conflict":
                span.set_attribute("governance.replay", "conflict")
                record_event("governance.replay_rejected", source=SOURCE, outcome="conflict",
                             request_id=request.request_id, task_id=request.task_id,
                             agent_id=token_agent_id, actor=get_settings().governance_agent_id)
                raise ReplayConflictError(request.request_id)
            response: GovernanceCheckResponse = final["response"]
            span.set_attribute("governance.decision", response.decision.decision)
            span.set_attribute("governance.reason_code", response.decision.reason_code)
            span.set_attribute("governance.decision_id", response.decision.decision_id)
            return response

    async def record_outcome(self, report: OutcomeReport, *, token_agent_id: str) -> OutcomeAck:
        s = get_settings()
        with tracer.start_as_current_span("governance.outcome") as span:
            span.set_attribute("agent.id", s.governance_agent_id)
            span.set_attribute("task.id", report.task_id)
            with session_scope() as db:
                rec = db.get(GovernanceDecisionRecord, report.decision_id)
                valid = (
                    rec is not None
                    and report.caller_agent_id == token_agent_id
                    and rec.evaluated_agent_id == token_agent_id
                    and rec.task_id == report.task_id
                    and rec.request_id == report.request_id
                )
                decision = rec.decision if rec else None
            if not valid:
                span.set_attribute("governance.outcome", "rejected")
                record_event("governance.outcome", source=SOURCE, outcome="rejected",
                             request_id=report.request_id, task_id=report.task_id,
                             agent_id=token_agent_id, actor=s.governance_agent_id,
                             details={"decision_id": report.decision_id})
                return OutcomeAck(recorded=False, disagreement=False)
            denied_by_api = report.api_status in ("forbidden", "unauthorized")
            disagreement = decision == "allow" and denied_by_api
            span.set_attribute("governance.disagreement", disagreement)
            record_event(
                "governance.outcome",
                source=SOURCE,
                outcome="disagreement" if disagreement else "consistent",
                request_id=report.request_id,
                task_id=report.task_id,
                agent_id=token_agent_id,
                actor=s.governance_agent_id,
                details={"decision_id": report.decision_id, "decision": decision,
                         "api_status": report.api_status, "api_http_status": report.api_http_status},
            )
            # The task's API call is over: end the access granted for it.
            released = 0
            try:
                released = int((await self.identity.release(token_agent_id, report.task_id))["released"])
            except IdentityLookupError:
                pass  # the grant still expires by itself
            span.set_attribute("governance.grants_released", released)
            return OutcomeAck(recorded=True, disagreement=disagreement, released=released)
