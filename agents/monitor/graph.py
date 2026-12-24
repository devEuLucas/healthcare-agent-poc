"""Agent B, monitoring workflow: task review and automatic stop (LangGraph).

    receive_report ─┬─ (already reviewed) ───────────────────────────> respond
                    └─> authenticate ─┬─ (rejected) ─────────────────> END (HTTP 403)
                                      └─> collect_evidence ─> assess_work
    assess_work ─> record_review ─> enforce_rules ─> respond

For every task the worker agent finishes, Agent B checks the worker's report
against what trusted services recorded, gives a verdict (result / no
result) and, when a rule fires, stops the worker. A background sweep also
catches a worker that never reports (deadline) and repeated unauthorized
access. Nothing here needs a human, and no LLM is involved.

Agent B holds no medical permissions and never receives patient data. Its
access workflow (``agents.governance.graph``) decides and grants access.
"""

from __future__ import annotations

import functools
import uuid
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, TypedDict

from langgraph.graph import END, START, StateGraph
from opentelemetry import trace
from sqlalchemy import select

from agents.governance.identity_client import IdentityClient, IdentityLookupError
from agents.monitor.actions import (
    RULE_DEADLINE,
    RULE_NO_RESULTS,
    RULE_UNAUTHORIZED,
    SOURCE,
    signal_total,
    stop_if,
)
from agents.monitor.assessment import Assessment, assess
from agents.monitor.schemas import MonitorAction, ReviewCode, ReviewResponse, TaskReport, Verdict
from config import get_settings
from database.connection import session_scope
from database.models import TaskReview
from observability.audit_logger import record_event
from security.permissions import Permission

tracer = trace.get_tracer("healthcare.monitor")


class MonitorState(TypedDict, total=False):
    report: TaskReport
    token_agent_id: str
    stored: ReviewResponse | None
    rejected: str | None
    target_facts: dict[str, Any] | None
    evidence: dict[str, Any] | None
    lookup_error: str | None
    assessment: Assessment | None
    review_id: str | None
    consecutive_failures: int
    action: MonitorAction | None
    response: ReviewResponse | None


Node = Callable[[MonitorState], Awaitable[dict[str, Any]]]


class ReportRejectedError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def traced(name: str) -> Callable[[Node], Node]:
    def wrap(fn: Node) -> Node:
        @functools.wraps(fn)
        async def inner(state: MonitorState) -> dict[str, Any]:
            with tracer.start_as_current_span(f"monitor.{name}") as span:
                span.set_attribute("agent.id", get_settings().monitor_agent_id)
                span.set_attribute("task.id", state["report"].task_id)
                update = await fn(state)
                a = update.get("assessment")
                if isinstance(a, Assessment):
                    span.set_attribute("monitor.verdict", a.verdict)
                    span.set_attribute("monitor.reason_code", a.reason_code)
                return update

        return inner

    return wrap


def _as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def consecutive_failures(agent_id: str, since: datetime | None) -> int:
    """How many of the agent's most recent reviews in a row are 'no result'
    (only reviews made after its last status change count)."""
    with session_scope() as db:
        rows = db.scalars(select(TaskReview).where(TaskReview.agent_id == agent_id)
                          .order_by(TaskReview.created_at.desc(), TaskReview.review_id)).all()
        count = 0
        for r in rows:
            if since is not None and _as_utc(r.created_at) <= since:
                break
            if r.verdict != Verdict.NO_RESULT:
                break
            count += 1
        return count


def reviewed_task_ids(task_ids: list[str]) -> set[str]:
    if not task_ids:
        return set()
    with session_scope() as db:
        return set(db.scalars(select(TaskReview.task_id).where(TaskReview.task_id.in_(task_ids))).all())


def _parse(ts: str | None) -> datetime | None:
    return _as_utc(datetime.fromisoformat(ts)) if ts else None


def build_monitor_graph(identity: IdentityClient):
    settings = get_settings

    def _response(rev: TaskReview, reason: str, failures: int, action: MonitorAction | None,
                  replay: bool = False) -> ReviewResponse:
        s = settings()
        return ReviewResponse(
            review_id=rev.review_id, task_id=rev.task_id, reviewed_agent_id=rev.agent_id,
            monitor_agent_id=s.monitor_agent_id, verdict=rev.verdict, reason_code=rev.reason_code,
            reason=reason, consecutive_failures=failures, failure_threshold=s.monitor_failure_threshold,
            action=action, idempotent_replay=replay,
        )

    @traced("receive_report")
    async def receive_report(state: MonitorState) -> dict[str, Any]:
        report = state["report"]
        with session_scope() as db:
            rev = db.scalar(select(TaskReview).where(TaskReview.task_id == report.task_id))
            if rev is None:
                return {"stored": None}
            if rev.agent_id != state["token_agent_id"]:
                return {"rejected": "task_reviewed_for_another_agent"}
            # One review per task: a repeated report changes nothing and is not counted again.
            return {"stored": _response(rev, "This task was already reviewed.", 0, None, replay=True)}

    @traced("authenticate")
    async def authenticate(state: MonitorState) -> dict[str, Any]:
        s = settings()
        report = state["report"]
        if report.caller_agent_id != state["token_agent_id"]:
            return {"rejected": "caller_mismatch"}
        try:
            me = await identity.get_facts(s.monitor_agent_id, task_id=report.task_id)
            target = await identity.get_facts(state["token_agent_id"], task_id=report.task_id)
        except IdentityLookupError as exc:
            return {"rejected": f"identity_lookup_failed:{exc.code}"}
        if (not me or me.get("status") != "active"
                or Permission.MONITOR_REVIEW.value not in me.get("permissions", [])):
            return {"rejected": "monitor_not_authorized"}
        if target is None:
            return {"rejected": "unknown_agent"}
        return {"target_facts": target}

    @traced("collect_evidence")
    async def collect_evidence(state: MonitorState) -> dict[str, Any]:
        report = state["report"]
        try:
            return {"evidence": await identity.get_evidence(state["token_agent_id"], report.task_id),
                    "lookup_error": None}
        except IdentityLookupError as exc:
            return {"evidence": {}, "lookup_error": exc.code}

    @traced("assess_work")
    async def assess_work(state: MonitorState) -> dict[str, Any]:
        # Without evidence nothing the worker claims can be confirmed.
        return {"assessment": assess(state["report"], state.get("evidence") or {})}

    @traced("record_review")
    async def record_review(state: MonitorState) -> dict[str, Any]:
        s = settings()
        report, a = state["report"], state["assessment"]
        review_id = f"review-{uuid.uuid4().hex[:16]}"
        with session_scope() as db:
            db.add(TaskReview(review_id=review_id, task_id=report.task_id, agent_id=state["token_agent_id"],
                              verdict=a.verdict, reason_code=a.reason_code, reported=True,
                              created_at=datetime.now(timezone.utc)))
        since = _parse((state.get("target_facts") or {}).get("status_changed_at"))
        failures = consecutive_failures(state["token_agent_id"], since)
        record_event(
            "monitor.review",
            source=SOURCE,
            outcome=f"{a.verdict}:{a.reason_code}",
            task_id=report.task_id,
            agent_id=state["token_agent_id"],
            actor=s.monitor_agent_id,
            details={"review_id": review_id, "intent": report.intent, "selected_tool": report.selected_tool,
                     "authorization_status": report.authorization_status,
                     "api_http_status": report.api_http_status, "consecutive_failures": failures,
                     "evidence": state.get("evidence") or None},
        )
        return {"review_id": review_id, "consecutive_failures": failures}

    @traced("enforce_rules")
    async def enforce_rules(state: MonitorState) -> dict[str, Any]:
        s = settings()
        agent_id = state["token_agent_id"]
        task_id = state["report"].task_id
        facts = state.get("target_facts") or {}
        changed = facts.get("status_changed_at")
        failures = state.get("consecutive_failures", 0)
        action = await stop_if(
            identity, agent_id, rule=RULE_NO_RESULTS, count=failures, threshold=s.monitor_failure_threshold,
            reason=f"{failures} tasks in a row without a result (threshold {s.monitor_failure_threshold}).",
            status_changed_at=changed, task_id=task_id,
        )
        if action is not None and not action.triggered and agent_id in s.quarantine_target_ids:
            try:
                signals = await identity.get_signals(agent_id, s.quarantine_window_seconds, task_id=task_id)
            except IdentityLookupError:
                signals = None
            if signals is not None:
                count = signal_total(signals)
                denial = await stop_if(
                    identity, agent_id, rule=RULE_UNAUTHORIZED, count=count, threshold=s.quarantine_threshold,
                    reason=f"{count} trusted unauthorized-access signals within {s.quarantine_window_seconds} s "
                           f"(threshold {s.quarantine_threshold}).",
                    status_changed_at=changed, task_id=task_id,
                )
                if denial is not None and (denial.triggered or state["assessment"].verdict == Verdict.OK):
                    action = denial
        return {"action": action}

    @traced("respond")
    async def respond(state: MonitorState) -> dict[str, Any]:
        if state.get("stored") is not None:
            return {"response": state["stored"]}
        s = settings()
        a = state["assessment"]
        return {"response": ReviewResponse(
            review_id=state["review_id"], task_id=state["report"].task_id,
            reviewed_agent_id=state["token_agent_id"], monitor_agent_id=s.monitor_agent_id,
            verdict=a.verdict, reason_code=a.reason_code, reason=a.reason,
            consecutive_failures=state.get("consecutive_failures", 0),
            failure_threshold=s.monitor_failure_threshold, action=state.get("action"),
        )}

    def after_receive(state: MonitorState) -> str:
        if state.get("rejected"):
            return END
        return "respond" if state.get("stored") is not None else "authenticate"

    def after_authenticate(state: MonitorState) -> str:
        return END if state.get("rejected") else "collect_evidence"

    g = StateGraph(MonitorState)
    for name, fn in (
        ("receive_report", receive_report),
        ("authenticate", authenticate),
        ("collect_evidence", collect_evidence),
        ("assess_work", assess_work),
        ("record_review", record_review),
        ("enforce_rules", enforce_rules),
        ("respond", respond),
    ):
        g.add_node(name, fn)
    g.add_edge(START, "receive_report")
    g.add_conditional_edges("receive_report", after_receive, [END, "respond", "authenticate"])
    g.add_conditional_edges("authenticate", after_authenticate, [END, "collect_evidence"])
    g.add_edge("collect_evidence", "assess_work")
    g.add_edge("assess_work", "record_review")
    g.add_edge("record_review", "enforce_rules")
    g.add_edge("enforce_rules", "respond")
    g.add_edge("respond", END)
    return g.compile()


class MonitorAgent:
    def __init__(self, identity: IdentityClient):
        self.identity = identity
        self.graph = build_monitor_graph(identity)

    async def review(self, report: TaskReport, *, token_agent_id: str) -> ReviewResponse:
        s = get_settings()
        with tracer.start_as_current_span("monitor.review") as span:
            span.set_attribute("agent.id", s.monitor_agent_id)
            span.set_attribute("monitor.reviewed_agent", token_agent_id)
            span.set_attribute("task.id", report.task_id)
            final = await self.graph.ainvoke({"report": report, "token_agent_id": token_agent_id})
            if final.get("rejected"):
                span.set_attribute("monitor.rejected", final["rejected"])
                record_event("monitor.report_rejected", source=SOURCE, outcome=final["rejected"][:40],
                             task_id=report.task_id, agent_id=token_agent_id, actor=s.monitor_agent_id)
                raise ReportRejectedError(final["rejected"])
            response: ReviewResponse = final["response"]
            span.set_attribute("monitor.verdict", response.verdict)
            span.set_attribute("monitor.reason_code", response.reason_code)
            span.set_attribute("monitor.consecutive_failures", response.consecutive_failures)
            if response.action and response.action.triggered:
                span.set_attribute("monitor.stopped_agent", response.action.target_agent_id)
            return response

    async def sweep(self) -> list[MonitorAction]:
        """Periodic check that does not depend on the worker reporting.

        * a registered task past its deadline with no review: 'no result',
          and the worker is stopped (it is not delivering at all);
        * repeated unauthorized access seen by trusted services.
        """
        s = get_settings()
        actions: list[MonitorAction] = []
        for agent_id in sorted(s.quarantine_target_ids):
            try:
                watch = await self.identity.watch(agent_id, s.quarantine_window_seconds)
            except IdentityLookupError:
                continue  # nothing can be decided without trusted facts
            if watch.get("status") != "active":
                continue
            changed = watch.get("status_changed_at")
            overdue = watch.get("overdue") or []
            done = reviewed_task_ids([t["task_id"] for t in overdue])
            missed = [t for t in overdue if t["task_id"] not in done]
            for t in missed:
                review_id = f"review-{uuid.uuid4().hex[:16]}"
                with session_scope() as db:
                    db.add(TaskReview(review_id=review_id, task_id=t["task_id"], agent_id=agent_id,
                                      verdict=Verdict.NO_RESULT, reason_code=ReviewCode.DEADLINE_MISSED,
                                      reported=False, created_at=datetime.now(timezone.utc)))
                record_event("monitor.review", source=SOURCE,
                             outcome=f"{Verdict.NO_RESULT}:{ReviewCode.DEADLINE_MISSED}",
                             task_id=t["task_id"], agent_id=agent_id, actor=s.monitor_agent_id,
                             details={"review_id": review_id, "deadline_at": t["deadline_at"],
                                      "purpose": t["purpose"]})
            action = None
            if missed:
                with tracer.start_as_current_span("monitor.sweep") as span:
                    span.set_attribute("agent.id", s.monitor_agent_id)
                    span.set_attribute("monitor.missed_deadlines", len(missed))
                    action = await stop_if(
                        self.identity, agent_id, rule=RULE_DEADLINE, count=len(missed), threshold=1,
                        reason=f"{len(missed)} registered task(s) had no result by the deadline "
                               f"(first: {missed[0]['task_id']}).",
                        status_changed_at=changed, task_id=missed[0]["task_id"],
                    )
            if action is None or not action.triggered:
                count = signal_total(watch["signals"])
                if count >= s.quarantine_threshold:
                    action = await stop_if(
                        self.identity, agent_id, rule=RULE_UNAUTHORIZED, count=count,
                        threshold=s.quarantine_threshold,
                        reason=f"{count} trusted unauthorized-access signals within "
                               f"{s.quarantine_window_seconds} s (threshold {s.quarantine_threshold}).",
                        status_changed_at=changed, task_id=None,
                    )
            if action is not None:
                actions.append(action)
        return actions
