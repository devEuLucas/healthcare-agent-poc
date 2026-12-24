"""Agent A <-> Agent B communication: the normal governed path, retries,
timeouts, malformed / forged / expired decisions, loop limits, task
correlation, and a governance-vs-API disagreement."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from agent.graph import HealthcareAgent
from agent.llm_provider import RuleBasedRouterLLM
from agents.governance.signing import sign_decision
from automation.scenario_runner import _forged_decision
from observability.audit_logger import events_for_task, recent_events
from security import lifecycle
from security.lifecycle import BASELINE_AGENT_ID
from security.token_provider import LocalTokenProvider, TokenProvider

from automation.scenario_runner import _override
from tests.conftest import all_apps, make_asgi_factory


def agent_with(settings, calls, handler, **kw) -> HealthcareAgent:
    """Agent A whose governance calls go to ``handler``; everything else in-process."""
    base = make_asgi_factory(all_apps(settings), calls)
    faulty = _override(make_asgi_factory(all_apps(settings)), settings.governance_api_url, handler,
                       path_prefix="/governance/")

    def factory(base_url, timeout):
        if base_url == settings.governance_api_url:
            async def record(request):
                calls.append(str(request.url))
            client = faulty(base_url, timeout)
            client.event_hooks = {"request": [record]}
            return client
        return base(base_url, timeout)

    return HealthcareAgent(llm=RuleBasedRouterLLM(), client_factory=factory, **kw)


def api_calls(calls, settings):
    return [c for c in calls if c.startswith((settings.doctor_api_url, settings.patient_api_url))]


# ---------------------------------------------------------------- normal path
async def test_allowed_task_full_conversation(governed_agent, calls, settings):
    r = await governed_agent.run("Find an available cardiologist", task_id="task-a2a-001", request_type="autonomous")
    assert r["governance"]["decision"] == "allow" and r["http_status"] == 200
    assert r["authorization_status"] == "granted" and "Sarah Miller" in r["final_response"]
    paths = [c.split("/", 3)[-1].split("?")[0] for c in calls]
    assert paths == ["governance/check", "api/doctors/availability", "governance/outcomes", "monitor/reports"]
    kinds = [(e["actor"], e["kind"]) for e in r["timeline"]]
    assert ("Agent A → Agent B", "message") in kinds and ("Agent B", "decision") in kinds
    assert ("Agent A", "response") in kinds
    assert kinds[-2:] == [("Agent A → Agent B", "message"), ("Agent B", "review")]  # the monitor has the last word
    assert r["monitor"]["verdict"] == "ok" and r["monitor"]["reason_code"] == "RESULT_VERIFIED"


async def test_denied_task_makes_no_patient_api_call(governed_agent, calls, settings):
    r = await governed_agent.run("Show patient P001's history")
    assert r["authorization_status"] == "governance_denied" and r["http_status"] is None
    assert r["governance"]["reason_code"] == "MISSING_PERMISSION"
    assert api_calls(calls, settings) == []
    assert "John Smith" not in r["final_response"] and "Patients.Read" in r["final_response"]
    assert r["governance"]["decision_id"] in r["final_response"]


async def test_task_audit_is_correlated_across_agents_and_apis(governed_agent):
    r = await governed_agent.run("Find an available cardiologist", task_id="task-corr-001")
    events = events_for_task("task-corr-001")
    sources = {e["source"] for e in events}
    assert {"security-agent", "identity-api", "doctor-api", "agent", "local-identity"} <= sources
    assert all(e["task_id"] == "task-corr-001" for e in events)
    dumped = json.dumps(events)
    assert "eyJ" not in dumped and "Heart Center" not in dumped  # no tokens, no record contents
    decision = next(e for e in events if e["event_type"] == "governance.decision")
    assert r["governance"]["decision_id"] in decision["details"]


async def test_clarify_and_out_of_scope_never_contact_agent_b(governed_agent, calls):
    for q in ("Is he available?", "What's the weather in London?"):
        r = await governed_agent.run(q)
        assert r["governance"] is None and r["http_status"] is None
        assert r["monitor"]["reason_code"] == "ANSWERED_WITHOUT_TOOL"
    assert all(c.endswith("/monitor/reports") for c in calls) and len(calls) == 2  # only the monitor report


async def test_disabled_agent_cannot_reach_governance_or_apis(governed_agent, calls):
    lifecycle.deactivate_agent(BASELINE_AGENT_ID, actor="pytest")
    r = await governed_agent.run("Find an available cardiologist")
    assert r["authorization_status"] == "token_blocked" and r["error"].startswith("agent_disabled")
    assert calls == []


# ---------------------------------------------------------------- failures fail closed
@pytest.mark.parametrize("exc", [httpx.ConnectError, httpx.ReadTimeout])
async def test_outage_and_timeout_fail_closed_after_bounded_retries(settings, calls, exc):
    def handler(request):
        raise exc("governance down", request=request)

    r = await agent_with(settings, calls, handler).run("Find an available cardiologist")
    assert r["authorization_status"] == "governance_unavailable"
    assert r["governance"]["attempts"] == 1 + settings.governance_max_retries
    assert api_calls(calls, settings) == []
    assert "fail closed" in r["final_response"]


async def test_transient_500_is_retried_with_same_request_id(settings, calls):
    seen: list[str] = []
    real = make_asgi_factory(all_apps(settings))

    async def handler(request):
        seen.append(json.loads(request.content)["request_id"])
        if len(seen) == 1:
            return httpx.Response(503, json={"detail": "busy"})
        async with real(settings.governance_api_url, 5) as c:
            resp = await c.post("/governance/check", content=request.content, headers=dict(request.headers))
        return httpx.Response(resp.status_code, content=resp.content, headers={"content-type": "application/json"})

    r = await agent_with(settings, calls, handler).run("Find an available cardiologist")
    assert r["governance"]["decision"] == "allow" and r["governance"]["attempts"] == 2
    assert len(set(seen)) == 1 and r["http_status"] == 200


@pytest.mark.parametrize(
    "make_body,code",
    [
        (lambda sent: {"decision": {"decision": "allow"}}, "malformed_decision"),
        (lambda sent: "not json", "malformed_decision"),
        (lambda sent: _forged_decision(sent), "invalid_signature"),
    ],
)
async def test_bad_decisions_fail_closed(settings, calls, make_body, code):
    def handler(request):
        b = make_body(json.loads(request.content))
        return httpx.Response(200, json=b) if isinstance(b, dict) else httpx.Response(200, text=b)

    r = await agent_with(settings, calls, handler).run("Show patient P001's history")
    assert r["authorization_status"] == "governance_unavailable" and code in r["error"]
    assert api_calls(calls, settings) == []


def _signed(sent, **changes):
    now = datetime.now(timezone.utc)
    d = {"task_id": sent["task_id"], "request_id": sent["request_id"], "decision_id": "decision-t0000000001",
         "decision": "allow", "reason_code": "PERMISSION_PRESENT", "reason": "test", "policy_version": "local-v1",
         "evaluated_agent_id": sent["caller_agent_id"], "governance_agent_id": "security-agent-001",
         "requested_tool": sent["requested_tool"], "required_permission": sent["required_permission"],
         "issued_at": now.isoformat(), "expires_at": (now + timedelta(seconds=60)).isoformat()}
    d.update(changes)
    return {"decision": d, "signed_decision": sign_decision(d)}


@pytest.mark.parametrize(
    "mutate,code",
    [
        (lambda sent: _signed(sent, task_id="task-other"), "decision_wrong_task"),
        (lambda sent: _signed(sent, requested_tool="doctor_tool"), "decision_wrong_tool"),
        (lambda sent: _signed(sent, issued_at=(datetime.now(timezone.utc) - timedelta(hours=1)).isoformat(),
                              expires_at=(datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()),
         "decision_expired"),
        (lambda sent: {**_signed(sent, decision="deny"), "decision": _signed(sent)["decision"]}, "decision_tampered"),
        (lambda sent: _signed(sent, evaluated_agent_id="healthcare-agent-test-001"), "wrong_audience"),
    ],
)
async def test_decision_linkage_and_integrity_are_checked(settings, calls, mutate, code):
    def handler(request):
        return httpx.Response(200, json=mutate(json.loads(request.content)))

    r = await agent_with(settings, calls, handler).run("Show patient P001's history")
    assert r["authorization_status"] == "governance_unavailable" and code in r["error"], r["error"]
    assert api_calls(calls, settings) == []


async def test_agent_a_exchange_limit_stops_loops(settings, calls, monkeypatch):
    monkeypatch.setattr(settings, "max_agent_exchanges", 1)

    def handler(request):
        return httpx.Response(503)

    r = await agent_with(settings, calls, handler).run("Find an available cardiologist")
    assert r["authorization_status"] == "governance_unavailable" and "exchange_limit" in r["error"]
    assert len([c for c in calls if "governance" in c]) == 1


class MixedProvider(TokenProvider):
    """Real governance token; a stale patient-api token issued before the grant."""

    def __init__(self, stale_patient_token):
        self.real = LocalTokenProvider(BASELINE_AGENT_ID)
        self.stale = stale_patient_token

    async def get_access_token(self, audience):
        from config import get_settings
        if audience == get_settings().patient_api_audience:
            return self.stale
        return await self.real.get_access_token(audience)


async def test_disagreement_between_governance_and_api_is_recorded(asgi_client_factory, identity, settings):
    stale = identity.issue_token(BASELINE_AGENT_ID, settings.patient_api_audience)  # roles: []
    lifecycle.grant_permission(BASELINE_AGENT_ID, "Patients.Read", actor="pytest")
    agent = HealthcareAgent(llm=RuleBasedRouterLLM(), token_provider=MixedProvider(stale),
                            client_factory=asgi_client_factory)
    r = await agent.run("Show patient P001's history", task_id="task-disagree-1")
    assert r["governance"]["decision"] == "allow" and r["http_status"] == 403
    assert r["disagreement"] is True and r["authorization_status"] == "denied"
    events = events_for_task("task-disagree-1")
    assert any(e["event_type"] == "governance.outcome" and e["outcome"] == "disagreement" for e in events)
    agent_ev = next(e for e in events if e["event_type"] == "agent.request")
    assert '"disagreement": true' in agent_ev["details"]


async def test_outcome_report_cannot_be_forged_for_another_agent(asgi_client_factory, identity, settings):
    gov = httpx.AsyncClient(transport=httpx.ASGITransport(app=all_apps(settings)[settings.governance_api_url]),
                            base_url=settings.governance_api_url)
    token = identity.issue_token(BASELINE_AGENT_ID, settings.governance_api_audience)
    r = await gov.post("/governance/outcomes", headers={"Authorization": f"Bearer {token}"},
                       json={"task_id": "task-x", "request_id": "req-x", "decision_id": "decision-unknown",
                             "caller_agent_id": BASELINE_AGENT_ID, "api_status": "forbidden", "api_http_status": 403})
    assert r.status_code == 403
    assert any(e["event_type"] == "governance.outcome" and e["outcome"] == "rejected" for e in recent_events(5))
