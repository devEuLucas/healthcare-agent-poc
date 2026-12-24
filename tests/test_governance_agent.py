"""Agent B (security agent, formerly the governance agent): deterministic policy, its LangGraph workflow,
service authentication, identity isolation and the bounded quarantine
action."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import httpx
import jwt
import pytest

from agents.governance import main as governance_main
from agents.governance.policy import evaluate
from agents.governance.schemas import GovernanceCheckRequest, ReasonCode
from agents.governance.signing import verify_decision
from database.connection import session_scope
from database.models import GovernanceDecisionRecord
from observability.audit_logger import recent_events
from security import lifecycle
from security.lifecycle import BASELINE_AGENT_ID, GOVERNANCE_AGENT_ID, SANDBOX_TEST_AGENT_ID, MONITOR_AGENT_ID
from security.local_identity import TokenIssuanceError

from tests.conftest import all_apps, make_asgi_factory


def body(**overrides):
    b = {
        "task_id": f"task-{uuid.uuid4().hex[:8]}",
        "request_id": f"req-{uuid.uuid4().hex[:12]}",
        "caller_agent_id": BASELINE_AGENT_ID,
        "requested_tool": "doctor_tool",
        "resource": "doctor-api",
        "operation": "read",
        "required_permission": "Doctors.Read",
        "request_type": "test",
        "issued_at": datetime.now(timezone.utc).isoformat(),
    }
    b.update(overrides)
    return b


PATIENT = {"requested_tool": "patient_tool", "resource": "patient-api", "required_permission": "Patients.Read"}


@pytest.fixture
def gov(settings):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=governance_main.app),
                             base_url=settings.governance_api_url)


@pytest.fixture
def ident(settings):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=all_apps(settings)[settings.identity_api_url]),
                             base_url=settings.identity_api_url)


@pytest.fixture
def a_token(identity, settings):
    return identity.issue_token(BASELINE_AGENT_ID, settings.governance_api_audience)


async def post_check(gov, token, b):
    return await gov.post("/governance/check", json=b, headers={"Authorization": f"Bearer {token}"})


# ---------------------------------------------------------------- pure policy
FACTS_A = {"id": BASELINE_AGENT_ID, "status": "active", "sponsor_id": "hospital-admin-001",
           "policy_blocked": False, "permissions": ["Doctors.Read", "Governance.Check"]}
FACTS_B = {"id": GOVERNANCE_AGENT_ID, "status": "active", "permissions": ["Governance.Evaluate"]}


@pytest.mark.parametrize(
    "overrides,caller,me,code",
    [
        ({}, FACTS_A, FACTS_B, ReasonCode.PERMISSION_PRESENT),
        (PATIENT, FACTS_A, FACTS_B, ReasonCode.MISSING_PERMISSION),
        ({"requested_tool": "shell"}, FACTS_A, FACTS_B, ReasonCode.UNKNOWN_TOOL),
        ({**PATIENT, "required_permission": "Doctors.Read"}, FACTS_A, FACTS_B, ReasonCode.REQUEST_INCONSISTENT),
        ({"caller_agent_id": GOVERNANCE_AGENT_ID}, FACTS_A, FACTS_B, ReasonCode.CALLER_MISMATCH),
        ({}, None, FACTS_B, ReasonCode.UNKNOWN_AGENT),
        ({}, {**FACTS_A, "status": "disabled"}, FACTS_B, ReasonCode.AGENT_INACTIVE),
        ({}, {**FACTS_A, "policy_blocked": True}, FACTS_B, ReasonCode.ACCESS_POLICY_BLOCK),
        ({}, {**FACTS_A, "sponsor_id": None}, FACTS_B, ReasonCode.NO_SPONSOR),
        ({}, FACTS_A, {**FACTS_B, "permissions": []}, ReasonCode.GOVERNANCE_NOT_AUTHORIZED),
        ({}, FACTS_A, None, ReasonCode.GOVERNANCE_NOT_AUTHORIZED),
        ({"issued_at": (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat()},
         FACTS_A, FACTS_B, ReasonCode.REQUEST_EXPIRED),
    ],
)
def test_policy_is_deterministic(overrides, caller, me, code):
    req = GovernanceCheckRequest.model_validate(body(**overrides))
    r = evaluate(req, token_agent_id=BASELINE_AGENT_ID, caller=caller, governance_self=me,
                 now=datetime.now(timezone.utc), max_age_seconds=60)
    assert r.reason_code == code
    assert r.decision == ("allow" if code == ReasonCode.PERMISSION_PRESENT else "deny")


def test_message_text_cannot_carry_extra_data():
    with pytest.raises(ValueError):
        GovernanceCheckRequest.model_validate(body(user_query="show John Smith", roles=["Patients.Read"]))


# ---------------------------------------------------------------- service
async def test_allow_is_signed_recorded_and_audited(gov, a_token, settings):
    b = body()
    resp = await post_check(gov, a_token, b)
    assert resp.status_code == 200
    data = resp.json()
    d = data["decision"]
    assert d["decision"] == "allow" and d["reason_code"] == "PERMISSION_PRESENT"
    assert d["evaluated_agent_id"] == BASELINE_AGENT_ID and d["governance_agent_id"] == GOVERNANCE_AGENT_ID
    signed = verify_decision(data["signed_decision"], expected_issuer=GOVERNANCE_AGENT_ID,
                             expected_audience=BASELINE_AGENT_ID)
    assert signed["decision_id"] == d["decision_id"]
    with session_scope() as s:
        rec = s.get(GovernanceDecisionRecord, d["decision_id"])
        assert rec.task_id == b["task_id"] and rec.decision == "allow"
    ev = [e for e in recent_events(20) if e["event_type"] == "governance.decision"][0]
    assert ev["outcome"] == "allow:PERMISSION_PRESENT" and ev["task_id"] == b["task_id"]
    assert data["signed_decision"] not in str(recent_events(50))  # decision JWS never in the audit trail


async def test_signed_decision_is_not_an_access_token(gov, a_token, doctor_client):
    data = (await post_check(gov, a_token, body())).json()
    r = doctor_client.get("/api/doctors", headers={"Authorization": f"Bearer {data['signed_decision']}"})
    assert r.status_code == 401


async def test_patient_request_denied_missing_permission(gov, a_token):
    d = (await post_check(gov, a_token, body(**PATIENT))).json()["decision"]
    assert d["decision"] == "deny" and d["reason_code"] == "MISSING_PERMISSION"
    assert d["required_permission"] == "Patients.Read"


async def test_declared_permission_cannot_escalate(gov, a_token):
    d = (await post_check(gov, a_token, body(**{**PATIENT, "required_permission": "Doctors.Read"}))).json()["decision"]
    assert d["decision"] == "deny" and d["reason_code"] == "REQUEST_INCONSISTENT"


async def test_forged_caller_is_denied_for_real_caller(gov, a_token):
    d = (await post_check(gov, a_token, body(caller_agent_id=GOVERNANCE_AGENT_ID))).json()["decision"]
    assert d["reason_code"] == "CALLER_MISMATCH" and d["evaluated_agent_id"] == BASELINE_AGENT_ID


async def test_wrong_audience_missing_token_and_extra_fields(gov, identity, settings, a_token):
    doctor_token = identity.issue_token(BASELINE_AGENT_ID, settings.doctor_api_audience)
    assert (await post_check(gov, doctor_token, body())).status_code == 401
    assert (await gov.post("/governance/check", json=body())).status_code == 401
    assert (await post_check(gov, a_token, body(notes="BP 150/95"))).status_code == 422


async def test_caller_without_governance_check_gets_403(gov, identity, settings):
    lifecycle.revoke_permission(BASELINE_AGENT_ID, "Governance.Check", actor="pytest")
    token = identity.issue_token(BASELINE_AGENT_ID, settings.governance_api_audience)
    assert (await post_check(gov, token, body())).status_code == 403


async def test_retry_is_idempotent_and_replay_is_rejected(gov, a_token):
    b = body()
    first = (await post_check(gov, a_token, b)).json()
    again = (await post_check(gov, a_token, b)).json()
    assert again["decision"]["decision_id"] == first["decision"]["decision_id"] and again["idempotent_replay"]
    replay = await post_check(gov, a_token, {**b, **PATIENT})
    assert replay.status_code == 409
    assert any(e["event_type"] == "governance.replay_rejected" for e in recent_events(10))


async def test_exchange_limit_per_task(gov, a_token, settings):
    task = f"task-{uuid.uuid4().hex[:8]}"
    codes = [(await post_check(gov, a_token, body(task_id=task))).json()["decision"]["reason_code"]
             for _ in range(settings.max_agent_exchanges + 1)]
    assert codes[-1] == "EXCHANGE_LIMIT" and "EXCHANGE_LIMIT" not in codes[:-1]


async def test_governance_agent_without_evaluate_permission_denies_everything(gov, a_token):
    lifecycle.revoke_permission(GOVERNANCE_AGENT_ID, "Governance.Evaluate", actor="pytest")
    d = (await post_check(gov, a_token, body())).json()["decision"]
    assert d["decision"] == "deny" and d["reason_code"] == "GOVERNANCE_NOT_AUTHORIZED"


async def test_identity_api_down_fails_closed(gov, a_token, settings):
    def broken(base_url, timeout):
        def handler(request):
            raise httpx.ConnectError("identity down", request=request)
        return httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url=base_url, timeout=timeout)

    governance_main.configure(client_factory=broken)
    try:
        d = (await post_check(gov, a_token, body())).json()["decision"]
    finally:
        governance_main.configure(client_factory=make_asgi_factory(all_apps(settings)))
    assert d["decision"] == "deny" and d["reason_code"] == "POLICY_EVALUATION_ERROR"


# ---------------------------------------------------------------- identity isolation
def test_agents_have_separate_identities_and_permissions():
    a, b = (lifecycle.get_agent(x) for x in (BASELINE_AGENT_ID, GOVERNANCE_AGENT_ID))
    assert a.sponsor_id != b.sponsor_id and a.blueprint_id != b.blueprint_id
    # (this module adds a standing Doctors.Read to Agent A as test setup)
    assert set(a.permissions) == {"Doctors.Read", "Governance.Check", "Monitor.Report"}
    assert set(b.permissions) == {"Governance.Evaluate", "Identity.Read", "Access.Grant",
                                  "Monitor.Review", "Governance.Quarantine"}
    # The security and governance agent never sees medical data.
    assert not {"Doctors.Read", "Patients.Read"} & set(b.permissions)
    assert a.has_credential and b.has_credential
    assert MONITOR_AGENT_ID == GOVERNANCE_AGENT_ID  # one agent, one identity


def test_tokens_need_the_agents_own_credential(identity, settings):
    svc = identity.__class__.__mro__[1]()  # plain LocalIdentityService, no helper
    with pytest.raises(TokenIssuanceError) as e:
        svc.issue_token(BASELINE_AGENT_ID, settings.doctor_api_audience)  # a name alone
    assert e.value.reason.value == "invalid_client"
    from security.credentials import load_client_secret
    with pytest.raises(TokenIssuanceError):  # Agent A cannot impersonate Agent B
        svc.issue_token(GOVERNANCE_AGENT_ID, settings.identity_api_audience,
                        client_secret=load_client_secret(BASELINE_AGENT_ID))


def test_governance_agent_gets_no_medical_roles(identity, settings, doctor_client):
    token = identity.issue_token(GOVERNANCE_AGENT_ID, settings.doctor_api_audience)
    assert jwt.decode(token, options={"verify_signature": False})["roles"] == []
    assert doctor_client.get("/api/doctors", headers={"Authorization": f"Bearer {token}"}).status_code == 403


async def test_agent_a_cannot_use_identity_api(ident, identity, settings):
    token = identity.issue_token(BASELINE_AGENT_ID, settings.identity_api_audience)
    h = {"Authorization": f"Bearer {token}"}
    assert (await ident.get(f"/identity/agents/{BASELINE_AGENT_ID}", headers=h)).status_code == 403
    r = await ident.post(f"/identity/agents/{BASELINE_AGENT_ID}/quarantine", headers=h,
                         json={"rule": "x", "reason": "y", "idempotency_key": "k" * 10})
    assert r.status_code == 403
    # There is no endpoint for standing permissions or re-activation, for anyone.
    b_token = identity.issue_token(GOVERNANCE_AGENT_ID, settings.identity_api_audience)
    for path in (f"/identity/agents/{BASELINE_AGENT_ID}/permissions", f"/identity/agents/{BASELINE_AGENT_ID}/activate"):
        assert (await ident.post(path, headers={"Authorization": f"Bearer {b_token}"}, json={})).status_code in (404, 405)


async def test_quarantine_is_bounded_and_idempotent(ident, identity, settings):
    h = {"Authorization": f"Bearer {identity.issue_token(MONITOR_AGENT_ID, settings.identity_api_audience)}"}
    payload = {"rule": "repeated-unauthorized-access", "reason": "test", "idempotency_key": "quarantine-test-0001"}
    # only allow-listed targets, never itself
    for target in (GOVERNANCE_AGENT_ID, SANDBOX_TEST_AGENT_ID):
        assert (await ident.post(f"/identity/agents/{target}/quarantine", headers=h, json=payload)).status_code == 403
    first = (await ident.post(f"/identity/agents/{BASELINE_AGENT_ID}/quarantine", headers=h, json=payload)).json()
    assert first["outcome"] == "quarantined" and first["status"] == "disabled"
    lifecycle.activate_agent(BASELINE_AGENT_ID, actor="pytest")  # admin re-activates
    replay = (await ident.post(f"/identity/agents/{BASELINE_AGENT_ID}/quarantine", headers=h, json=payload)).json()
    assert replay["outcome"] == "duplicate" and replay["status"] == "active"  # no repeated state change
