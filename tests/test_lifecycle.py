"""Local agent-identity lifecycle and token issuance rules."""

from __future__ import annotations

import jwt
import pytest

from database.connection import session_scope
from database.models import AgentIdentity
from observability.audit_logger import recent_events
from security import lifecycle
from security.lifecycle import BASELINE_AGENT_ID, LifecycleError
from security.local_identity import TokenBlockReason, TokenIssuanceError
from security.token_provider import LocalTokenProvider, TokenAcquisitionError


def roles_in(token: str) -> list[str]:
    return jwt.decode(token, options={"verify_signature": False})["roles"]


@pytest.mark.just_in_time
def test_baseline_identity_matches_plan(baseline_agent):
    a = lifecycle.get_agent(BASELINE_AGENT_ID)
    assert a.id == "healthcare-agent-001"
    assert a.blueprint_id == "healthcare-blueprint-001"
    assert a.sponsor_id == "hospital-admin-001"
    assert a.status == "active"
    # No standing medical access at all: Agent A may only ask the security agent
    # (Governance.Check) and report to the security agent (Monitor.Report).
    assert a.permissions == ["Governance.Check", "Monitor.Report"]
    assert a.effective_permissions == a.permissions and a.grants == []
    assert a.policy_blocked is False


def test_register_agent_requires_existing_sponsor():
    with pytest.raises(LifecycleError):
        lifecycle.register_agent(
            "temp-agent-x", display_name="X", blueprint_id="bp", sponsor_id="nobody", actor="pytest"
        )


def test_register_agent_and_duplicate():
    snap = lifecycle.register_agent(
        "temp-agent-001",
        display_name="Temp",
        blueprint_id="healthcare-blueprint-001",
        sponsor_id="hospital-admin-001",
        permissions=["Doctors.Read"],
        actor="pytest",
    )
    assert snap.is_active and snap.permissions == ["Doctors.Read"]
    with pytest.raises(LifecycleError):
        lifecycle.register_agent(
            "temp-agent-001", display_name="Temp", blueprint_id="bp",
            sponsor_id="hospital-admin-001", actor="pytest",
        )


def test_unknown_permission_rejected():
    with pytest.raises(ValueError):
        lifecycle.grant_permission(BASELINE_AGENT_ID, "Patients.Write", actor="pytest")


def test_sponsor_reassignment_is_audited():
    snap = lifecycle.assign_sponsor(BASELINE_AGENT_ID, "clinical-safety-officer-001", actor="pytest")
    assert snap.sponsor_id == "clinical-safety-officer-001"
    events = [e for e in recent_events(20) if e["event_type"] == "lifecycle.sponsor_reassigned"]
    assert events and "hospital-admin-001" in events[0]["details"]
    with pytest.raises(LifecycleError):
        lifecycle.assign_sponsor(BASELINE_AGENT_ID, "no-such-sponsor", actor="pytest")


def test_permission_changes_change_token_roles(identity, settings):
    assert roles_in(identity.issue_token(BASELINE_AGENT_ID, settings.patient_api_audience)) == []
    lifecycle.grant_permission(BASELINE_AGENT_ID, "Patients.Read", actor="pytest")
    assert roles_in(identity.issue_token(BASELINE_AGENT_ID, settings.patient_api_audience)) == ["Patients.Read"]
    lifecycle.set_permissions(BASELINE_AGENT_ID, [], actor="pytest")
    assert roles_in(identity.issue_token(BASELINE_AGENT_ID, settings.doctor_api_audience)) == []


def test_disabled_agent_cannot_get_token(identity, settings):
    lifecycle.deactivate_agent(BASELINE_AGENT_ID, actor="pytest")
    with pytest.raises(TokenIssuanceError) as exc:
        identity.issue_token(BASELINE_AGENT_ID, settings.doctor_api_audience)
    assert exc.value.reason == TokenBlockReason.AGENT_DISABLED

    lifecycle.activate_agent(BASELINE_AGENT_ID, actor="pytest")
    assert identity.issue_token(BASELINE_AGENT_ID, settings.doctor_api_audience)


def test_policy_block_prevents_token(identity, settings):
    lifecycle.set_policy_block(BASELINE_AGENT_ID, True, actor="pytest", reason="Untrusted network")
    with pytest.raises(TokenIssuanceError) as exc:
        identity.issue_token(BASELINE_AGENT_ID, settings.doctor_api_audience)
    assert exc.value.reason == TokenBlockReason.POLICY_BLOCKED
    assert "Untrusted network" in exc.value.message

    lifecycle.set_policy_block(BASELINE_AGENT_ID, False, actor="pytest")
    assert identity.issue_token(BASELINE_AGENT_ID, settings.doctor_api_audience)


def test_unknown_agent_and_audience(identity, settings):
    with pytest.raises(TokenIssuanceError) as exc:
        identity.issue_token("ghost-agent", settings.doctor_api_audience)
    assert exc.value.reason == TokenBlockReason.UNKNOWN_AGENT
    with pytest.raises(TokenIssuanceError) as exc:
        identity.issue_token(BASELINE_AGENT_ID, "api://somewhere-else")
    assert exc.value.reason == TokenBlockReason.UNKNOWN_AUDIENCE


def test_cannot_activate_without_sponsor():
    lifecycle.register_agent(
        "temp-agent-002", display_name="Temp", blueprint_id="healthcare-blueprint-001",
        sponsor_id="hospital-admin-001", actor="pytest",
    )
    lifecycle.deactivate_agent("temp-agent-002", actor="pytest")
    with session_scope() as s:
        s.get(AgentIdentity, "temp-agent-002").sponsor_id = None
    with pytest.raises(LifecycleError):
        lifecycle.activate_agent("temp-agent-002", actor="pytest")


async def test_token_provider_interface(settings):
    provider = LocalTokenProvider(BASELINE_AGENT_ID)
    token = await provider.get_access_token(settings.doctor_api_audience)
    assert roles_in(token) == ["Doctors.Read"]

    lifecycle.deactivate_agent(BASELINE_AGENT_ID, actor="pytest")
    with pytest.raises(TokenAcquisitionError) as exc:
        await provider.get_access_token(settings.doctor_api_audience)
    assert exc.value.reason == "agent_disabled"


def test_lifecycle_and_issuance_are_audited(identity, settings):
    lifecycle.set_policy_block(BASELINE_AGENT_ID, True, actor="pytest")
    with pytest.raises(TokenIssuanceError):
        identity.issue_token(BASELINE_AGENT_ID, settings.doctor_api_audience)
    types = [e["event_type"] for e in recent_events(10)]
    assert "lifecycle.policy_block_enabled" in types
    assert "token.blocked" in types
    blocked = next(e for e in recent_events(10) if e["event_type"] == "token.blocked")
    assert blocked["outcome"] == "policy_blocked"
