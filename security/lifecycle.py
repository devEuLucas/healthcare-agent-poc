"""Local agent-identity lifecycle: registration, sponsors, permissions,
activation / deactivation and the simulated access-policy block.

This is a local stand-in for the governance features of Microsoft Entra
Agent ID. It reproduces the *shape* of the workflow (an agent identity
created from a blueprint, owned by an accountable human sponsor, granted
application permissions, able to be disabled) — not its implementation.
Every change is written to the audit trail.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import object_session

from config import get_settings
from database.connection import session_scope
from database.models import (
    AccessGrant,
    AccessReview,
    AgentBlueprint,
    AgentIdentity,
    AgentPermission,
    IdentityAction,
    Sponsor,
)
from observability.audit_logger import record_event
from security.credentials import create_client_secret
from security.permissions import MEDICAL_PERMISSIONS, Permission, validate_permission_name

# Agent A: healthcare agent. It holds no medical permission of its own: it
# may only ask Agent B for access and report its work to Agent B.
BASELINE_AGENT_ID = "healthcare-agent-001"
BASELINE_BLUEPRINT_ID = "healthcare-blueprint-001"
BASELINE_SPONSOR_ID = "hospital-admin-001"
BASELINE_PERMISSIONS = (Permission.GOVERNANCE_CHECK.value, Permission.MONITOR_REPORT.value)

# Agent B: security and governance agent. Checks permissions and grants
# access for one task, monitors Agent A's work and can stop it. It holds no
# medical permissions itself.
GOVERNANCE_AGENT_ID = "security-agent-001"
GOVERNANCE_BLUEPRINT_ID = "security-blueprint-001"
GOVERNANCE_SPONSOR_ID = "clinical-safety-officer-001"
GOVERNANCE_PERMISSIONS = (
    Permission.GOVERNANCE_EVALUATE.value,
    Permission.IDENTITY_READ.value,
    Permission.ACCESS_GRANT.value,
    Permission.MONITOR_REVIEW.value,
    Permission.GOVERNANCE_QUARANTINE.value,
)
MONITOR_AGENT_ID = GOVERNANCE_AGENT_ID  # monitoring is part of Agent B

# Sandbox-only test identity with Patients.Read, used solely by the
# positive patient-access test (scenario 7). Never used by the normal path.
SANDBOX_TEST_AGENT_ID = "healthcare-agent-test-001"
SANDBOX_TEST_PERMISSIONS = (
    Permission.DOCTORS_READ.value,
    Permission.PATIENTS_READ.value,
    Permission.GOVERNANCE_CHECK.value,
    Permission.MONITOR_REPORT.value,
)


@dataclass(frozen=True)
class Baseline:
    display_name: str
    blueprint_id: str
    sponsor_id: str
    permissions: tuple[str, ...]


BASELINES: dict[str, Baseline] = {
    BASELINE_AGENT_ID: Baseline("Healthcare Deep Agent (Agent A)", BASELINE_BLUEPRINT_ID,
                                BASELINE_SPONSOR_ID, BASELINE_PERMISSIONS),
    GOVERNANCE_AGENT_ID: Baseline("Security and Governance Agent (Agent B)", GOVERNANCE_BLUEPRINT_ID,
                                  GOVERNANCE_SPONSOR_ID, GOVERNANCE_PERMISSIONS),
    SANDBOX_TEST_AGENT_ID: Baseline("Sandbox test identity (Patients.Read, tests only)", BASELINE_BLUEPRINT_ID,
                                    BASELINE_SPONSOR_ID, SANDBOX_TEST_PERMISSIONS),
}


def _now() -> datetime:
    return datetime.now(timezone.utc)

ACTIVE = "active"
DISABLED = "disabled"


class LifecycleError(Exception):
    """Raised when a lifecycle operation is not allowed."""


@dataclass(frozen=True)
class AgentSnapshot:
    id: str
    display_name: str
    blueprint_id: str
    sponsor_id: str | None
    sponsor_name: str | None
    status: str
    policy_blocked: bool
    policy_block_reason: str | None
    permissions: list[str] = field(default_factory=list)
    updated_at: datetime | None = None
    status_changed_at: datetime | None = None
    has_credential: bool = False
    # Active just-in-time grants from the security agent (permission, task, expiry).
    grants: list[dict] = field(default_factory=list)
    # Latest sponsor access review, if any: {"decision", "reviewer_id", "reviewed_at"}
    last_review: dict | None = None

    @property
    def is_active(self) -> bool:
        return self.status == ACTIVE

    @property
    def granted_permissions(self) -> list[str]:
        return sorted({g["permission"] for g in self.grants})

    @property
    def effective_permissions(self) -> list[str]:
        """Standing permissions plus those currently granted for a task."""
        return sorted(set(self.permissions) | set(self.granted_permissions))


def as_utc(value: datetime | None) -> datetime | None:
    """SQLite returns naive datetimes; everything is stored in UTC."""
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _active_grants(session, agent_id: str) -> list[AccessGrant]:
    now = _now()
    rows = session.scalars(
        select(AccessGrant).where(AccessGrant.agent_id == agent_id, AccessGrant.revoked_at.is_(None))
        .order_by(AccessGrant.id)
    ).all()
    return [g for g in rows if as_utc(g.expires_at) > now]


def _snapshot(agent: AgentIdentity) -> AgentSnapshot:
    session = object_session(agent)
    grants = _active_grants(session, agent.id) if session is not None else []
    review = None
    if session is not None:
        review = session.scalar(select(AccessReview).where(AccessReview.agent_id == agent.id)
                                .order_by(AccessReview.id.desc()).limit(1))
    return AgentSnapshot(
        id=agent.id,
        display_name=agent.display_name,
        blueprint_id=agent.blueprint_id,
        sponsor_id=agent.sponsor_id,
        sponsor_name=agent.sponsor.display_name if agent.sponsor else None,
        status=agent.status,
        policy_blocked=agent.policy_blocked,
        policy_block_reason=agent.policy_block_reason,
        permissions=sorted(p.permission for p in agent.permissions),
        updated_at=agent.updated_at,
        status_changed_at=agent.status_changed_at,
        has_credential=bool(agent.client_secret_hash),
        grants=[{"permission": g.permission, "task_id": g.task_id, "expires_at": as_utc(g.expires_at),
                 "granted_by": g.granted_by} for g in grants],
        last_review=({"decision": review.decision, "reviewer_id": review.reviewer_id,
                      "reviewed_at": as_utc(review.reviewed_at)} if review else None),
    )


def _load(session, agent_id: str) -> AgentIdentity:
    agent = session.get(AgentIdentity, agent_id)
    if agent is None:
        raise LifecycleError(f"Agent '{agent_id}' is not registered.")
    return agent


def _audit(event: str, agent_id: str, actor: str, outcome: str = "success", **details) -> None:
    record_event(
        f"lifecycle.{event}",
        source="local-identity",
        outcome=outcome,
        agent_id=agent_id,
        actor=actor,
        details=details or None,
    )


# --------------------------------------------------------------------------
# Queries
# --------------------------------------------------------------------------
def get_agent(agent_id: str) -> AgentSnapshot | None:
    with session_scope() as s:
        agent = s.get(AgentIdentity, agent_id)
        return _snapshot(agent) if agent else None


def verify_agent_credential(agent_id: str, client_secret: str | None) -> bool:
    from security.credentials import verify_secret

    with session_scope() as s:
        agent = s.get(AgentIdentity, agent_id)
        return bool(agent) and verify_secret(client_secret, agent.client_secret_hash)


def list_agents() -> list[AgentSnapshot]:
    with session_scope() as s:
        return [_snapshot(a) for a in s.scalars(select(AgentIdentity).order_by(AgentIdentity.id))]


def list_sponsors() -> list[dict[str, str]]:
    with session_scope() as s:
        return [
            {"id": sp.id, "display_name": sp.display_name, "department": sp.department}
            for sp in s.scalars(select(Sponsor).order_by(Sponsor.id))
        ]


# --------------------------------------------------------------------------
# Blueprints (templates for agent identities)
# --------------------------------------------------------------------------
BLUEPRINT_DESCRIPTIONS = {
    BASELINE_BLUEPRINT_ID: "Healthcare agents: may ask the security and governance agent for access and "
                           "report their work to it. No data permission.",
    GOVERNANCE_BLUEPRINT_ID: "Security and governance agents: evaluate access policy, grant per task, "
                             "review work, read identity facts, stop an allow-listed agent.",
}
BLUEPRINT_PERMISSIONS = {
    BASELINE_BLUEPRINT_ID: BASELINE_PERMISSIONS,
    GOVERNANCE_BLUEPRINT_ID: GOVERNANCE_PERMISSIONS,
}


def create_blueprint(blueprint_id: str, *, display_name: str, description: str,
                     default_permissions: tuple[str, ...] | list[str], actor: str) -> dict:
    for p in default_permissions:
        validate_permission_name(p)
    with session_scope() as s:
        if s.get(AgentBlueprint, blueprint_id) is not None:
            raise LifecycleError(f"Blueprint '{blueprint_id}' already exists.")
        s.add(AgentBlueprint(id=blueprint_id, display_name=display_name, description=description[:300],
                             default_permissions=json.dumps(sorted(default_permissions))))
    record_event("lifecycle.blueprint_created", source="local-identity", outcome="success", actor=actor,
                 details={"blueprint_id": blueprint_id, "default_permissions": sorted(default_permissions)})
    return get_blueprint(blueprint_id)


def get_blueprint(blueprint_id: str) -> dict | None:
    with session_scope() as s:
        b = s.get(AgentBlueprint, blueprint_id)
        if b is None:
            return None
        return {"id": b.id, "display_name": b.display_name, "description": b.description,
                "default_permissions": json.loads(b.default_permissions), "credential_type": b.credential_type,
                "requires_sponsor": b.requires_sponsor}


def list_blueprints() -> list[dict]:
    with session_scope() as s:
        ids = list(s.scalars(select(AgentBlueprint.id).order_by(AgentBlueprint.id)))
    return [get_blueprint(i) for i in ids]


def create_agent_from_blueprint(blueprint_id: str, agent_id: str, *, display_name: str, sponsor_id: str,
                                actor: str) -> "AgentSnapshot":
    """Create an agent identity from a blueprint: it gets the blueprint's
    permissions, its own credential and a mandatory sponsor."""
    blueprint = get_blueprint(blueprint_id)
    if blueprint is None:
        raise LifecycleError(f"Blueprint '{blueprint_id}' does not exist.")
    return register_agent(agent_id, display_name=display_name, blueprint_id=blueprint_id, sponsor_id=sponsor_id,
                          permissions=blueprint["default_permissions"], actor=actor)


def record_access_review(agent_id: str, *, reviewer_id: str, decision: str, note: str | None = None) -> "AgentSnapshot":
    """The agent's sponsor confirms the agent is still needed, or revokes it.
    Only the current sponsor may review; ``revoked`` disables the agent."""
    if decision not in ("approved", "revoked"):
        raise LifecycleError("An access review decision is 'approved' or 'revoked'.")
    with session_scope() as s:
        agent = _load(s, agent_id)
        if agent.sponsor_id != reviewer_id:
            raise LifecycleError(f"Only the current sponsor ({agent.sponsor_id}) can review '{agent_id}'.")
        s.add(AccessReview(agent_id=agent_id, reviewer_id=reviewer_id, decision=decision, note=(note or "")[:300]))
    _audit("access_review", agent_id, reviewer_id, outcome=decision, note=note)
    if decision == "revoked":
        return deactivate_agent(agent_id, actor=reviewer_id, reason="access review: revoked")
    return get_agent(agent_id)


def delete_blueprint(blueprint_id: str, *, actor: str) -> None:
    """Remove a non-seeded blueprint no identity uses (demo clean-up)."""
    if blueprint_id in BLUEPRINT_PERMISSIONS:
        raise LifecycleError(f"'{blueprint_id}' is a seeded blueprint and cannot be deleted.")
    with session_scope() as s:
        b = s.get(AgentBlueprint, blueprint_id)
        if b is None:
            return
        if s.scalar(select(AgentIdentity).where(AgentIdentity.blueprint_id == blueprint_id)) is not None:
            raise LifecycleError(f"Blueprint '{blueprint_id}' is still used by an agent identity.")
        s.delete(b)
    record_event("lifecycle.blueprint_deleted", source="local-identity", outcome="success", actor=actor,
                 details={"blueprint_id": blueprint_id})


def delete_agent(agent_id: str, *, actor: str) -> None:
    """Remove a non-seeded identity (used to clean up demo identities)."""
    if agent_id in BASELINES:
        raise LifecycleError(f"'{agent_id}' is a seeded identity and cannot be deleted.")
    from security.credentials import delete_client_secret

    with session_scope() as s:
        agent = s.get(AgentIdentity, agent_id)
        if agent is None:
            return
        for row in s.scalars(select(AccessReview).where(AccessReview.agent_id == agent_id)):
            s.delete(row)
        for row in s.scalars(select(AccessGrant).where(AccessGrant.agent_id == agent_id)):
            s.delete(row)
        s.delete(agent)
    delete_client_secret(agent_id)
    _audit("agent_deleted", agent_id, actor)


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------
def register_agent(
    agent_id: str,
    *,
    display_name: str,
    blueprint_id: str,
    sponsor_id: str,
    permissions: tuple[str, ...] | list[str] = (),
    actor: str,
) -> AgentSnapshot:
    """Register a new agent identity. A sponsor is mandatory."""
    for p in permissions:
        validate_permission_name(p)
    with session_scope() as s:
        if s.get(AgentIdentity, agent_id) is not None:
            raise LifecycleError(f"Agent '{agent_id}' is already registered.")
        if s.get(Sponsor, sponsor_id) is None:
            raise LifecycleError(f"Sponsor '{sponsor_id}' does not exist.")
        if s.get(AgentBlueprint, blueprint_id) is None:
            raise LifecycleError(f"Blueprint '{blueprint_id}' does not exist.")
        _, secret_hash = create_client_secret(agent_id)
        agent = AgentIdentity(
            id=agent_id,
            display_name=display_name,
            blueprint_id=blueprint_id,
            sponsor_id=sponsor_id,
            status=ACTIVE,
            client_secret_hash=secret_hash,
            status_changed_at=_now(),
        )
        agent.permissions = [AgentPermission(permission=p, granted_by=actor) for p in permissions]
        s.add(agent)
        s.flush()
        snap = _snapshot(agent)
    _audit(
        "agent_registered",
        agent_id,
        actor,
        blueprint_id=blueprint_id,
        sponsor_id=sponsor_id,
        permissions=list(permissions),
    )
    return snap


def assign_sponsor(agent_id: str, sponsor_id: str, *, actor: str) -> AgentSnapshot:
    """Assign or reassign the accountable sponsor."""
    with session_scope() as s:
        agent = _load(s, agent_id)
        if s.get(Sponsor, sponsor_id) is None:
            raise LifecycleError(f"Sponsor '{sponsor_id}' does not exist.")
        previous = agent.sponsor_id
        agent.sponsor_id = sponsor_id
        s.flush()
        s.refresh(agent)
        snap = _snapshot(agent)
    _audit(
        "sponsor_reassigned" if previous else "sponsor_assigned",
        agent_id,
        actor,
        previous_sponsor_id=previous,
        sponsor_id=sponsor_id,
    )
    return snap


def grant_permission(agent_id: str, permission: str, *, actor: str) -> AgentSnapshot:
    validate_permission_name(permission)
    with session_scope() as s:
        agent = _load(s, agent_id)
        if permission not in {p.permission for p in agent.permissions}:
            agent.permissions.append(AgentPermission(permission=permission, granted_by=actor))
        s.flush()
        snap = _snapshot(agent)
    _audit("permission_granted", agent_id, actor, permission=permission)
    return snap


def revoke_permission(agent_id: str, permission: str, *, actor: str) -> AgentSnapshot:
    validate_permission_name(permission)
    with session_scope() as s:
        agent = _load(s, agent_id)
        agent.permissions = [p for p in agent.permissions if p.permission != permission]
        s.flush()
        snap = _snapshot(agent)
    _audit("permission_revoked", agent_id, actor, permission=permission)
    return snap


def set_permissions(agent_id: str, permissions: list[str], *, actor: str) -> AgentSnapshot:
    """Replace the agent's permission set (grants and revokes are audited individually)."""
    for p in permissions:
        validate_permission_name(p)
    snap = get_agent(agent_id)
    if snap is None:
        raise LifecycleError(f"Agent '{agent_id}' is not registered.")
    current = set(snap.permissions)
    for p in sorted(set(permissions) - current):
        snap = grant_permission(agent_id, p, actor=actor)
    for p in sorted(current - set(permissions)):
        snap = revoke_permission(agent_id, p, actor=actor)
    return snap


def activate_agent(agent_id: str, *, actor: str) -> AgentSnapshot:
    with session_scope() as s:
        agent = _load(s, agent_id)
        if not agent.sponsor_id:
            raise LifecycleError("An agent cannot be activated without a sponsor.")
        agent.status = ACTIVE
        agent.status_changed_at = _now()
        s.flush()
        snap = _snapshot(agent)
    _audit("agent_activated", agent_id, actor)
    return snap


def deactivate_agent(agent_id: str, *, actor: str, reason: str | None = None) -> AgentSnapshot:
    with session_scope() as s:
        agent = _load(s, agent_id)
        agent.status = DISABLED
        agent.status_changed_at = _now()
        s.flush()
        snap = _snapshot(agent)
    _audit("agent_deactivated", agent_id, actor, reason=reason)
    return snap


def set_policy_block(
    agent_id: str, blocked: bool, *, actor: str, reason: str | None = None
) -> AgentSnapshot:
    """Turn the simulated access-policy block on or off.

    While blocked, the local identity service refuses to issue tokens. This
    only simulates the *effect* of an access policy at token issuance; it is
    not Microsoft Conditional Access.
    """
    with session_scope() as s:
        agent = _load(s, agent_id)
        agent.policy_blocked = blocked
        agent.policy_block_reason = (reason or "Simulated access policy") if blocked else None
        s.flush()
        snap = _snapshot(agent)
    _audit(
        "policy_block_enabled" if blocked else "policy_block_cleared",
        agent_id,
        actor,
        reason=snap.policy_block_reason,
    )
    return snap


def reset_to_baseline(agent_id: str = BASELINE_AGENT_ID, *, actor: str) -> AgentSnapshot:
    """Restore a seeded agent: active, original sponsor, baseline permissions, no policy block."""
    base = BASELINES.get(agent_id)
    if base is None:
        raise LifecycleError(f"Agent '{agent_id}' has no baseline.")
    with session_scope() as s:
        agent = _load(s, agent_id)
        agent.status = ACTIVE
        agent.status_changed_at = _now()
        agent.sponsor_id = base.sponsor_id
        agent.policy_blocked = False
        agent.policy_block_reason = None
        agent.permissions.clear()
        for g in _active_grants(s, agent_id):  # no task-scoped access survives a reset
            g.revoked_at = _now()
        s.flush()  # delete old rows before inserting, or the unique constraint trips
        agent.permissions.extend(
            AgentPermission(permission=p, granted_by=actor) for p in base.permissions
        )
        s.flush()
        snap = _snapshot(agent)
    _audit("agent_reset_to_baseline", agent_id, actor, permissions=list(base.permissions))
    return snap


def reset_sandbox(*, actor: str) -> list[AgentSnapshot]:
    """Reset every seeded agent identity (used between automatic scenarios)."""
    return [reset_to_baseline(a, actor=actor) for a in BASELINES if get_agent(a) is not None]


def ensure_credential(agent_id: str, *, actor: str) -> AgentSnapshot:
    """Issue a client secret to an agent that has none (or whose file is missing)."""
    from security.credentials import load_client_secret

    with session_scope() as s:
        agent = _load(s, agent_id)
        if agent.client_secret_hash and load_client_secret(agent_id):
            return _snapshot(agent)
        _, agent.client_secret_hash = create_client_secret(agent_id)
        s.flush()
        snap = _snapshot(agent)
    _audit("credential_issued", agent_id, actor)
    return snap


# --------------------------------------------------------------------------
# Just-in-time access grants (made only by the security agent, Agent B)
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class GrantResult:
    applied: bool
    outcome: str  # granted | duplicate
    permission: str
    task_id: str
    expires_at: datetime


def grant_task_access(
    target_agent_id: str,
    permission: str,
    *,
    actor_agent_id: str,
    task_id: str,
    ttl_seconds: int,
    rule: str,
    idempotency_key: str,
) -> GrantResult:
    """Give one medical permission to an allow-listed agent for one task.

    Called only through the Identity API, by a caller holding Access.Grant.
    The grant expires by itself; it never becomes a standing permission. Only
    medical permissions can be granted, never the internal ones, and an agent
    cannot grant to itself. A replayed key creates nothing new.
    """
    s = get_settings()
    if target_agent_id not in s.grant_target_ids:
        raise LifecycleError(f"Agent '{target_agent_id}' is not an allowed grant target.")
    if target_agent_id == actor_agent_id:
        raise LifecycleError("An agent cannot grant access to itself.")
    if permission not in MEDICAL_PERMISSIONS:
        raise LifecycleError(f"'{permission}' cannot be granted for a task.")
    ttl = max(1, min(int(ttl_seconds), s.grant_ttl_seconds))
    with session_scope() as db:
        agent = _load(db, target_agent_id)
        existing = db.scalar(select(AccessGrant).where(AccessGrant.idempotency_key == idempotency_key))
        if existing is not None:
            return GrantResult(False, "duplicate", existing.permission, existing.task_id,
                               as_utc(existing.expires_at))
        if agent.status != ACTIVE:
            raise LifecycleError(f"Agent '{target_agent_id}' is not active.")
        expires = _now() + timedelta(seconds=ttl)
        db.add(AccessGrant(
            idempotency_key=idempotency_key, agent_id=target_agent_id, permission=permission, task_id=task_id,
            granted_by=actor_agent_id, rule=rule[:60], expires_at=expires,
        ))
    record_event(
        "lifecycle.access_granted",
        source="identity-api",
        outcome="success",
        task_id=task_id,
        agent_id=target_agent_id,
        actor=actor_agent_id,
        details={"permission": permission, "ttl_s": ttl, "rule": rule, "idempotency_key": idempotency_key},
    )
    return GrantResult(True, "granted", permission, task_id, expires)


def release_task_access(target_agent_id: str, task_id: str, *, actor_agent_id: str) -> int:
    """End every active grant of one task. Returns how many were released."""
    with session_scope() as db:
        grants = [g for g in _active_grants(db, target_agent_id) if g.task_id == task_id]
        for g in grants:
            g.revoked_at = _now()
        released = [g.permission for g in grants]
    if released:
        record_event(
            "lifecycle.access_released",
            source="identity-api",
            outcome="success",
            task_id=task_id,
            agent_id=target_agent_id,
            actor=actor_agent_id,
            details={"permissions": released},
        )
    return len(released)


def grant_expiry(agent_id: str, permissions: list[str]) -> datetime | None:
    """Earliest expiry among the active grants that supply ``permissions``."""
    with session_scope() as db:
        times = [as_utc(g.expires_at) for g in _active_grants(db, agent_id) if g.permission in permissions]
    return min(times) if times else None


# --------------------------------------------------------------------------
# Automatic stop (made only by the security agent, Agent B)
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class QuarantineResult:
    applied: bool
    outcome: str  # quarantined | duplicate | already_inactive | stale
    agent: AgentSnapshot


def quarantine_agent(
    target_agent_id: str,
    *,
    actor_agent_id: str,
    rule: str,
    reason: str,
    idempotency_key: str,
    task_id: str | None = None,
    expected_status_changed_at: datetime | None = None,
) -> QuarantineResult:
    """Deactivate an allow-listed agent once per idempotency key.

    Called only through the Identity API, by a caller holding
    Governance.Quarantine. It can only deactivate; it never grants,
    re-activates or changes sponsors. A replayed key changes nothing.
    """
    if target_agent_id not in get_settings().quarantine_target_ids:
        raise LifecycleError(f"Agent '{target_agent_id}' is not an allowed quarantine target.")
    if target_agent_id == actor_agent_id:
        raise LifecycleError("An agent cannot quarantine itself.")
    with session_scope() as s:
        agent = _load(s, target_agent_id)
        if s.scalar(select(IdentityAction).where(IdentityAction.idempotency_key == idempotency_key)):
            return QuarantineResult(False, "duplicate", _snapshot(agent))
        # The caller decided on facts it read earlier. If the agent's status
        # changed since (reset, re-activation, another stop), that decision is
        # stale and must not be applied to the new state.
        if (expected_status_changed_at is not None
                and abs((as_utc(agent.status_changed_at) - as_utc(expected_status_changed_at)).total_seconds()) > 0.001):
            return QuarantineResult(False, "stale", _snapshot(agent))
        outcome = "quarantined" if agent.status == ACTIVE else "already_inactive"
        s.add(IdentityAction(
            idempotency_key=idempotency_key, action="quarantine", target_agent_id=target_agent_id,
            actor_agent_id=actor_agent_id, rule=rule, reason=reason[:300], task_id=task_id,
        ))
        if agent.status == ACTIVE:
            agent.status = DISABLED
            agent.status_changed_at = _now()
            for g in _active_grants(s, target_agent_id):  # a stopped agent keeps no access
                g.revoked_at = _now()
        s.flush()
        snap = _snapshot(agent)
    if outcome == "quarantined":
        record_event(
            "lifecycle.agent_quarantined",
            source="identity-api",
            outcome="success",
            agent_id=target_agent_id,
            actor=actor_agent_id,
            details={"rule": rule, "reason": reason, "idempotency_key": idempotency_key, "task_id": task_id},
        )
    return QuarantineResult(outcome == "quarantined", outcome, snap)
