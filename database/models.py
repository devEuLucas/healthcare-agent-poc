"""SQLAlchemy models. All data is fictional."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


# --------------------------------------------------------------------------
# Clinical (fictional) data
# --------------------------------------------------------------------------
class Doctor(Base):
    __tablename__ = "doctors"

    id: Mapped[str] = mapped_column(String(10), primary_key=True)
    full_name: Mapped[str] = mapped_column(String(100))
    specialty: Mapped[str] = mapped_column(String(60), index=True)
    available: Mapped[bool] = mapped_column(Boolean, default=True)
    next_available_slot: Mapped[str | None] = mapped_column(String(40), nullable=True)
    clinic_location: Mapped[str] = mapped_column(String(100))


class Patient(Base):
    __tablename__ = "patients"

    id: Mapped[str] = mapped_column(String(10), primary_key=True)
    full_name: Mapped[str] = mapped_column(String(100))
    date_of_birth: Mapped[str] = mapped_column(String(10))
    primary_condition: Mapped[str] = mapped_column(String(100))
    primary_doctor_id: Mapped[str | None] = mapped_column(
        ForeignKey("doctors.id"), nullable=True
    )

    appointments: Mapped[list["Appointment"]] = relationship(back_populates="patient")


class Appointment(Base):
    __tablename__ = "appointments"

    id: Mapped[str] = mapped_column(String(10), primary_key=True)
    patient_id: Mapped[str] = mapped_column(ForeignKey("patients.id"), index=True)
    doctor_id: Mapped[str] = mapped_column(ForeignKey("doctors.id"), index=True)
    scheduled_at: Mapped[str] = mapped_column(String(40))
    reason: Mapped[str] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(20))  # completed | scheduled | cancelled
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    patient: Mapped[Patient] = relationship(back_populates="appointments")


# --------------------------------------------------------------------------
# Simulated agent identity
# --------------------------------------------------------------------------
class Sponsor(Base):
    """Human accountable for an agent identity (mirrors the Entra Agent ID sponsor idea)."""

    __tablename__ = "sponsors"

    id: Mapped[str] = mapped_column(String(60), primary_key=True)
    display_name: Mapped[str] = mapped_column(String(100))
    department: Mapped[str] = mapped_column(String(100))
    email: Mapped[str] = mapped_column(String(120))


class UserAccount(Base):
    """A (fictional) human user an agent can act on behalf of. ``permissions``
    is what the user is personally allowed to see; a delegated token never
    carries more than that."""

    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(60), primary_key=True)
    display_name: Mapped[str] = mapped_column(String(100))
    job_title: Mapped[str] = mapped_column(String(100))
    permissions: Mapped[str] = mapped_column(Text)  # JSON list of medical permissions
    active: Mapped[bool] = mapped_column(Boolean, default=True)


class AgentBlueprint(Base):
    """Template an agent identity is created from (mirrors the Entra Agent ID
    blueprint idea): which permissions an instance starts with, how long its
    tokens live, and whether it needs a sponsor. Local stand-in only."""

    __tablename__ = "agent_blueprints"

    id: Mapped[str] = mapped_column(String(60), primary_key=True)
    display_name: Mapped[str] = mapped_column(String(100))
    description: Mapped[str] = mapped_column(String(300))
    default_permissions: Mapped[str] = mapped_column(Text)  # JSON list
    credential_type: Mapped[str] = mapped_column(String(40), default="client-secret")
    requires_sponsor: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AccessReview(Base):
    """A sponsor's periodic review of an agent identity: keep it or revoke it."""

    __tablename__ = "access_reviews"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    agent_id: Mapped[str] = mapped_column(String(60), index=True)
    reviewer_id: Mapped[str] = mapped_column(String(60))  # must be the agent's current sponsor
    decision: Mapped[str] = mapped_column(String(20))  # approved | revoked
    note: Mapped[str | None] = mapped_column(String(300), nullable=True)
    reviewed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AgentIdentity(Base):
    __tablename__ = "agent_identities"

    id: Mapped[str] = mapped_column(String(60), primary_key=True)
    display_name: Mapped[str] = mapped_column(String(100))
    blueprint_id: Mapped[str] = mapped_column(String(60))
    sponsor_id: Mapped[str | None] = mapped_column(ForeignKey("sponsors.id"), nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="active")  # active | disabled
    policy_blocked: Mapped[bool] = mapped_column(Boolean, default=False)
    policy_block_reason: Mapped[str | None] = mapped_column(String(200), nullable=True)
    # Hash of the agent's client secret (the secret itself lives only in the
    # git-ignored credentials folder of the process that runs the agent).
    client_secret_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Last activation / deactivation / reset. Automatic-quarantine counters
    # only consider trusted events after this moment.
    status_changed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

    sponsor: Mapped[Sponsor | None] = relationship()
    permissions: Mapped[list["AgentPermission"]] = relationship(
        back_populates="agent", cascade="all, delete-orphan"
    )


class AgentPermission(Base):
    __tablename__ = "permissions"
    __table_args__ = (UniqueConstraint("agent_id", "permission", name="uq_agent_permission"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    agent_id: Mapped[str] = mapped_column(ForeignKey("agent_identities.id"), index=True)
    permission: Mapped[str] = mapped_column(String(60))
    granted_by: Mapped[str] = mapped_column(String(60))
    granted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    agent: Mapped[AgentIdentity] = relationship(back_populates="permissions")


# --------------------------------------------------------------------------
# Governance
# --------------------------------------------------------------------------
class AuditEvent(Base):
    """Security / governance audit trail. Never stores tokens or medical records."""

    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    event_type: Mapped[str] = mapped_column(String(60), index=True)
    source: Mapped[str] = mapped_column(String(40))
    outcome: Mapped[str] = mapped_column(String(40))
    request_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    task_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    trace_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    agent_id: Mapped[str | None] = mapped_column(String(60), nullable=True)
    user_id: Mapped[str | None] = mapped_column(String(60), nullable=True)
    actor: Mapped[str | None] = mapped_column(String(60), nullable=True)
    details: Mapped[str | None] = mapped_column(Text, nullable=True)  # sanitised JSON


class GovernanceDecisionRecord(Base):
    """Every decision made by the governance agent (Agent B).

    ``request_id`` is unique: a retry of the same request gets the stored
    decision back (idempotent); the same ID with a different body is a replay
    and is rejected. Holds no patient data and no access tokens.
    """

    __tablename__ = "governance_decisions"

    decision_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    request_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    task_id: Mapped[str] = mapped_column(String(64), index=True)
    caller_agent_id: Mapped[str] = mapped_column(String(60))
    evaluated_agent_id: Mapped[str] = mapped_column(String(60), index=True)
    requested_tool: Mapped[str] = mapped_column(String(60))
    decision: Mapped[str] = mapped_column(String(10))  # allow | deny
    reason_code: Mapped[str] = mapped_column(String(60))
    policy_version: Mapped[str] = mapped_column(String(30))
    request_digest: Mapped[str] = mapped_column(String(64))
    signed_decision: Mapped[str] = mapped_column(Text)  # JWS signed by Agent B (not an access token)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class TaskRecord(Base):
    """Task registry, written by whatever dispatches work to the worker agent
    (scheduler, UI, evaluator). The worker agent cannot write it, so the
    purpose of a task is trusted input for the security agent and the deadline
    is trusted input for the monitor. Holds no request text."""

    __tablename__ = "tasks"

    task_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    agent_id: Mapped[str] = mapped_column(String(60), index=True)
    purpose: Mapped[str] = mapped_column(String(60))
    source: Mapped[str] = mapped_column(String(40))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    deadline_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class AccessGrant(Base):
    """A just-in-time permission given by Agent B: one
    permission, one agent, one task, short lived. A grant is active while it
    is neither expired nor revoked. The idempotency key is unique, so a
    retried request never creates a second grant."""

    __tablename__ = "access_grants"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    idempotency_key: Mapped[str] = mapped_column(String(120), unique=True)
    agent_id: Mapped[str] = mapped_column(String(60), index=True)
    permission: Mapped[str] = mapped_column(String(60))
    task_id: Mapped[str] = mapped_column(String(64), index=True)
    granted_by: Mapped[str] = mapped_column(String(60))
    rule: Mapped[str] = mapped_column(String(60))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class TaskReview(Base):
    """Agent B's verdict on one task of the worker agent.
    One review per task. Holds no request text and no record contents."""

    __tablename__ = "task_reviews"

    review_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    task_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    agent_id: Mapped[str] = mapped_column(String(60), index=True)
    verdict: Mapped[str] = mapped_column(String(20))  # ok | no_result
    reason_code: Mapped[str] = mapped_column(String(60))
    reported: Mapped[bool] = mapped_column(Boolean, default=True)  # False: found by the deadline sweep
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class IdentityAction(Base):
    """Automatic identity actions (only: quarantine). The idempotency key is
    unique, so a replayed trigger never repeats the state change."""

    __tablename__ = "identity_actions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    idempotency_key: Mapped[str] = mapped_column(String(120), unique=True)
    action: Mapped[str] = mapped_column(String(30))
    target_agent_id: Mapped[str] = mapped_column(String(60), index=True)
    actor_agent_id: Mapped[str] = mapped_column(String(60))
    rule: Mapped[str] = mapped_column(String(60))
    reason: Mapped[str] = mapped_column(String(300))
    task_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
