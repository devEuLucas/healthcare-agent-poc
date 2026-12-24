"""Deterministic access policy of the security agent (Agent B).

The decision is computed only from:
* the caller identity proven by its validated token,
* identity facts read from the trusted Identity API,
* the task's purpose in the trusted task registry (written by the
  dispatcher, never by the worker agent),
* the trusted tool -> permission table in ``security.permissions``,
* the grant table below,

Nothing in the request text, and no LLM output, can change the outcome.
Anything unexpected denies (fail closed).

Grant table (sandbox demo policy, fictional data only):

* Doctors.Read   may be granted for any task. The doctor directory holds no
                 patient data.
* Patients.Read  may be granted only for a task the dispatcher registered
                 with the purpose ``patient-care-review``. Asking for patient
                 records in the request text is never enough.

A grant covers one permission for one task and expires by itself.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from agents.governance.schemas import GovernanceCheckRequest, ReasonCode
from security.permissions import TOOL_POLICIES, Permission
from security.tasks import PURPOSE_PATIENT_CARE_REVIEW


@dataclass(frozen=True)
class GrantRule:
    name: str
    permission: str
    purposes: frozenset[str] | None  # None: any task, registered or not


GRANT_RULES: dict[str, GrantRule] = {
    Permission.DOCTORS_READ.value: GrantRule("doctor-directory-any-task", Permission.DOCTORS_READ.value, None),
    Permission.PATIENTS_READ.value: GrantRule(
        "patient-records-care-review-only", Permission.PATIENTS_READ.value,
        frozenset({PURPOSE_PATIENT_CARE_REVIEW}),
    ),
}


@dataclass(frozen=True)
class GrantSpec:
    permission: str
    rule: str
    ttl_seconds: int


@dataclass(frozen=True)
class PolicyResult:
    decision: str  # allow | deny
    reason_code: str
    reason: str
    required_permission: str | None
    grant: GrantSpec | None = None  # to be made before the decision is issued


def _deny(code: str, reason: str, permission: str | None = None) -> PolicyResult:
    return PolicyResult("deny", code, reason, permission)


def evaluate(
    request: GovernanceCheckRequest,
    *,
    token_agent_id: str,
    caller: dict[str, Any] | None,
    governance_self: dict[str, Any] | None,
    now: datetime,
    max_age_seconds: int,
    task: dict[str, Any] | None = None,
    grant_targets: frozenset[str] | set[str] = frozenset(),
    grant_ttl_seconds: int = 120,
) -> PolicyResult:
    # 1. The governance agent must itself be active and authorised to evaluate.
    if (
        not governance_self
        or governance_self.get("status") != "active"
        or Permission.GOVERNANCE_EVALUATE.value not in governance_self.get("permissions", [])
    ):
        return _deny(ReasonCode.GOVERNANCE_NOT_AUTHORIZED,
                     "The governance agent is not active or not authorised to evaluate policy.")

    # 2. The caller named in the message must be the caller proven by the token.
    if request.caller_agent_id != token_agent_id:
        return _deny(ReasonCode.CALLER_MISMATCH,
                     f"The message claims to come from {request.caller_agent_id}, "
                     f"but the token belongs to {token_agent_id}.")

    # 3. Stale or future-dated requests are not evaluated.
    issued = request.issued_at
    if issued < now - timedelta(seconds=max_age_seconds) or issued > now + timedelta(seconds=30):
        return _deny(ReasonCode.REQUEST_EXPIRED, "The request is too old or dated in the future.")

    # 4. Only allow-listed tools, with the trusted resource / operation.
    policy = TOOL_POLICIES.get(request.requested_tool)
    if policy is None:
        return _deny(ReasonCode.UNKNOWN_TOOL, f"'{request.requested_tool}' is not an allow-listed tool.")
    if (
        request.resource != policy.resource
        or request.operation != policy.operation
        or (request.required_permission not in (None, policy.permission))
    ):
        return _deny(ReasonCode.REQUEST_INCONSISTENT,
                     f"The request does not match the trusted mapping for {policy.tool} "
                     f"({policy.resource}, {policy.operation}, {policy.permission}).",
                     policy.permission)

    # 5. Identity facts from the trusted store.
    if caller is None:
        return _deny(ReasonCode.UNKNOWN_AGENT, f"{token_agent_id} is not a registered agent.", policy.permission)
    if caller.get("status") != "active":
        return _deny(ReasonCode.AGENT_INACTIVE, f"{caller['id']} is not active.", policy.permission)
    if caller.get("policy_blocked"):
        return _deny(ReasonCode.ACCESS_POLICY_BLOCK,
                     f"A simulated access policy blocks {caller['id']}.", policy.permission)
    if not caller.get("sponsor_id"):
        return _deny(ReasonCode.NO_SPONSOR, f"{caller['id']} has no accountable sponsor.", policy.permission)
    if policy.permission in caller.get("permissions", []):
        return PolicyResult("allow", ReasonCode.PERMISSION_PRESENT,
                            f"{caller['id']} is active, sponsored and holds {policy.permission}.",
                            policy.permission)

    # 6. No standing permission: may it be granted for this task?
    rule = GRANT_RULES.get(policy.permission)
    purpose = task.get("purpose") if task and task.get("agent_id") == caller["id"] else None
    if caller["id"] not in grant_targets or rule is None:
        return _deny(ReasonCode.MISSING_PERMISSION,
                     f"{caller['id']} does not have the {policy.permission} permission required by "
                     f"{policy.tool}, and the access policy has no grant for it.", policy.permission)
    if rule.purposes is not None and purpose not in rule.purposes:
        return _deny(ReasonCode.MISSING_PERMISSION,
                     f"{caller['id']} does not have {policy.permission}, and the access policy grants it only "
                     f"for tasks registered as {', '.join(sorted(rule.purposes))} "
                     f"(this task: {purpose or 'not registered'}).", policy.permission)
    return PolicyResult(
        "allow", ReasonCode.ACCESS_GRANTED,
        f"{policy.permission} granted to {caller['id']} for this task only "
        f"(rule {rule.name}, {grant_ttl_seconds} s).",
        policy.permission, GrantSpec(policy.permission, rule.name, grant_ttl_seconds),
    )
