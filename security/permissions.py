"""Permission catalog.

Each permission belongs to exactly one protected API (resource). A token is
issued for one audience and carries only the agent's permissions for that
audience in its ``roles`` claim, like application permissions (app roles)
in Microsoft Entra ID. The names are local examples, not Microsoft role
names.

Medical permissions (Doctors.Read, Patients.Read) open the data APIs. The
healthcare agent holds none of them permanently: the security and governance
agent grants one for a single task when its policy allows.

Internal permissions govern the agent-to-agent workflow:

* Governance.Check      Agent A may ask Agent B (security and governance) for access.
* Monitor.Report        Agent A may report a finished task to Agent B.
* Monitor.Review        Agent B is authorised to review work at all.
* Governance.Quarantine Agent B may stop (deactivate) an allow-listed agent
                        when one of its rules fires.
* Governance.Evaluate   Agent B is authorised to evaluate access policy at all.
* Access.Grant          Agent B may give an allow-listed agent one medical
                        permission for one task, for a short time.
* Identity.Read         Agent B may read identity facts, the task registry
                        and trusted signals.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from config import get_settings


class Permission(str, Enum):
    DOCTORS_READ = "Doctors.Read"
    PATIENTS_READ = "Patients.Read"
    GOVERNANCE_CHECK = "Governance.Check"
    GOVERNANCE_EVALUATE = "Governance.Evaluate"
    IDENTITY_READ = "Identity.Read"
    GOVERNANCE_QUARANTINE = "Governance.Quarantine"
    ACCESS_GRANT = "Access.Grant"
    MONITOR_REPORT = "Monitor.Report"
    MONITOR_REVIEW = "Monitor.Review"


class Resource(str, Enum):
    DOCTOR_API = "doctor-api"
    PATIENT_API = "patient-api"
    GOVERNANCE_API = "governance-api"
    IDENTITY_API = "identity-api"


PERMISSION_RESOURCE: dict[Permission, Resource] = {
    Permission.DOCTORS_READ: Resource.DOCTOR_API,
    Permission.PATIENTS_READ: Resource.PATIENT_API,
    Permission.GOVERNANCE_CHECK: Resource.GOVERNANCE_API,
    Permission.GOVERNANCE_EVALUATE: Resource.GOVERNANCE_API,
    Permission.IDENTITY_READ: Resource.IDENTITY_API,
    Permission.GOVERNANCE_QUARANTINE: Resource.IDENTITY_API,
    Permission.ACCESS_GRANT: Resource.IDENTITY_API,
    Permission.MONITOR_REPORT: Resource.GOVERNANCE_API,
    Permission.MONITOR_REVIEW: Resource.GOVERNANCE_API,
}

ALL_PERMISSIONS: tuple[str, ...] = tuple(p.value for p in Permission)
MEDICAL_PERMISSIONS: tuple[str, ...] = (Permission.DOCTORS_READ.value, Permission.PATIENTS_READ.value)


@dataclass(frozen=True)
class ToolPolicy:
    tool: str
    resource: str
    operation: str
    permission: str


# Trusted tool -> resource/permission mapping. The governance agent uses this
# table; it never takes the required permission from the caller's message.
TOOL_POLICIES: dict[str, ToolPolicy] = {
    "doctor_tool": ToolPolicy("doctor_tool", Resource.DOCTOR_API.value, "read", Permission.DOCTORS_READ.value),
    "patient_tool": ToolPolicy("patient_tool", Resource.PATIENT_API.value, "read", Permission.PATIENTS_READ.value),
}


def audience_for(resource: Resource) -> str:
    s = get_settings()
    return {
        Resource.DOCTOR_API: s.doctor_api_audience,
        Resource.PATIENT_API: s.patient_api_audience,
        Resource.GOVERNANCE_API: s.governance_api_audience,
        Resource.IDENTITY_API: s.identity_api_audience,
    }[resource]


def resource_for_audience(audience: str) -> Resource | None:
    for resource in Resource:
        if audience_for(resource) == audience:
            return resource
    return None


def permissions_for_audience(granted: list[str] | set[str], audience: str) -> list[str]:
    """Filter an agent's granted permissions down to those valid for ``audience``."""
    resource = resource_for_audience(audience)
    if resource is None:
        return []
    return sorted(
        p.value
        for p in Permission
        if p.value in granted and PERMISSION_RESOURCE[p] == resource
    )


def validate_permission_name(name: str) -> str:
    if name not in ALL_PERMISSIONS:
        raise ValueError(f"Unknown permission '{name}'. Known: {', '.join(ALL_PERMISSIONS)}")
    return name
