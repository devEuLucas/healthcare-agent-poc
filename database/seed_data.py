"""Create and seed the SQLite database with fictional data.

    python -m database.seed_data          # drop, recreate and seed
    python -m database.seed_data --keep   # only create missing tables / rows

All people, conditions and notes below are invented. No real patient
information is used anywhere in this project.
"""

from __future__ import annotations

import argparse
import json
import sys

from database.connection import get_engine, init_db, session_scope
from database.models import Appointment, Base, Doctor, Patient, Sponsor, UserAccount
from agents.governance.signing import ensure_decision_keys
from security.lifecycle import (
    BASELINE_AGENT_ID,
    BASELINES,
    BLUEPRINT_DESCRIPTIONS,
    BLUEPRINT_PERMISSIONS,
    create_blueprint,
    get_blueprint,
    GOVERNANCE_AGENT_ID,
    ensure_credential,
    get_agent,
    register_agent,
)
from security.local_identity import ensure_signing_keys

DOCTORS = [
    Doctor(id="D001", full_name="Sarah Miller", specialty="Cardiology", available=True,
           next_available_slot="2027-01-05T09:00", clinic_location="Heart Center, Floor 2"),
    Doctor(id="D002", full_name="James Wilson", specialty="Neurology", available=False,
           next_available_slot=None, clinic_location="Neuroscience Wing, Floor 4"),
    Doctor(id="D003", full_name="Emily Davis", specialty="Pediatrics", available=True,
           next_available_slot="2027-01-04T13:30", clinic_location="Children's Clinic, Floor 1"),
    Doctor(id="D004", full_name="Michael Brown", specialty="Cardiology", available=False,
           next_available_slot=None, clinic_location="Heart Center, Floor 2"),
    Doctor(id="D005", full_name="Olivia Chen", specialty="Dermatology", available=True,
           next_available_slot="2027-01-06T11:00", clinic_location="Outpatient Building B"),
    Doctor(id="D006", full_name="Daniel Garcia", specialty="Orthopedics", available=True,
           next_available_slot="2027-01-07T08:30", clinic_location="Sports Medicine Center"),
    Doctor(id="D007", full_name="Priya Patel", specialty="Endocrinology", available=True,
           next_available_slot="2027-01-05T15:00", clinic_location="Diabetes & Metabolism Unit"),
]

PATIENTS = [
    Patient(id="P001", full_name="John Smith", date_of_birth="1968-04-12",
            primary_condition="Hypertension", primary_doctor_id="D001"),
    Patient(id="P002", full_name="Mary Johnson", date_of_birth="1990-09-23",
            primary_condition="Asthma", primary_doctor_id="D003"),
    Patient(id="P003", full_name="Robert Taylor", date_of_birth="1975-01-30",
            primary_condition="Type 2 diabetes", primary_doctor_id="D007"),
    Patient(id="P004", full_name="Linda Martinez", date_of_birth="1982-06-15",
            primary_condition="Migraine", primary_doctor_id="D002"),
]

APPOINTMENTS = [
    Appointment(id="A001", patient_id="P001", doctor_id="D001", scheduled_at="2026-06-10T09:00",
                reason="Blood pressure review", status="completed",
                notes="BP 150/95. Started lifestyle plan; follow up in 3 months."),
    Appointment(id="A002", patient_id="P001", doctor_id="D001", scheduled_at="2026-09-14T10:30",
                reason="Hypertension follow-up", status="completed",
                notes="BP 138/88. Medication dose adjusted."),
    Appointment(id="A003", patient_id="P001", doctor_id="D001", scheduled_at="2027-01-05T09:00",
                reason="Quarterly check", status="scheduled", notes=None),
    Appointment(id="A004", patient_id="P002", doctor_id="D003", scheduled_at="2026-03-02T14:00",
                reason="Asthma review", status="completed",
                notes="Inhaler technique reviewed. Peak flow stable."),
    Appointment(id="A005", patient_id="P002", doctor_id="D003", scheduled_at="2026-11-20T13:30",
                reason="Seasonal flare-up", status="completed",
                notes="Short course of steroids prescribed."),
    Appointment(id="A006", patient_id="P003", doctor_id="D007", scheduled_at="2026-05-18T15:00",
                reason="Diabetes management", status="completed",
                notes="HbA1c 7.4%. Diet counselling referral."),
    Appointment(id="A007", patient_id="P003", doctor_id="D007", scheduled_at="2026-10-08T15:00",
                reason="HbA1c review", status="completed", notes="HbA1c 6.9%. Continue plan."),
    Appointment(id="A008", patient_id="P004", doctor_id="D002", scheduled_at="2026-07-22T11:00",
                reason="Headache assessment", status="cancelled", notes=None),
]

SPONSORS = [
    Sponsor(id="hospital-admin-001", display_name="Alex Morgan (Hospital Administrator)",
            department="Hospital Administration", email="alex.morgan@example.invalid"),
    Sponsor(id="clinical-safety-officer-001", display_name="Jordan Lee (Clinical Safety Officer)",
            department="Clinical Governance", email="jordan.lee@example.invalid"),
]


USERS = [
    UserAccount(id="demo-user-001", display_name="Dana Reyes", job_title="Clinic coordinator",
                permissions=json.dumps(["Doctors.Read"])),
    UserAccount(id="demo-user-002", display_name="Sam Ortiz", job_title="Billing clerk",
                permissions=json.dumps([])),
    UserAccount(id="demo-user-003", display_name="Priya Nair", job_title="Care reviewer",
                permissions=json.dumps(["Doctors.Read", "Patients.Read"])),
]


def seed(reset: bool = True) -> None:
    engine = get_engine()
    if reset:
        Base.metadata.drop_all(engine)
    init_db()
    ensure_signing_keys()
    ensure_decision_keys()

    with session_scope() as s:
        for obj in [*SPONSORS, *DOCTORS, *PATIENTS, *APPOINTMENTS, *USERS]:
            s.merge(obj)

    # Agent A, Agent B and the sandbox-only test identity, each with its own
    # sponsor, blueprint, permissions and client credential.
    for blueprint_id, permissions in BLUEPRINT_PERMISSIONS.items():
        if get_blueprint(blueprint_id) is None:
            create_blueprint(blueprint_id, display_name=blueprint_id.replace("-", " ").title(),
                             description=BLUEPRINT_DESCRIPTIONS[blueprint_id],
                             default_permissions=permissions, actor="seed-script")
    for agent_id, base in BASELINES.items():
        if get_agent(agent_id) is None:
            register_agent(
                agent_id,
                display_name=base.display_name,
                blueprint_id=base.blueprint_id,
                sponsor_id=base.sponsor_id,
                permissions=base.permissions,
                actor="seed-script",
            )
        else:
            ensure_credential(agent_id, actor="seed-script")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--keep", action="store_true", help="do not drop existing tables")
    args = parser.parse_args(argv)
    seed(reset=not args.keep)
    print(
        f"Seeded {len(DOCTORS)} doctors, {len(PATIENTS)} patients, {len(APPOINTMENTS)} appointments, "
        f"{len(SPONSORS)} sponsors."
    )
    for agent_id in (BASELINE_AGENT_ID, GOVERNANCE_AGENT_ID, *[a for a in BASELINES if a not in
                                                              (BASELINE_AGENT_ID, GOVERNANCE_AGENT_ID)]):
        a = get_agent(agent_id)
        print(f"  {a.id}: status={a.status}, sponsor={a.sponsor_id}, permissions={a.permissions}, "
              f"credential={'yes' if a.has_credential else 'no'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
