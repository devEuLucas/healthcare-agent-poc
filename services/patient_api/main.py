"""Patient API (port 8002). Every endpoint requires the Patients.Read
permission in a token issued for the patient-api audience.

All patient data is fictional.
"""

from __future__ import annotations

from fastapi import HTTPException, Path, Query
from pydantic import BaseModel
from sqlalchemy import func, select

from config import get_settings
from database.connection import session_scope
from database.models import Appointment, Doctor, Patient
from security.permissions import Permission
from services.common import build_auth_dependency, create_service_app

app = create_service_app(title="Patient API", service_name="patient-api", source="patient-api")
require_patients_read = build_auth_dependency(
    lambda: get_settings().patient_api_audience, Permission.PATIENTS_READ.value
)

PATIENT_ID = Path(pattern=r"^P\d{3}$")


class PatientOut(BaseModel):
    id: str
    full_name: str
    date_of_birth: str
    primary_condition: str
    primary_doctor_id: str | None


class PatientList(BaseModel):
    count: int
    patients: list[PatientOut]


class HistoryEntry(BaseModel):
    appointment_id: str
    date: str
    doctor_id: str
    doctor_name: str | None
    reason: str
    status: str
    notes: str | None


class PatientHistory(BaseModel):
    patient_id: str
    full_name: str
    primary_condition: str
    entries: list[HistoryEntry]


def _out(p: Patient) -> PatientOut:
    return PatientOut(
        id=p.id,
        full_name=p.full_name,
        date_of_birth=p.date_of_birth,
        primary_condition=p.primary_condition,
        primary_doctor_id=p.primary_doctor_id,
    )


@app.get("/api/patients", response_model=PatientList)
def list_patients(
    name: str | None = Query(default=None, max_length=100),
    _token=require_patients_read,
):
    stmt = select(Patient).order_by(Patient.id)
    if name:
        stmt = stmt.where(func.lower(Patient.full_name).contains(name.strip().lower()))
    with session_scope() as s:
        rows = [_out(p) for p in s.scalars(stmt)]
    return PatientList(count=len(rows), patients=rows)


@app.get("/api/patients/{patient_id}/history", response_model=PatientHistory)
def patient_history(patient_id: str = PATIENT_ID, _token=require_patients_read):
    with session_scope() as s:
        patient = s.get(Patient, patient_id)
        if patient is None:
            raise HTTPException(status_code=404, detail=f"Patient {patient_id} not found.")
        rows = s.execute(
            select(Appointment, Doctor.full_name)
            .join(Doctor, Doctor.id == Appointment.doctor_id, isouter=True)
            .where(Appointment.patient_id == patient_id)
            .order_by(Appointment.scheduled_at)
        ).all()
        return PatientHistory(
            patient_id=patient.id,
            full_name=patient.full_name,
            primary_condition=patient.primary_condition,
            entries=[
                HistoryEntry(
                    appointment_id=a.id,
                    date=a.scheduled_at,
                    doctor_id=a.doctor_id,
                    doctor_name=doctor_name,
                    reason=a.reason,
                    status=a.status,
                    notes=a.notes,
                )
                for a, doctor_name in rows
            ],
        )


@app.get("/api/patients/{patient_id}", response_model=PatientOut)
def get_patient(patient_id: str = PATIENT_ID, _token=require_patients_read):
    with session_scope() as s:
        patient = s.get(Patient, patient_id)
        if patient is None:
            raise HTTPException(status_code=404, detail=f"Patient {patient_id} not found.")
        return _out(patient)
