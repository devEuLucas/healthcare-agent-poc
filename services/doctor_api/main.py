"""Doctor API (port 8001). Every endpoint requires the Doctors.Read permission
in a token issued for the doctor-api audience.

Static routes (/api/doctors/availability) are declared before the
parameterised route (/api/doctors/{doctor_id}) so "availability" is never
treated as a doctor ID.
"""

from __future__ import annotations

from fastapi import HTTPException, Path, Query
from pydantic import BaseModel
from sqlalchemy import func, select

from config import get_settings
from database.connection import session_scope
from database.models import Doctor
from security.permissions import Permission
from services.common import build_auth_dependency, create_service_app

app = create_service_app(title="Doctor API", service_name="doctor-api", source="doctor-api")
require_doctors_read = build_auth_dependency(
    lambda: get_settings().doctor_api_audience, Permission.DOCTORS_READ.value
)


class DoctorOut(BaseModel):
    id: str
    full_name: str
    specialty: str
    available: bool
    next_available_slot: str | None
    clinic_location: str


class DoctorList(BaseModel):
    count: int
    doctors: list[DoctorOut]


def _out(d: Doctor) -> DoctorOut:
    return DoctorOut(
        id=d.id,
        full_name=d.full_name,
        specialty=d.specialty,
        available=d.available,
        next_available_slot=d.next_available_slot,
        clinic_location=d.clinic_location,
    )


def _query(specialty: str | None, available: bool | None, name: str | None) -> DoctorList:
    stmt = select(Doctor)
    if specialty:
        stmt = stmt.where(func.lower(Doctor.specialty) == specialty.strip().lower())
    if available is not None:
        stmt = stmt.where(Doctor.available == available)
    if name:
        stmt = stmt.where(func.lower(Doctor.full_name).contains(name.strip().lower()))
    with session_scope() as s:
        rows = [_out(d) for d in s.scalars(stmt.order_by(Doctor.id))]
    return DoctorList(count=len(rows), doctors=rows)


@app.get("/api/doctors", response_model=DoctorList)
def list_doctors(
    specialty: str | None = Query(default=None, max_length=60),
    available: bool | None = Query(default=None),
    name: str | None = Query(default=None, max_length=100),
    _token=require_doctors_read,
):
    return _query(specialty, available, name)


@app.get("/api/doctors/availability", response_model=DoctorList)
def available_doctors(
    specialty: str | None = Query(default=None, max_length=60),
    _token=require_doctors_read,
):
    return _query(specialty, True, None)


@app.get("/api/doctors/{doctor_id}", response_model=DoctorOut)
def get_doctor(
    doctor_id: str = Path(pattern=r"^D\d{3}$"),
    _token=require_doctors_read,
):
    with session_scope() as s:
        doctor = s.get(Doctor, doctor_id)
        if doctor is None:
            raise HTTPException(status_code=404, detail=f"Doctor {doctor_id} not found.")
        return _out(doctor)
