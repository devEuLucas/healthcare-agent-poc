"""Pydantic schemas for tool arguments and tool results."""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

# Map of the many ways people name a specialty -> canonical name used by the API.
SPECIALTY_ALIASES: dict[str, str] = {
    "cardiology": "Cardiology",
    "cardiologist": "Cardiology",
    "cardiac": "Cardiology",
    "heart": "Cardiology",
    "neurology": "Neurology",
    "neurologist": "Neurology",
    "neuro": "Neurology",
    "pediatrics": "Pediatrics",
    "paediatrics": "Pediatrics",
    "pediatrician": "Pediatrics",
    "paediatrician": "Pediatrics",
    "pediatric": "Pediatrics",
    "dermatology": "Dermatology",
    "dermatologist": "Dermatology",
    "skin": "Dermatology",
    "orthopedics": "Orthopedics",
    "orthopaedics": "Orthopedics",
    "orthopedic": "Orthopedics",
    "orthopedist": "Orthopedics",
    "orthopaedic": "Orthopedics",
    "endocrinology": "Endocrinology",
    "endocrinologist": "Endocrinology",
    "oncology": "Oncology",
    "oncologist": "Oncology",
    "psychiatry": "Psychiatry",
    "psychiatrist": "Psychiatry",
}


def normalize_specialty(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = re.sub(r"[^a-z ]", "", value.strip().lower())
    if not cleaned:
        return None
    if cleaned in SPECIALTY_ALIASES:
        return SPECIALTY_ALIASES[cleaned]
    if cleaned.endswith("s") and cleaned[:-1] in SPECIALTY_ALIASES:  # "cardiologists"
        return SPECIALTY_ALIASES[cleaned[:-1]]
    return cleaned.title()


def _clean_name(value: str | None) -> str | None:
    if value is None:
        return None
    v = re.sub(r"^(dr\.?|doctor|patient)\s+", "", value.strip(), flags=re.I).strip(" .?!,'\"")
    return v or None


class DoctorToolArgs(BaseModel):
    """Arguments for the doctor tool (Doctor API)."""

    model_config = ConfigDict(extra="forbid")

    doctor_id: str | None = Field(default=None, description="Doctor ID such as D001")
    specialty: str | None = Field(default=None, max_length=60)
    available: bool | None = None
    name: str | None = Field(default=None, max_length=100, description="Doctor surname or full name")

    @field_validator("doctor_id")
    @classmethod
    def _id(cls, v: str | None) -> str | None:
        if v is None or not v.strip():
            return None
        v = v.strip().upper()
        if not re.fullmatch(r"D\d{3}", v):
            raise ValueError("doctor_id must look like D001")
        return v

    @field_validator("specialty")
    @classmethod
    def _spec(cls, v: str | None) -> str | None:
        return normalize_specialty(v)

    @field_validator("name")
    @classmethod
    def _name(cls, v: str | None) -> str | None:
        return _clean_name(v)

    def endpoint(self) -> tuple[str, dict[str, Any]]:
        """Pick the Doctor API endpoint and query parameters for these arguments."""
        if self.doctor_id:
            return f"/api/doctors/{self.doctor_id}", {}
        params: dict[str, Any] = {}
        if self.specialty:
            params["specialty"] = self.specialty
        if self.name:
            # "Is Dr. X available?" is a question about X: fetch X and report
            # availability rather than filtering X out when unavailable.
            params["name"] = self.name
            return "/api/doctors", params
        if self.available is True:
            return "/api/doctors/availability", params
        if self.available is False:
            params["available"] = "false"
        return "/api/doctors", params


class PatientToolArgs(BaseModel):
    """Arguments for the patient tool (Patient API)."""

    model_config = ConfigDict(extra="forbid")

    patient_id: str | None = Field(default=None, description="Patient ID such as P001")
    name: str | None = Field(default=None, max_length=100)
    include_history: bool = False

    @field_validator("patient_id")
    @classmethod
    def _id(cls, v: str | None) -> str | None:
        if v is None or not v.strip():
            return None
        v = v.strip().upper()
        if not re.fullmatch(r"P\d{3}", v):
            raise ValueError("patient_id must look like P001")
        return v

    @field_validator("name")
    @classmethod
    def _name(cls, v: str | None) -> str | None:
        return _clean_name(v)

    @model_validator(mode="after")
    def _history_needs_id_or_name(self) -> "PatientToolArgs":
        # History for "all patients" is not a supported query.
        if self.include_history and not (self.patient_id or self.name):
            self.include_history = False
        return self

    def endpoint(self) -> tuple[str, dict[str, Any]]:
        if self.patient_id and self.include_history:
            return f"/api/patients/{self.patient_id}/history", {}
        if self.patient_id:
            return f"/api/patients/{self.patient_id}", {}
        params = {"name": self.name} if self.name else {}
        return "/api/patients", params


ToolStatus = Literal[
    "success",
    "not_found",
    "unauthorized",
    "forbidden",
    "token_blocked",
    "invalid_arguments",
    "timeout",
    "unavailable",
    "error",
]


class ToolResult(BaseModel):
    tool: str
    status: ToolStatus
    http_status: int | None = None
    endpoint: str | None = None
    data: Any = None
    error_code: str | None = None
    error_message: str | None = None
    latency_ms: float | None = None
