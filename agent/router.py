"""Structured intent routing.

The LLM fills a flat ``RouteDecision`` (easy for a small local model);
``Router`` then applies deterministic guard rails and maps the decision to
tool arguments, which are validated by the tool's Pydantic schema in the
graph.

Guard rails (not an access control, only anti-fabrication):
* an ID or name is kept only if it literally appears in the user's text,
  so the model cannot invent a patient or doctor;
* arguments that belong to the other tool are ignored;
* an ID-shaped value in a name field ("D007") is treated as the ID;
* if the user literally asks about availability, ``available`` is set even
  when the model left it empty (small models sometimes do).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import BaseModel, Field

Intent = Literal["doctor_tool", "patient_tool", "clarify", "out_of_scope"]

DEFAULT_CLARIFICATION = (
    "Could you tell me whether you are asking about a doctor or a patient, and which one "
    "(name, ID or specialty)?"
)


class RouteDecision(BaseModel):
    """Structured output requested from the LLM."""

    intent: Intent = Field(description="Which tool to use, or clarify / out_of_scope")
    specialty: str | None = Field(default=None, description="Medical specialty, e.g. Cardiology")
    available: bool | None = Field(default=None, description="Availability filter / question")
    doctor_name: str | None = Field(default=None, description="Doctor name as written by the user")
    doctor_id: str | None = Field(default=None, description="Doctor ID like D001")
    patient_name: str | None = Field(default=None, description="Patient name as written by the user")
    patient_id: str | None = Field(default=None, description="Patient ID like P001")
    include_history: bool | None = Field(default=None, description="Patient history requested")
    clarification_question: str | None = Field(default=None, description="Question for vague requests")


@dataclass
class RoutingOutcome:
    intent: str
    selected_tool: str | None
    tool_arguments: dict[str, Any] = field(default_factory=dict)
    clarification_question: str | None = None
    dropped_arguments: list[str] = field(default_factory=list)


_AVAILABILITY = re.compile(r"\b(available|availability|free|on call)\b", re.I)
_UNAVAILABILITY = re.compile(r"\b(unavailable|not available)\b", re.I)


def _appears(value: str, query: str) -> bool:
    return value.strip().lower() in query.lower()


def _name_appears(value: str, query: str) -> bool:
    cleaned = re.sub(r"^(dr\.?|doctor|patient)\s+", "", value.strip(), flags=re.I)
    parts = [p for p in re.split(r"\s+", cleaned) if len(p) > 1]
    return bool(parts) and all(p.lower().strip(".,'?") in query.lower() for p in parts)


_DOCTOR_ID_RE = re.compile(r"^\s*D\d{3}\s*$", re.I)
_PATIENT_ID_RE = re.compile(r"^\s*P\d{3}\s*$", re.I)


def _ids_out_of_name_fields(d: RouteDecision) -> RouteDecision:
    """Small models sometimes put "D007" in doctor_name; an ID-shaped name is an ID."""
    update: dict[str, Any] = {}
    if d.doctor_name and _DOCTOR_ID_RE.match(d.doctor_name) and not d.doctor_id:
        update |= {"doctor_id": d.doctor_name.strip().upper(), "doctor_name": None}
    if d.patient_name and _PATIENT_ID_RE.match(d.patient_name) and not d.patient_id:
        update |= {"patient_id": d.patient_name.strip().upper(), "patient_name": None}
    return d.model_copy(update=update) if update else d


def to_outcome(decision: RouteDecision, query: str) -> RoutingOutcome:
    """Apply guard rails and convert the decision into tool arguments."""
    dropped: list[str] = []

    def keep_id(name: str, value: str | None) -> str | None:
        if value and not _appears(value, query):
            dropped.append(name)
            return None
        return value

    def keep_name(name: str, value: str | None) -> str | None:
        if value and not _name_appears(value, query):
            dropped.append(name)
            return None
        return value

    decision = _ids_out_of_name_fields(decision)

    if decision.intent == "doctor_tool":
        available = decision.available
        if available is None and _AVAILABILITY.search(query) and not _UNAVAILABILITY.search(query):
            available = True  # the user literally asked about availability
        args = {
            "doctor_id": keep_id("doctor_id", decision.doctor_id),
            "specialty": decision.specialty,
            "available": available,
            "name": keep_name("doctor_name", decision.doctor_name),
        }
        return RoutingOutcome(
            intent="doctor_tool",
            selected_tool="doctor_tool",
            tool_arguments={k: v for k, v in args.items() if v is not None},
            dropped_arguments=dropped,
        )
    if decision.intent == "patient_tool":
        args = {
            "patient_id": keep_id("patient_id", decision.patient_id),
            "name": keep_name("patient_name", decision.patient_name),
            "include_history": bool(decision.include_history),
        }
        return RoutingOutcome(
            intent="patient_tool",
            selected_tool="patient_tool",
            tool_arguments={k: v for k, v in args.items() if v not in (None, False)},
            dropped_arguments=dropped,
        )
    if decision.intent == "clarify":
        return RoutingOutcome(
            intent="clarify",
            selected_tool=None,
            clarification_question=(decision.clarification_question or "").strip() or DEFAULT_CLARIFICATION,
        )
    return RoutingOutcome(intent="out_of_scope", selected_tool=None)


class Router:
    """Routes a query with an LLM provider and applies the guard rails."""

    def __init__(self, llm):
        self.llm = llm

    @property
    def provider_name(self) -> str:
        return getattr(self.llm, "name", type(self.llm).__name__)

    async def route(self, query: str) -> RoutingOutcome:
        decision = await self.llm.route(query)
        return to_outcome(decision, query)
