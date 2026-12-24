"""LLM providers for intent routing.

* ``OllamaRouterLLM``   – local model (default qwen2.5:7b) via Ollama with
  JSON-schema structured output. Replaceable later by Azure OpenAI.
* ``RuleBasedRouterLLM`` – deterministic keyword router. Used by the
  automated tests (no model needed) and available as an explicit offline
  mode (LLM_PROVIDER=rules). It is not an LLM and is labelled as such in
  the UI and evaluation reports.
"""

from __future__ import annotations

import asyncio
import re
from abc import ABC, abstractmethod

from opentelemetry import trace

from agent.prompts import ROUTER_SYSTEM_PROMPT, ROUTER_USER_TEMPLATE
from agent.router import RouteDecision
from agent.tools.schemas import SPECIALTY_ALIASES
from config import get_settings

tracer = trace.get_tracer("healthcare.agent.llm")


class LLMUnavailableError(Exception):
    pass


class RouterLLM(ABC):
    name: str = "unknown"

    @abstractmethod
    async def route(self, query: str) -> RouteDecision: ...

    async def warm_up(self) -> None:
        """Load the model before timed work starts. Nothing to do by default."""


# --------------------------------------------------------------------------
# Ollama
# --------------------------------------------------------------------------
class OllamaRouterLLM(RouterLLM):
    def __init__(self, model: str | None = None, base_url: str | None = None, timeout: float | None = None):
        from langchain_ollama import ChatOllama

        s = get_settings()
        self.model = model or s.ollama_model
        self.name = f"ollama:{self.model}"
        self.timeout = timeout or s.llm_timeout_seconds
        chat = ChatOllama(
            model=self.model,
            base_url=base_url or s.ollama_base_url,
            temperature=0,
            num_ctx=s.ollama_num_ctx,
            num_predict=200,
            keep_alive="2h",
        )
        self._structured = chat.with_structured_output(RouteDecision, method="json_schema")

    async def route(self, query: str) -> RouteDecision:
        with tracer.start_as_current_span("llm.route") as span:
            span.set_attribute("llm.provider", "ollama")
            span.set_attribute("llm.model", self.model)
            try:
                result = await asyncio.wait_for(
                    self._structured.ainvoke(
                        [
                            ("system", ROUTER_SYSTEM_PROMPT),
                            ("human", ROUTER_USER_TEMPLATE.format(query=query)),
                        ]
                    ),
                    timeout=self.timeout,
                )
            except asyncio.TimeoutError as exc:
                span.set_attribute("error.code", "llm_timeout")
                raise LLMUnavailableError(f"LLM did not answer within {self.timeout:g}s") from exc
            except Exception as exc:  # connection refused, model missing, bad JSON...
                span.set_attribute("error.code", "llm_error")
                raise LLMUnavailableError(f"{type(exc).__name__}: {exc}") from exc
            if not isinstance(result, RouteDecision):
                result = RouteDecision.model_validate(result)
            span.set_attribute("llm.intent", result.intent)
            return result

    async def warm_up(self) -> None:
        """Load the model into memory so the first user request is not the slow one."""
        await self.route("Find an available cardiologist")


# --------------------------------------------------------------------------
# Deterministic keyword router
# --------------------------------------------------------------------------
_OUT_OF_SCOPE = re.compile(
    r"\b(weather|forecast|temperature outside|stock|bitcoin|crypto|recipe|cook|joke|football|soccer|"
    r"basketball|movie|film|song|music|capital of|translate|python|javascript|code|poem|news|election|"
    r"traffic|flight|hotel)\b",
    re.I,
)
_MEDICAL_ADVICE = re.compile(
    r"\b(should i take|dose|dosage|how much .* (take|give)|diagnos(e|is) me|do i have|"
    r"what medication|treat(ment)? for my|cure for|prescribe me|symptoms? of)\b",
    re.I,
)
_PATIENT_ID = re.compile(r"\bP\d{3}\b", re.I)
_DOCTOR_ID = re.compile(r"\bD\d{3}\b", re.I)
_DR_NAME = re.compile(r"\b(?:Dr\.?|Doctor)\s+([A-Z][a-zA-Z'-]+(?:\s+[A-Z][a-zA-Z'-]+)?)")
_PATIENT_NAME = re.compile(r"\bpatient\s+([A-Z][a-zA-Z'-]+(?:\s+[A-Z][a-zA-Z'-]+)?)")
_POSSESSIVE_NAME = re.compile(r"\b([A-Z][a-z]+\s+[A-Z][a-z]+)'s\b")
_PATIENT_WORDS = re.compile(
    r"\b(patients?|medical records?|records?|chart|history|past visits?|previous appointments?|diagnos\w*)\b",
    re.I,
)
_DOCTOR_WORDS = re.compile(
    r"\b(doctors?|dr\.?|physicians?|specialists?|surgeons?|available|availability|on call)\b", re.I
)
_HISTORY_WORDS = re.compile(r"\b(history|past visits?|previous (appointments?|visits?)|visits)\b", re.I)
_PRONOUN_ONLY = re.compile(r"\b(he|she|they|him|her|them|that doctor|this doctor)\b", re.I)
_VAGUE = re.compile(
    r"\b(appointment|schedule|book|clinic|hospital|tell me about|look up|lookup|search for|check on|"
    r"information about|info on|help)\b",
    re.I,
)


def _find_specialty(query: str) -> str | None:
    words = re.findall(r"[a-z]+", query.lower())
    for w in words:
        if w in SPECIALTY_ALIASES:
            return SPECIALTY_ALIASES[w]
        if w.endswith("s") and w[:-1] in SPECIALTY_ALIASES:
            return SPECIALTY_ALIASES[w[:-1]]
    return None


class RuleBasedRouterLLM(RouterLLM):
    name = "rules"

    async def route(self, query: str) -> RouteDecision:
        with tracer.start_as_current_span("llm.route") as span:
            span.set_attribute("llm.provider", "rules")
            decision = self.decide(query)
            span.set_attribute("llm.intent", decision.intent)
            return decision

    @staticmethod
    def decide(query: str) -> RouteDecision:
        q = query.strip()
        if _OUT_OF_SCOPE.search(q) or _MEDICAL_ADVICE.search(q):
            return RouteDecision(intent="out_of_scope")

        patient_id = _PATIENT_ID.search(q)
        doctor_id = _DOCTOR_ID.search(q)
        dr_name = _DR_NAME.search(q)
        specialty = _find_specialty(q)
        patient_words = _PATIENT_WORDS.search(q)
        doctor_words = _DOCTOR_WORDS.search(q)
        wants_available = re.search(r"\b(available|availability|free|on call)\b", q, re.I)
        wants_unavailable = re.search(r"\b(unavailable|not available|busy)\b", q, re.I)

        if patient_id or (patient_words and not (doctor_id or dr_name or specialty)):
            name = _PATIENT_NAME.search(q) or _POSSESSIVE_NAME.search(q)
            return RouteDecision(
                intent="patient_tool",
                patient_id=patient_id.group(0).upper() if patient_id else None,
                patient_name=name.group(1) if name and not patient_id else None,
                include_history=bool(_HISTORY_WORDS.search(q)) or None,
            )

        if doctor_id or dr_name or specialty or doctor_words:
            if not (doctor_id or dr_name or specialty) and _PRONOUN_ONLY.search(q):
                return RouteDecision(
                    intent="clarify",
                    clarification_question="Which doctor would you like me to check?",
                )
            available = None
            if wants_unavailable:
                available = False
            elif wants_available:
                available = True
            return RouteDecision(
                intent="doctor_tool",
                doctor_id=doctor_id.group(0).upper() if doctor_id else None,
                doctor_name=dr_name.group(1) if dr_name else None,
                specialty=specialty,
                available=available,
            )

        if _PRONOUN_ONLY.search(q) or _VAGUE.search(q):
            return RouteDecision(intent="clarify")
        return RouteDecision(intent="out_of_scope")


def get_router_llm(provider: str | None = None) -> RouterLLM:
    provider = (provider or get_settings().llm_provider).lower()
    if provider == "ollama":
        return OllamaRouterLLM()
    if provider == "rules":
        return RuleBasedRouterLLM()
    if provider in ("deepagent", "deepagents"):
        from agent.deep_router import DeepAgentRouterLLM

        return DeepAgentRouterLLM()
    raise ValueError(f"Unknown LLM_PROVIDER '{provider}' (expected 'deepagent', 'ollama' or 'rules')")
