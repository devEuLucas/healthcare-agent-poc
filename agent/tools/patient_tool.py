"""Tool B: patient lookup through the Patient API."""

from __future__ import annotations

from agent.tools.base import ClientFactory, call_api, default_client_factory
from agent.tools.schemas import PatientToolArgs, ToolResult
from config import get_settings

NAME = "patient_tool"
DESCRIPTION = (
    "Look up patients: list or search patients by name, fetch one patient by ID "
    "(e.g. P001), or fetch a patient's appointment history."
)
ARGS_SCHEMA = PatientToolArgs


def audience() -> str:
    return get_settings().patient_api_audience


async def run(
    args: PatientToolArgs,
    *,
    token: str,
    request_id: str,
    user_id: str,
    client_factory: ClientFactory = default_client_factory,
) -> ToolResult:
    s = get_settings()
    path, params = args.endpoint()
    return await call_api(
        tool=NAME,
        base_url=s.patient_api_url,
        path=path,
        params=params,
        token=token,
        timeout=s.tool_timeout_seconds,
        request_id=request_id,
        user_id=user_id,
        client_factory=client_factory,
    )
