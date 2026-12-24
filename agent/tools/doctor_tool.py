"""Tool A: doctor lookup through the Doctor API."""

from __future__ import annotations

from agent.tools.base import ClientFactory, call_api, default_client_factory
from agent.tools.schemas import DoctorToolArgs, ToolResult
from config import get_settings

NAME = "doctor_tool"
DESCRIPTION = (
    "Look up doctors: search by specialty, availability or name, list available "
    "doctors, or fetch one doctor by ID (e.g. D001)."
)
ARGS_SCHEMA = DoctorToolArgs


def audience() -> str:
    return get_settings().doctor_api_audience


async def run(
    args: DoctorToolArgs,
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
        base_url=s.doctor_api_url,
        path=path,
        params=params,
        token=token,
        timeout=s.tool_timeout_seconds,
        request_id=request_id,
        user_id=user_id,
        client_factory=client_factory,
    )
