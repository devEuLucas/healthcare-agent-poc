"""Tool argument schemas, endpoint selection and HTTP result handling."""

from __future__ import annotations

import httpx
import pytest
from pydantic import ValidationError

from agent.tools import doctor_tool, patient_tool
from agent.tools.schemas import DoctorToolArgs, PatientToolArgs, normalize_specialty
from security.lifecycle import BASELINE_AGENT_ID


# ---------------------------------------------------------------- schemas
@pytest.mark.parametrize(
    "raw,expected",
    [("cardiologist", "Cardiology"), ("Cardiologists", "Cardiology"), ("heart", "Cardiology"),
     ("paediatrician", "Pediatrics"), ("NEUROLOGY", "Neurology"), ("podiatry", "Podiatry"),
     ("", None), (None, None)],
)
def test_specialty_normalisation(raw, expected):
    assert normalize_specialty(raw) == expected


@pytest.mark.parametrize(
    "args,endpoint,params",
    [
        ({"specialty": "cardiologist", "available": True}, "/api/doctors/availability", {"specialty": "Cardiology"}),
        ({"available": True}, "/api/doctors/availability", {}),
        ({"name": "Dr. Miller", "available": True}, "/api/doctors", {"name": "Miller"}),
        ({"doctor_id": "d002"}, "/api/doctors/D002", {}),
        ({"specialty": "Neurology"}, "/api/doctors", {"specialty": "Neurology"}),
        ({"available": False}, "/api/doctors", {"available": "false"}),
    ],
)
def test_doctor_endpoint_selection(args, endpoint, params):
    assert DoctorToolArgs.model_validate(args).endpoint() == (endpoint, params)


@pytest.mark.parametrize(
    "args,endpoint,params",
    [
        ({"patient_id": "P001", "include_history": True}, "/api/patients/P001/history", {}),
        ({"patient_id": "p003"}, "/api/patients/P003", {}),
        ({"name": "Mary Johnson"}, "/api/patients", {"name": "Mary Johnson"}),
        ({}, "/api/patients", {}),
        ({"include_history": True}, "/api/patients", {}),  # history needs a patient
    ],
)
def test_patient_endpoint_selection(args, endpoint, params):
    assert PatientToolArgs.model_validate(args).endpoint() == (endpoint, params)


@pytest.mark.parametrize(
    "schema,args",
    [
        (DoctorToolArgs, {"doctor_id": "D12"}),
        (DoctorToolArgs, {"doctor_id": "P001"}),
        (DoctorToolArgs, {"unexpected": 1}),
        (PatientToolArgs, {"patient_id": "1"}),
        (PatientToolArgs, {"patient_id": "P001; DROP TABLE patients"}),
        (DoctorToolArgs, {"available": "maybe"}),
    ],
)
def test_invalid_arguments_rejected(schema, args):
    with pytest.raises(ValidationError):
        schema.model_validate(args)


# ---------------------------------------------------------------- execution
async def test_doctor_tool_success(identity, settings, asgi_client_factory):
    token = identity.issue_token(BASELINE_AGENT_ID, settings.doctor_api_audience)
    result = await doctor_tool.run(
        DoctorToolArgs(specialty="Cardiology", available=True),
        token=token, request_id="r1", user_id="u1", client_factory=asgi_client_factory,
    )
    assert result.status == "success" and result.http_status == 200
    assert [d["id"] for d in result.data["doctors"]] == ["D001"]


async def test_doctor_tool_not_found(identity, settings, asgi_client_factory):
    token = identity.issue_token(BASELINE_AGENT_ID, settings.doctor_api_audience)
    result = await doctor_tool.run(
        DoctorToolArgs(doctor_id="D404"), token=token, request_id="r", user_id="u",
        client_factory=asgi_client_factory,
    )
    assert result.status == "not_found" and result.http_status == 404 and result.data is None


async def test_patient_tool_forbidden_returns_no_data(identity, settings, asgi_client_factory):
    token = identity.issue_token(BASELINE_AGENT_ID, settings.patient_api_audience)
    result = await patient_tool.run(
        PatientToolArgs(patient_id="P001", include_history=True), token=token,
        request_id="r", user_id="u", client_factory=asgi_client_factory,
    )
    assert result.status == "forbidden" and result.http_status == 403
    assert result.data is None
    assert result.error_code == "insufficient_permission"


async def test_tool_with_bad_token_is_unauthorized(asgi_client_factory):
    result = await doctor_tool.run(
        DoctorToolArgs(), token="garbage", request_id="r", user_id="u", client_factory=asgi_client_factory,
    )
    assert result.status == "unauthorized" and result.http_status == 401


def _mock_factory(handler):
    def factory(base_url, timeout):
        return httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url=base_url, timeout=timeout)

    return factory


async def test_tool_timeout_is_reported_not_fabricated():
    def handler(request):
        raise httpx.ReadTimeout("slow", request=request)

    result = await doctor_tool.run(
        DoctorToolArgs(), token="t", request_id="r", user_id="u", client_factory=_mock_factory(handler)
    )
    assert result.status == "timeout" and result.data is None and result.http_status is None


async def test_tool_connection_error_is_reported():
    def handler(request):
        raise httpx.ConnectError("refused", request=request)

    result = await patient_tool.run(
        PatientToolArgs(), token="t", request_id="r", user_id="u", client_factory=_mock_factory(handler)
    )
    assert result.status == "unavailable" and result.data is None


async def test_tool_server_error_is_reported():
    result = await doctor_tool.run(
        DoctorToolArgs(), token="t", request_id="r", user_id="u",
        client_factory=_mock_factory(lambda req: httpx.Response(500, text="boom")),
    )
    assert result.status == "error" and result.http_status == 500 and result.data is None


async def test_tool_sends_correlation_headers(identity, settings):
    seen = {}

    def handler(request):
        seen.update(request.headers)
        return httpx.Response(200, json={"count": 0, "doctors": []})

    await doctor_tool.run(
        DoctorToolArgs(), token="tok", request_id="req-123", user_id="user-9",
        client_factory=_mock_factory(handler),
    )
    assert seen["authorization"] == "Bearer tok"
    assert seen["x-request-id"] == "req-123" and seen["x-user-id"] == "user-9"
