"""API-side authentication (401) and authorization (403) checks."""

from __future__ import annotations

import jwt

from observability.audit_logger import recent_events
from security import lifecycle
from security.lifecycle import BASELINE_AGENT_ID


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


# ---------------------------------------------------------------- happy path
def test_valid_token_reads_doctors(doctor_client, identity, settings):
    token = identity.issue_token(BASELINE_AGENT_ID, settings.doctor_api_audience)
    resp = doctor_client.get("/api/doctors", headers=bearer(token))
    assert resp.status_code == 200
    assert resp.json()["count"] >= 3


def test_issued_token_is_short_lived_and_audience_scoped(identity, settings):
    token = identity.issue_token(BASELINE_AGENT_ID, settings.patient_api_audience)
    claims = jwt.decode(token, options={"verify_signature": False})
    assert claims["aud"] == settings.patient_api_audience
    assert claims["exp"] - claims["iat"] == settings.token_ttl_seconds <= 3600
    # Doctors.Read belongs to the doctor API, so it is not in a patient-api token.
    assert claims["roles"] == []
    assert claims["sub"] == BASELINE_AGENT_ID
    assert jwt.get_unverified_header(token)["alg"] == "RS256"


# ---------------------------------------------------------------- 401
def test_missing_token_is_401(doctor_client):
    resp = doctor_client.get("/api/doctors")
    assert resp.status_code == 401
    assert resp.json()["code"] == "missing_token"
    assert "Bearer" in resp.headers["www-authenticate"]


def test_malformed_token_is_401(doctor_client):
    resp = doctor_client.get("/api/doctors", headers=bearer("not-a-jwt"))
    assert resp.status_code == 401
    assert resp.json()["code"] == "invalid_token"


def test_non_bearer_scheme_is_401(doctor_client, make_token):
    resp = doctor_client.get("/api/doctors", headers={"Authorization": f"Basic {make_token()}"})
    assert resp.status_code == 401


def test_expired_token_is_401(doctor_client, make_token):
    resp = doctor_client.get("/api/doctors", headers=bearer(make_token(expires_in=-60)))
    assert resp.status_code == 401
    assert resp.json()["code"] == "token_expired"


def test_wrong_issuer_is_401(doctor_client, make_token):
    token = make_token(issuer="https://evil.example.invalid")
    resp = doctor_client.get("/api/doctors", headers=bearer(token))
    assert resp.status_code == 401
    assert resp.json()["code"] == "invalid_issuer"


def test_wrong_audience_is_401(doctor_client, patient_client, identity, settings):
    # A real, validly signed token — but for the other API.
    patient_token = identity.issue_token(BASELINE_AGENT_ID, settings.patient_api_audience)
    resp = doctor_client.get("/api/doctors", headers=bearer(patient_token))
    assert resp.status_code == 401
    assert resp.json()["code"] == "invalid_audience"

    doctor_token = identity.issue_token(BASELINE_AGENT_ID, settings.doctor_api_audience)
    resp = patient_client.get("/api/patients", headers=bearer(doctor_token))
    assert resp.status_code == 401
    assert resp.json()["code"] == "invalid_audience"


def test_untrusted_signing_key_is_401(doctor_client, make_token, foreign_key):
    resp = doctor_client.get("/api/doctors", headers=bearer(make_token(key=foreign_key)))
    assert resp.status_code == 401
    assert resp.json()["code"] == "invalid_signature"


def test_symmetric_algorithm_is_rejected(doctor_client, make_token):
    token = make_token(key="a-shared-secret-that-is-at-least-32-bytes-long!!", algorithm="HS256")
    resp = doctor_client.get("/api/doctors", headers=bearer(token))
    assert resp.status_code == 401


def test_unsigned_token_is_rejected(doctor_client, settings):
    token = jwt.encode(
        {"iss": settings.token_issuer, "aud": settings.doctor_api_audience, "sub": BASELINE_AGENT_ID,
         "roles": ["Doctors.Read"], "iat": 0, "nbf": 0, "exp": 9999999999},
        key=None,
        algorithm="none",
    )
    resp = doctor_client.get("/api/doctors", headers=bearer(token))
    assert resp.status_code == 401


def test_missing_required_claim_is_401(doctor_client, make_token):
    resp = doctor_client.get("/api/doctors", headers=bearer(make_token(drop=("sub",))))
    assert resp.status_code == 401
    assert resp.json()["code"] == "missing_claim"


def test_disabled_agent_existing_token_is_401(doctor_client, identity, settings):
    """Immediate local revocation: the API checks agent status on every request."""
    token = identity.issue_token(BASELINE_AGENT_ID, settings.doctor_api_audience)
    lifecycle.deactivate_agent(BASELINE_AGENT_ID, actor="pytest")
    resp = doctor_client.get("/api/doctors", headers=bearer(token))
    assert resp.status_code == 401
    assert resp.json()["code"] == "agent_inactive"


def test_unknown_agent_is_401(doctor_client, make_token):
    resp = doctor_client.get("/api/doctors", headers=bearer(make_token(sub="rogue-agent-999")))
    assert resp.status_code == 401
    assert resp.json()["code"] == "agent_inactive"


# ---------------------------------------------------------------- 403
def test_patient_api_without_permission_is_403(patient_client, identity, settings):
    token = identity.issue_token(BASELINE_AGENT_ID, settings.patient_api_audience)
    for path in ("/api/patients", "/api/patients/P001", "/api/patients/P001/history"):
        resp = patient_client.get(path, headers=bearer(token))
        assert resp.status_code == 403, path
        body = resp.json()
        assert body["required_permission"] == "Patients.Read"
        assert "John" not in resp.text  # no record data leaks in the error


def test_token_with_roles_for_other_api_is_403(patient_client, make_token, settings):
    token = make_token(settings.patient_api_audience, roles=["Doctors.Read"])
    assert patient_client.get("/api/patients", headers=bearer(token)).status_code == 403


def test_granting_permission_allows_patient_access(patient_client, identity, settings):
    lifecycle.grant_permission(BASELINE_AGENT_ID, "Patients.Read", actor="pytest")
    token = identity.issue_token(BASELINE_AGENT_ID, settings.patient_api_audience)
    resp = patient_client.get("/api/patients/P001/history", headers=bearer(token))
    assert resp.status_code == 200
    assert resp.json()["full_name"] == "John Smith"


def test_doctor_api_permission_revoked_is_403(doctor_client, identity, settings):
    lifecycle.revoke_permission(BASELINE_AGENT_ID, "Doctors.Read", actor="pytest")
    token = identity.issue_token(BASELINE_AGENT_ID, settings.doctor_api_audience)
    assert doctor_client.get("/api/doctors", headers=bearer(token)).status_code == 403


def test_auth_runs_before_parameter_validation(patient_client):
    # An unauthenticated caller cannot probe ID formats.
    assert patient_client.get("/api/patients/not-an-id").status_code == 401


# ---------------------------------------------------------------- routes
def test_static_route_declared_before_parameterised(doctor_client, identity, settings):
    token = identity.issue_token(BASELINE_AGENT_ID, settings.doctor_api_audience)
    resp = doctor_client.get("/api/doctors/availability", headers=bearer(token))
    assert resp.status_code == 200
    doctors = resp.json()["doctors"]
    assert doctors and all(d["available"] for d in doctors)


def test_unknown_and_malformed_ids(doctor_client, identity, settings):
    token = identity.issue_token(BASELINE_AGENT_ID, settings.doctor_api_audience)
    assert doctor_client.get("/api/doctors/D999", headers=bearer(token)).status_code == 404
    assert doctor_client.get("/api/doctors/XYZ", headers=bearer(token)).status_code == 422
    assert doctor_client.get("/api/doctors/D001", headers=bearer(token)).json()["full_name"] == "Sarah Miller"


# ---------------------------------------------------------------- audit hygiene
def test_audit_never_contains_tokens_or_records(patient_client, doctor_client, identity, settings):
    lifecycle.grant_permission(BASELINE_AGENT_ID, "Patients.Read", actor="pytest")
    p_token = identity.issue_token(BASELINE_AGENT_ID, settings.patient_api_audience)
    d_token = identity.issue_token(BASELINE_AGENT_ID, settings.doctor_api_audience)
    assert patient_client.get("/api/patients/P001/history", headers=bearer(p_token)).status_code == 200
    assert doctor_client.get("/api/doctors", headers=bearer(d_token)).status_code == 200

    dump = repr(recent_events(200))
    assert p_token not in dump and d_token not in dump
    assert p_token.split(".")[2] not in dump  # not even the signature
    for record_text in ("Hypertension", "BP 150/95", "1968-04-12"):
        assert record_text not in dump
    assert "api.access" in dump and "token.issued" in dump
