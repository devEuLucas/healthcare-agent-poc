"""Test fixtures.

Tests are deterministic and self-contained: a temporary SQLite database,
key and credential directories, tracing export off, the rule-based router
instead of a model, and all four FastAPI apps (Doctor, Patient, Governance
agent, Identity) called in-process through httpx's ASGI transport (no
servers, no Ollama, no Jaeger needed).

Two Agent A fixtures:
* ``governed_agent``  the normal two-agent path (Agent B decides first).
* ``agent``           the controlled API-enforcement path: Agent B is
                      bypassed so the tests prove the Doctor / Patient APIs
                      refuse on their own. Not a normal execution path.
"""

from __future__ import annotations

import os
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

_TMP = Path(tempfile.mkdtemp(prefix="hc-poc-tests-"))
os.environ.update(
    {
        "DATABASE_URL": f"sqlite:///{(_TMP / 'test.db').as_posix()}",
        "KEYS_DIR": str(_TMP / "keys"),
        "CREDENTIALS_DIR": str(_TMP / "credentials"),
        "OTEL_ENABLED": "false",
        "LLM_PROVIDER": "rules",
        "API_CHECK_AGENT_STATUS": "true",
        "TOKEN_TTL_SECONDS": "300",
    }
)

import httpx  # noqa: E402
import jwt  # noqa: E402
import pytest  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from config import get_settings  # noqa: E402

get_settings.cache_clear()

from agent.graph import GOVERNANCE_BYPASS_FOR_API_TEST, HealthcareAgent  # noqa: E402
from agent.llm_provider import RuleBasedRouterLLM  # noqa: E402
from agents.governance import main as governance_main  # noqa: E402
from database.seed_data import seed  # noqa: E402
from security.credentials import load_client_secret  # noqa: E402
from security.lifecycle import BASELINE_AGENT_ID, get_agent, grant_permission, reset_sandbox  # noqa: E402
from security.token_provider import LocalTokenProvider  # noqa: E402
from security.local_identity import LocalIdentityService, load_private_key  # noqa: E402
from services.doctor_api.main import app as doctor_app  # noqa: E402
from services.identity_api.main import app as identity_app  # noqa: E402
from services.patient_api.main import app as patient_app  # noqa: E402

governance_app = governance_main.app


def make_asgi_factory(apps: dict[str, object], calls: list[str] | None = None):
    """Client factory that routes each base URL to an in-process ASGI app."""

    def factory(base_url: str, timeout: float) -> httpx.AsyncClient:
        async def record(request: httpx.Request):
            if calls is not None:
                calls.append(str(request.url))

        return httpx.AsyncClient(
            transport=httpx.ASGITransport(app=apps[base_url]),
            base_url=base_url,
            timeout=timeout,
            event_hooks={"request": [record]},
        )

    return factory


def all_apps(s) -> dict[str, object]:
    return {
        s.doctor_api_url: doctor_app,
        s.patient_api_url: patient_app,
        s.governance_api_url: governance_app,
        s.identity_api_url: identity_app,
    }


class CredentialedIdentity(LocalIdentityService):
    """Test helper: issues tokens with the agent's own stored client secret."""

    def issue_token(self, agent_id, audience, **kwargs):
        kwargs.setdefault("client_secret", load_client_secret(agent_id))
        return super().issue_token(agent_id, audience, **kwargs)


@pytest.fixture(scope="session", autouse=True)
def _database():
    seed(reset=True)
    # Agent B reaches the Identity API in-process during tests. Its monitoring
    # workflow gets a non-caching token provider so lifecycle changes made by
    # a test are seen at once; its background sweep does not run under ASGI
    # transport, so tests call ``monitor.sweep()`` themselves.
    factory = make_asgi_factory(all_apps(get_settings()))
    governance_main.configure(client_factory=factory,
                              monitor_token_provider=LocalTokenProvider(get_settings().governance_agent_id))
    yield


@pytest.fixture(autouse=True)
def baseline_agent(request):
    """Every test starts from the sandbox baseline.

    Real baseline (tests marked ``just_in_time``): Agent A active, sponsored,
    with Governance.Check + Monitor.Report and no medical permission, so
    every data access needs a grant from the security agent.

    All other tests are the older API-enforcement and policy tests. They add
    a *standing* Doctors.Read to Agent A as explicit test setup, which is the
    static-permission case the APIs and the access policy must still handle.
    """
    reset_sandbox(actor="pytest")
    if request.node.get_closest_marker("just_in_time") is None:
        grant_permission(BASELINE_AGENT_ID, "Doctors.Read", actor="pytest-static-permission-setup")
    return get_agent(BASELINE_AGENT_ID)


@pytest.fixture
def monitor():
    return governance_main.monitor_agent()


@pytest.fixture
def settings():
    return get_settings()


@pytest.fixture
def doctor_client():
    return TestClient(doctor_app)


@pytest.fixture
def patient_client():
    return TestClient(patient_app)


@pytest.fixture
def identity():
    return CredentialedIdentity()


@pytest.fixture
def make_token(settings):
    """Craft tokens with arbitrary claims for negative tests."""

    def _make(
        audience: str | None = None,
        *,
        roles: list[str] | None = None,
        sub: str = BASELINE_AGENT_ID,
        issuer: str | None = None,
        expires_in: int = 300,
        key=None,
        algorithm: str = "RS256",
        drop: tuple[str, ...] = (),
    ) -> str:
        now = datetime.now(timezone.utc)
        claims = {
            "iss": issuer or settings.token_issuer,
            "aud": audience or settings.doctor_api_audience,
            "sub": sub,
            "roles": roles if roles is not None else ["Doctors.Read"],
            "iat": int((now - timedelta(seconds=600)).timestamp()) if expires_in < 0 else int(now.timestamp()),
            "nbf": int((now - timedelta(seconds=600)).timestamp()) if expires_in < 0 else int(now.timestamp()),
            "exp": int((now + timedelta(seconds=expires_in)).timestamp()),
            "jti": str(uuid.uuid4()),
        }
        for k in drop:
            claims.pop(k, None)
        signing_key = key if key is not None else load_private_key()
        return jwt.encode(claims, signing_key, algorithm=algorithm)

    return _make


@pytest.fixture
def foreign_key():
    """An RSA key the APIs do not trust."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


@pytest.fixture
def calls():
    """Records every outgoing API call made through the ASGI client factory."""
    return []


@pytest.fixture
def asgi_client_factory(settings, calls):
    return make_asgi_factory(all_apps(settings), calls)


@pytest.fixture
def agent(asgi_client_factory):
    """Agent A on the API-enforcement test path (governance pre-check bypassed)."""
    return HealthcareAgent(llm=RuleBasedRouterLLM(), client_factory=asgi_client_factory,
                           governance_mode=GOVERNANCE_BYPASS_FOR_API_TEST)


@pytest.fixture
def governed_agent(asgi_client_factory):
    """Agent A on the normal path: every tool call needs Agent B's decision first."""
    return HealthcareAgent(llm=RuleBasedRouterLLM(), client_factory=asgi_client_factory)
