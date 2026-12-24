"""Authenticated client for the Identity API, used by the security and
governance agent (Agent B).

Every call uses the calling agent's own token for the identity-api
audience; neither agent reads identity or task facts through anything the
worker agent controls.
"""

from __future__ import annotations

from typing import Any

import httpx
from opentelemetry.instrumentation.utils import suppress_http_instrumentation

from agent.tools.base import ClientFactory, default_client_factory
from config import get_settings
from security.token_provider import TokenAcquisitionError, TokenProvider


class IdentityLookupError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


class IdentityClient:
    def __init__(self, token_provider: TokenProvider, client_factory: ClientFactory = default_client_factory):
        self.token_provider = token_provider
        self.client_factory = client_factory

    async def _request(self, method: str, path: str, *, task_id: str | None, **kwargs) -> httpx.Response:
        s = get_settings()
        try:
            token = await self.token_provider.get_access_token(s.identity_api_audience)
        except TokenAcquisitionError as exc:
            raise IdentityLookupError(f"token_{exc.reason}", exc.message) from exc
        headers = {"Authorization": f"Bearer {token}"}
        if task_id:
            headers["X-Task-ID"] = task_id
        try:
            async with self.client_factory(s.identity_api_url, s.governance_timeout_seconds) as client:
                return await client.request(method, path, headers=headers, **kwargs)
        except httpx.TimeoutException as exc:
            raise IdentityLookupError("identity_timeout", "The Identity API did not respond in time.") from exc
        except httpx.TransportError as exc:
            raise IdentityLookupError("identity_unreachable", "The Identity API could not be reached.") from exc

    async def get_facts(self, agent_id: str, *, task_id: str | None = None) -> dict[str, Any] | None:
        resp = await self._request("GET", f"/identity/agents/{agent_id}", task_id=task_id)
        if resp.status_code == 404:
            return None
        if resp.status_code != 200:
            raise IdentityLookupError(f"identity_http_{resp.status_code}", "Identity lookup failed.")
        return resp.json()

    async def get_signals(self, agent_id: str, window_seconds: int, *, task_id: str | None = None) -> dict[str, Any]:
        resp = await self._request(
            "GET", f"/identity/agents/{agent_id}/signals", task_id=task_id,
            params={"window_seconds": window_seconds},
        )
        if resp.status_code != 200:
            raise IdentityLookupError(f"identity_http_{resp.status_code}", "Signal lookup failed.")
        return resp.json()

    async def quarantine(self, agent_id: str, body: dict[str, Any], *, task_id: str | None = None) -> dict[str, Any]:
        resp = await self._request("POST", f"/identity/agents/{agent_id}/quarantine", task_id=task_id, json=body)
        if resp.status_code != 200:
            raise IdentityLookupError(f"identity_http_{resp.status_code}", "Quarantine request was refused.")
        return resp.json()

    async def get_task(self, task_id: str) -> dict[str, Any] | None:
        """Task purpose, deadline and trusted evidence; None if not registered."""
        resp = await self._request("GET", f"/identity/tasks/{task_id}", task_id=task_id)
        if resp.status_code == 404:
            return None
        if resp.status_code != 200:
            raise IdentityLookupError(f"identity_http_{resp.status_code}", "Task lookup failed.")
        return resp.json()

    async def watch(self, agent_id: str, window_seconds: int) -> dict[str, Any]:
        """Status, trusted denial signals and overdue tasks in one call."""
        # An idle poll every few seconds: keep it out of the traces.
        with suppress_http_instrumentation():
            resp = await self._request("GET", f"/identity/agents/{agent_id}/watch", task_id=None,
                                       params={"window_seconds": window_seconds})
        if resp.status_code != 200:
            raise IdentityLookupError(f"identity_http_{resp.status_code}", "Watch lookup failed.")
        return resp.json()

    async def get_evidence(self, agent_id: str, task_id: str) -> dict[str, Any]:
        resp = await self._request("GET", f"/identity/agents/{agent_id}/tasks/{task_id}/evidence", task_id=task_id)
        if resp.status_code != 200:
            raise IdentityLookupError(f"identity_http_{resp.status_code}", "Evidence lookup failed.")
        return resp.json()

    async def grant(self, agent_id: str, body: dict[str, Any], *, task_id: str | None = None) -> dict[str, Any]:
        resp = await self._request("POST", f"/identity/agents/{agent_id}/grants", task_id=task_id, json=body)
        if resp.status_code != 200:
            raise IdentityLookupError(f"identity_http_{resp.status_code}", "Grant request was refused.")
        return resp.json()

    async def release(self, agent_id: str, task_id: str) -> dict[str, Any]:
        resp = await self._request("POST", f"/identity/agents/{agent_id}/grants/release", task_id=task_id,
                                   json={"task_id": task_id})
        if resp.status_code != 200:
            raise IdentityLookupError(f"identity_http_{resp.status_code}", "Release request was refused.")
        return resp.json()
