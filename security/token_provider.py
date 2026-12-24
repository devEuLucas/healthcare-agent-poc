"""Token acquisition for the agent, behind a replaceable interface.

The agent only depends on ``TokenProvider``. ``LocalTokenProvider`` is used
now; ``EntraTokenProvider`` is the placeholder for the Microsoft Entra
Agent ID integration once tenant access exists.
"""

from __future__ import annotations

import asyncio
from abc import ABC, abstractmethod

from opentelemetry import trace

from security.credentials import load_client_secret
from security.local_identity import LocalIdentityService, TokenIssuanceError

tracer = trace.get_tracer("healthcare.security.token_provider")


class TokenAcquisitionError(Exception):
    """Raised when a provider cannot obtain a token. ``reason`` is a short code."""

    def __init__(self, reason: str, message: str):
        super().__init__(message)
        self.reason = reason
        self.message = message


class TokenProvider(ABC):
    @abstractmethod
    async def get_access_token(self, audience: str) -> str:
        """Return an access token for ``audience`` or raise TokenAcquisitionError."""

    async def get_delegated_token(self, audience: str, user_assertion: str) -> str:
        """Return a token for ``audience`` on behalf of the user who signed
        ``user_assertion``. Providers that cannot do this refuse."""
        raise TokenAcquisitionError("delegation_not_supported", "This provider cannot act on behalf of a user.")


class LocalTokenProvider(TokenProvider):
    """Gets tokens from the local identity simulation.

    Tokens are not cached: a fresh token is requested per tool call so that
    lifecycle changes made in the demo console (disable, policy block,
    permission change) are visible on the very next request. A production
    provider (e.g. MSAL) would cache until shortly before expiry.
    """

    def __init__(
        self,
        agent_id: str,
        identity: LocalIdentityService | None = None,
        client_secret: str | None = None,
    ):
        self.agent_id = agent_id
        self.identity = identity or LocalIdentityService()
        # The agent's own credential, read from its git-ignored secret file
        # unless given explicitly. Never logged or traced.
        self._client_secret = client_secret

    def _secret(self) -> str | None:
        return self._client_secret or load_client_secret(self.agent_id)

    async def get_access_token(self, audience: str) -> str:
        return await self._acquire(audience, None)

    async def get_delegated_token(self, audience: str, user_assertion: str) -> str:
        return await self._acquire(audience, user_assertion)

    async def _acquire(self, audience: str, user_assertion: str | None) -> str:
        with tracer.start_as_current_span("token.acquire") as span:
            span.set_attribute("agent.id", self.agent_id)
            span.set_attribute("token.audience", audience)
            span.set_attribute("token.provider", "local")
            span.set_attribute("token.use", "delegated" if user_assertion else "app_only")
            try:
                token = await asyncio.to_thread(
                    lambda: self.identity.issue_token(
                        self.agent_id, audience, client_secret=self._secret(), user_assertion=user_assertion
                    )
                )
            except TokenIssuanceError as exc:
                span.set_attribute("token.result", "blocked")
                span.set_attribute("token.block_reason", exc.reason.value)
                raise TokenAcquisitionError(exc.reason.value, exc.message) from exc
            span.set_attribute("token.result", "issued")
            return token


class CachingTokenProvider(TokenProvider):
    """Reuses a token until shortly before it expires.

    Used by the security agent, which polls the Identity API every few
    seconds. The API still checks the agent's status on every request, so a
    stopped agent's cached token stops working at once.
    """

    def __init__(self, inner: TokenProvider, *, margin_seconds: int = 30):
        self.inner = inner
        self.margin = margin_seconds
        self._cache: dict[str, tuple[str, float]] = {}

    async def get_access_token(self, audience: str) -> str:
        import time

        import jwt

        cached = self._cache.get(audience)
        if cached and cached[1] - self.margin > time.time():
            return cached[0]
        token = await self.inner.get_access_token(audience)
        exp = jwt.decode(token, options={"verify_signature": False}).get("exp", 0)
        self._cache[audience] = (token, float(exp))
        return token

    def forget(self) -> None:
        self._cache.clear()


class EntraTokenProvider(TokenProvider):
    """Placeholder for Microsoft Entra Agent ID token acquisition.

    To be implemented once tenant access is available, e.g. with
    ``azure.identity.aio`` / MSAL using the agent identity's credentials,
    requesting ``f"{audience}/.default"``. Expected differences from the
    local provider to verify at that point:

    * tokens come from the Entra token endpoint and are validated against
      the tenant's published signing keys (JWKS);
    * Conditional Access for agent identities is evaluated by Entra at
      issuance — the local ``policy_blocked`` flag goes away;
    * disabling the agent identity in Entra stops new tokens, but already
      issued tokens stay valid until expiry unless the API checks state or
      supports continuous access evaluation;
    * whether delegated (on-behalf-of user) tokens are also required.
    """

    def __init__(self, *, tenant_id: str, client_id: str, credential=None):
        self.tenant_id = tenant_id
        self.client_id = client_id
        self.credential = credential

    async def get_access_token(self, audience: str) -> str:  # pragma: no cover - not yet available
        raise NotImplementedError(
            "EntraTokenProvider is not implemented: Microsoft Entra access is not available yet."
        )
