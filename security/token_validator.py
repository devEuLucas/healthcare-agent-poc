"""Token validation performed independently by each protected API.

Checks the signature (RS256 only), issuer, audience, expiry, not-before
and required claims, then optionally confirms the calling agent is still
active (local simulation of immediate revocation). Permission checks are
separate so the API can answer 401 (who are you?) and 403 (you may not)
distinctly.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import jwt

from config import get_settings
from security.lifecycle import get_agent
from security.local_identity import ALGORITHM, load_public_key


class AuthenticationError(Exception):
    """Maps to HTTP 401."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


class AuthorizationError(Exception):
    """Maps to HTTP 403."""

    code = "insufficient_permission"

    def __init__(self, required: str, granted: list[str]):
        super().__init__(f"Missing required permission '{required}'.")
        self.required = required
        self.granted = granted
        self.message = str(self)


class CallerNotAllowedError(AuthorizationError):
    """A valid token, but from an agent this service does not serve (HTTP 403)."""

    code = "caller_not_allowed"

    def __init__(self, caller: str):
        Exception.__init__(self, f"Agent '{caller}' is not an allowed caller of this service.")
        self.required = "allowed caller"
        self.granted = []
        self.message = str(self)


@dataclass(frozen=True)
class ValidatedToken:
    agent_id: str
    audience: str
    roles: list[str]
    jti: str | None
    claims: dict[str, Any]
    # Set when the agent acts on behalf of a user (delegated token).
    user_id: str | None = None


class TokenValidator:
    def __init__(
        self,
        audience: str,
        *,
        issuer: str | None = None,
        check_agent_status: bool | None = None,
        allowed_callers: set[str] | None = None,
    ):
        settings = get_settings()
        self.audience = audience
        self.allowed_callers = allowed_callers
        self.issuer = issuer or settings.token_issuer
        self.check_agent_status = (
            settings.api_check_agent_status if check_agent_status is None else check_agent_status
        )

    def validate(self, token: str | None) -> ValidatedToken:
        if not token:
            raise AuthenticationError("missing_token", "A bearer token is required.")
        try:
            claims = jwt.decode(
                token,
                load_public_key(),
                algorithms=[ALGORITHM],
                audience=self.audience,
                issuer=self.issuer,
                options={"require": ["exp", "iat", "nbf", "iss", "aud", "sub"]},
            )
        except jwt.ExpiredSignatureError as exc:
            raise AuthenticationError("token_expired", "The token has expired.") from exc
        except jwt.InvalidAudienceError as exc:
            raise AuthenticationError("invalid_audience", "The token was not issued for this API.") from exc
        except jwt.InvalidIssuerError as exc:
            raise AuthenticationError("invalid_issuer", "The token issuer is not trusted.") from exc
        except jwt.ImmatureSignatureError as exc:
            raise AuthenticationError("token_not_yet_valid", "The token is not valid yet.") from exc
        except jwt.MissingRequiredClaimError as exc:
            raise AuthenticationError("missing_claim", f"The token is missing a required claim: {exc.claim}.") from exc
        except jwt.InvalidSignatureError as exc:
            raise AuthenticationError("invalid_signature", "The token signature is invalid.") from exc
        except jwt.InvalidAlgorithmError as exc:
            raise AuthenticationError("invalid_algorithm", "The token algorithm is not accepted.") from exc
        except jwt.InvalidTokenError as exc:
            raise AuthenticationError("invalid_token", "The token is malformed or invalid.") from exc

        agent_id = str(claims["sub"])
        if claims.get("azp") not in (None, agent_id):
            raise AuthenticationError("invalid_claim", "The token's azp does not match its subject.")
        if self.check_agent_status:
            agent = get_agent(agent_id)
            if agent is None or not agent.is_active:
                raise AuthenticationError(
                    "agent_inactive", "The calling agent identity is not active."
                )

        roles = claims.get("roles") or []
        if not isinstance(roles, list):
            raise AuthenticationError("invalid_claim", "The roles claim is malformed.")
        if self.allowed_callers is not None and agent_id not in self.allowed_callers:
            raise CallerNotAllowedError(agent_id)
        return ValidatedToken(
            agent_id=agent_id,
            audience=self.audience,
            roles=[str(r) for r in roles],
            jti=claims.get("jti"),
            claims=claims,
            user_id=str(claims["on_behalf_of"]) if claims.get("on_behalf_of") else None,
        )


def require_permission(token: ValidatedToken, permission: str) -> None:
    if permission not in token.roles:
        raise AuthorizationError(permission, token.roles)


def extract_bearer(authorization_header: str | None) -> str | None:
    if not authorization_header:
        return None
    scheme, _, value = authorization_header.partition(" ")
    if scheme.lower() != "bearer" or not value.strip():
        return None
    return value.strip()
