"""Local identity provider (simulation).

Issues short-lived RS256 JWTs for registered agent identities. The private
signing key is generated on first use under ``KEYS_DIR`` (git-ignored); the
APIs only ever read the public key, the way a real API would read the
issuer's published signing keys.

Token issuance is refused when the agent is unknown, presents the wrong
client secret, is disabled, has no sponsor, or is under the simulated
access-policy block. This simulates the
effect of identity governance at token issuance; it does not reproduce
Microsoft Entra ID, Conditional Access or real token revocation.
"""

from __future__ import annotations

import hashlib
import threading
import uuid
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from config import get_settings
from observability.audit_logger import record_event
from security.lifecycle import get_agent, verify_agent_credential
from security.permissions import MEDICAL_PERMISSIONS, permissions_for_audience, resource_for_audience
from security.users import get_user

ALGORITHM = "RS256"
_key_lock = threading.Lock()


class TokenBlockReason(str, Enum):
    UNKNOWN_AGENT = "unknown_agent"
    INVALID_CLIENT = "invalid_client"
    AGENT_DISABLED = "agent_disabled"
    NO_SPONSOR = "no_sponsor"
    POLICY_BLOCKED = "policy_blocked"
    UNKNOWN_AUDIENCE = "unknown_audience"
    INVALID_USER_ASSERTION = "invalid_user_assertion"
    USER_INACTIVE = "user_inactive"


class TokenIssuanceError(Exception):
    def __init__(self, reason: TokenBlockReason, message: str):
        super().__init__(message)
        self.reason = reason
        self.message = message


# --------------------------------------------------------------------------
# Keys
# --------------------------------------------------------------------------
def ensure_signing_keys() -> None:
    """Create the RSA key pair if it does not exist yet."""
    s = get_settings()
    priv, pub = Path(s.private_key_path), Path(s.public_key_path)
    with _key_lock:
        if priv.exists() and pub.exists():
            return
        priv.parent.mkdir(parents=True, exist_ok=True)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        priv.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        pub.write_bytes(
            key.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
        )


# Parsed keys are cached per (path, mtime): parsing + RSA validation costs
# ~0.15 s per call on a small VM, and keys rarely change.
_key_cache: dict[tuple[str, float], object] = {}


def _cached(path: Path, loader):
    cache_key = (str(path), path.stat().st_mtime)
    if cache_key not in _key_cache:
        _key_cache[cache_key] = loader(path.read_bytes())
    return _key_cache[cache_key]


def load_private_key():
    ensure_signing_keys()
    return _cached(
        Path(get_settings().private_key_path),
        lambda pem: serialization.load_pem_private_key(pem, password=None),
    )


def load_public_key():
    path = Path(get_settings().public_key_path)
    if not path.exists():
        ensure_signing_keys()
    return _cached(path, serialization.load_pem_public_key)


def public_key_pem() -> bytes:
    path = Path(get_settings().public_key_path)
    if not path.exists():
        ensure_signing_keys()
    return path.read_bytes()


def key_id(public_pem: bytes) -> str:
    return hashlib.sha256(public_pem).hexdigest()[:16]


# --------------------------------------------------------------------------
# Simulated access policy
# --------------------------------------------------------------------------
def evaluate_access_policy(agent) -> tuple[bool, str | None]:
    """Return (allowed, reason). Only the local policy-block flag is evaluated."""
    if agent.policy_blocked:
        return False, agent.policy_block_reason or "Simulated access policy"
    return True, None


# --------------------------------------------------------------------------
# Issuance
# --------------------------------------------------------------------------
USER_ASSERTION_TYPE = "user-assertion+jwt"


def _exchange_audience() -> str:
    return get_settings().token_issuer.rstrip("/") + "/token-exchange"


class LocalIdentityService:
    """Token endpoint of the local identity simulation."""

    def issue_user_assertion(self, user_id: str) -> str:
        """Simulated user sign-in: a short-lived signed statement "this user is
        present". It opens no API by itself; an agent exchanges it, together
        with its own credential, for a delegated token."""
        s = get_settings()
        user = get_user(user_id)
        if user is None or not user.active:
            record_event("user.sign_in", source="local-identity", outcome="refused", user_id=user_id)
            raise TokenIssuanceError(TokenBlockReason.USER_INACTIVE, f"User '{user_id}' cannot sign in.")
        now = datetime.now(timezone.utc)
        record_event("user.sign_in", source="local-identity", outcome="signed_in", user_id=user_id)
        return jwt.encode(
            {"iss": s.token_issuer, "aud": _exchange_audience(), "sub": user.id, "iat": int(now.timestamp()),
             "exp": int((now + timedelta(seconds=s.token_ttl_seconds)).timestamp()), "jti": str(uuid.uuid4())},
            load_private_key(), algorithm=ALGORITHM, headers={"typ": USER_ASSERTION_TYPE},
        )

    def _user_from_assertion(self, assertion: str):
        """Validate a user assertion and return the user, or None."""
        s = get_settings()
        try:
            if jwt.get_unverified_header(assertion).get("typ") != USER_ASSERTION_TYPE:
                return None
            claims = jwt.decode(assertion, load_public_key(), algorithms=[ALGORITHM],
                                audience=_exchange_audience(), issuer=s.token_issuer,
                                options={"require": ["exp", "iat", "sub", "aud", "iss"]})
        except jwt.InvalidTokenError:
            return None
        return get_user(str(claims["sub"]))

    def issue_token(
        self,
        agent_id: str,
        audience: str,
        *,
        client_secret: str | None = None,
        request_id: str | None = None,
        user_assertion: str | None = None,
    ) -> str:
        """Client-credentials style issuance: the agent proves who it is with
        its own secret; a name alone gets nothing.

        With ``user_assertion`` the token is delegated (on behalf of that
        user): it names the user and carries only the medical permissions
        both the agent and the user hold."""
        s = get_settings()
        agent = get_agent(agent_id)

        def blocked(reason: TokenBlockReason, message: str) -> TokenIssuanceError:
            record_event(
                "token.blocked",
                source="local-identity",
                outcome=reason.value,
                request_id=request_id,
                agent_id=agent_id,
                details={"audience": audience, "reason": message},
            )
            return TokenIssuanceError(reason, message)

        if agent is None:
            raise blocked(TokenBlockReason.UNKNOWN_AGENT, f"Agent '{agent_id}' is not registered.")
        if not verify_agent_credential(agent_id, client_secret):
            raise blocked(TokenBlockReason.INVALID_CLIENT, f"Invalid client credential for '{agent_id}'.")
        if not agent.is_active:
            raise blocked(TokenBlockReason.AGENT_DISABLED, f"Agent '{agent_id}' is disabled.")
        if not agent.sponsor_id:
            raise blocked(TokenBlockReason.NO_SPONSOR, f"Agent '{agent_id}' has no sponsor.")
        allowed, policy_reason = evaluate_access_policy(agent)
        if not allowed:
            raise blocked(
                TokenBlockReason.POLICY_BLOCKED,
                f"Token issuance blocked by access policy: {policy_reason}",
            )
        if resource_for_audience(audience) is None:
            raise blocked(TokenBlockReason.UNKNOWN_AUDIENCE, f"Unknown audience '{audience}'.")

        roles = permissions_for_audience(agent.effective_permissions, audience)
        user = None
        if user_assertion is not None:
            user = self._user_from_assertion(user_assertion)
            if user is None:
                raise blocked(TokenBlockReason.INVALID_USER_ASSERTION,
                              "The user assertion is missing, forged, expired or for an unknown user.")
            if not user.active:
                raise blocked(TokenBlockReason.USER_INACTIVE, f"User '{user.id}' is not active.")
            # Delegated access: never more than the user personally holds.
            roles = [r for r in roles if r not in MEDICAL_PERMISSIONS or r in user.permissions]
        now = datetime.now(timezone.utc)
        expires = now + timedelta(seconds=s.token_ttl_seconds)
        # Roles that come from a task grant must not outlive that grant.
        granted_roles = [r for r in roles if r not in agent.permissions]
        if granted_roles:
            grant_ends = [g["expires_at"] for g in agent.grants if g["permission"] in granted_roles]
            expires = min([expires, *grant_ends])
        jti = str(uuid.uuid4())
        claims = {
            "iss": s.token_issuer,
            "aud": audience,
            "sub": agent.id,
            "azp": agent.id,
            "idtyp": "user" if user else "app",  # delegated (on behalf of a user) or app-only
            "agent_blueprint": agent.blueprint_id,
            "roles": roles,
            "iat": int(now.timestamp()),
            "nbf": int(now.timestamp()),
            "exp": int(expires.timestamp()),
            "jti": jti,
        }
        if user:
            claims["on_behalf_of"] = user.id
        token = jwt.encode(
            claims,
            load_private_key(),
            algorithm=ALGORITHM,
            headers={"kid": key_id(public_key_pem()), "typ": "JWT"},
        )
        record_event(
            "token.issued",
            source="local-identity",
            outcome="issued",
            request_id=request_id,
            agent_id=agent_id,
            user_id=user.id if user else None,
            details={"audience": audience, "roles": roles, "jti": jti,
                     "ttl_s": int((expires - now).total_seconds()), "granted_roles": granted_roles,
                     "token_use": "delegated" if user else "app_only"},
        )
        return token
