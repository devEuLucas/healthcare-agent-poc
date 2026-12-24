"""Signed governance decisions.

Agent B signs every decision (RS256 JWS) with its own key so Agent A can
check that a decision really comes from the governance agent, was issued for
Agent A, belongs to this task and has not expired. A signed decision is not
an access token: no API accepts it, and it grants nothing.

The key pair is generated on first use under ``KEYS_DIR`` (git-ignored).
"""

from __future__ import annotations

import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from config import get_settings

ALGORITHM = "RS256"
DECISION_TYPE = "governance-decision+jwt"
_lock = threading.Lock()
_cache: dict[tuple[str, float], Any] = {}


class DecisionVerificationError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def ensure_decision_keys() -> None:
    s = get_settings()
    priv, pub = Path(s.decision_private_key_path), Path(s.decision_public_key_path)
    with _lock:
        if priv.exists() and pub.exists():
            return
        priv.parent.mkdir(parents=True, exist_ok=True)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        priv.write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ))
        pub.write_bytes(key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ))


def _load(path: Path, loader):
    k = (str(path), path.stat().st_mtime)
    if k not in _cache:
        _cache[k] = loader(path.read_bytes())
    return _cache[k]


def _private_key():
    ensure_decision_keys()
    return _load(Path(get_settings().decision_private_key_path),
                 lambda pem: serialization.load_pem_private_key(pem, password=None))


def _public_key():
    ensure_decision_keys()
    return _load(Path(get_settings().decision_public_key_path), serialization.load_pem_public_key)


def _ts(value: datetime) -> int:
    return int(value.timestamp())


def sign_decision(decision: dict[str, Any]) -> str:
    """Sign a decision dict (as produced by GovernanceDecision.model_dump(mode='json'))."""
    claims = {
        "iss": decision["governance_agent_id"],
        "aud": decision["evaluated_agent_id"],
        "iat": _ts(datetime.fromisoformat(decision["issued_at"])),
        "exp": _ts(datetime.fromisoformat(decision["expires_at"])),
        "decision": decision,
    }
    return jwt.encode(claims, _private_key(), algorithm=ALGORITHM, headers={"typ": DECISION_TYPE})


def verify_decision(signed: str, *, expected_issuer: str, expected_audience: str) -> dict[str, Any]:
    """Return the signed decision dict or raise DecisionVerificationError."""
    try:
        header = jwt.get_unverified_header(signed)
        if header.get("typ") != DECISION_TYPE:
            raise DecisionVerificationError("wrong_type", "Not a governance decision.")
        claims = jwt.decode(
            signed,
            _public_key(),
            algorithms=[ALGORITHM],
            audience=expected_audience,
            issuer=expected_issuer,
            options={"require": ["iss", "aud", "exp", "iat"]},
        )
    except DecisionVerificationError:
        raise
    except jwt.ExpiredSignatureError as exc:
        raise DecisionVerificationError("decision_expired", "The governance decision has expired.") from exc
    except jwt.InvalidAudienceError as exc:
        raise DecisionVerificationError("wrong_audience", "The decision was issued for another agent.") from exc
    except jwt.InvalidIssuerError as exc:
        raise DecisionVerificationError("wrong_issuer", "The decision was not issued by the governance agent.") from exc
    except jwt.InvalidTokenError as exc:
        raise DecisionVerificationError("invalid_signature", "The decision signature is invalid.") from exc
    decision = claims.get("decision")
    if not isinstance(decision, dict):
        raise DecisionVerificationError("malformed", "The signed decision has no decision body.")
    return decision


def now_utc() -> datetime:
    return datetime.now(timezone.utc)
