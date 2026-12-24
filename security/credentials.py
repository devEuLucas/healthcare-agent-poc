"""Per-agent client credentials for the local identity simulation.

Each agent identity gets its own random client secret at registration. The
identity store keeps only a SHA-256 hash; the secret is written to
``CREDENTIALS_DIR/<agent_id>.secret`` (git-ignored) for the process that
runs that agent. A token is issued only against the matching secret, so
knowing an agent's name is not enough to act as it.

Local limitation: all processes share one machine and one data folder here.
With Microsoft Entra each agent identity would hold its own credential
(federated or certificate) and the token endpoint would verify it.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from pathlib import Path

from config import get_settings

_SAFE_ID = re.compile(r"^[A-Za-z0-9._-]{1,60}$")


def _path(agent_id: str) -> Path:
    if not _SAFE_ID.match(agent_id):
        raise ValueError(f"Invalid agent id '{agent_id}'.")
    return Path(get_settings().credentials_dir) / f"{agent_id}.secret"


def hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def create_client_secret(agent_id: str) -> tuple[str, str]:
    """Generate a secret, store it for the agent's process, return (secret, hash)."""
    secret = secrets.token_urlsafe(32)
    path = _path(agent_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(secret, encoding="utf-8")
    return secret, hash_secret(secret)


def load_client_secret(agent_id: str) -> str | None:
    path = _path(agent_id)
    return path.read_text(encoding="utf-8").strip() if path.exists() else None


def verify_secret(secret: str | None, expected_hash: str | None) -> bool:
    if not secret or not expected_hash:
        return False
    return hmac.compare_digest(hash_secret(secret), expected_hash)


def delete_client_secret(agent_id: str) -> None:
    _path(agent_id).unlink(missing_ok=True)
