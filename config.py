"""Central configuration, loaded from environment variables / .env.

Every component reads settings through ``get_settings()`` so tests can point
the whole system at a temporary database and key directory by setting
environment variables and calling ``get_settings.cache_clear()``.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=PROJECT_ROOT / ".env", env_file_encoding="utf-8", extra="ignore"
    )

    # --- Data -------------------------------------------------------------
    database_url: str = f"sqlite:///{(PROJECT_ROOT / 'data' / 'healthcare.db').as_posix()}"

    # --- Local identity (simulated) ----------------------------------------
    keys_dir: Path = PROJECT_ROOT / "data" / "keys"
    token_issuer: str = "https://local-identity.healthcare-poc.invalid"
    token_ttl_seconds: int = Field(default=300, ge=30, le=3600)
    doctor_api_audience: str = "api://healthcare-poc/doctor-api"
    patient_api_audience: str = "api://healthcare-poc/patient-api"
    governance_api_audience: str = "api://healthcare-poc/governance-api"
    identity_api_audience: str = "api://healthcare-poc/identity-api"
    # Agent A (Healthcare Deep Agent) does the work. Agent B (Security and
    # Governance Agent) checks permissions, grants access, monitors the work
    # and stops Agent A when a rule fires.
    agent_id: str = "healthcare-agent-001"
    governance_agent_id: str = "security-agent-001"
    # Per-agent client secrets are generated at registration into this
    # git-ignored folder; a token is only issued against the right secret.
    credentials_dir: Path = PROJECT_ROOT / "data" / "credentials"
    # APIs look up the calling agent on every request so a deactivation takes
    # effect immediately (local simulation of revocation).
    api_check_agent_status: bool = True

    # --- Service endpoints ---------------------------------------------------
    doctor_api_url: str = "http://127.0.0.1:8001"
    patient_api_url: str = "http://127.0.0.1:8002"
    governance_api_url: str = "http://127.0.0.1:8003"
    identity_api_url: str = "http://127.0.0.1:8004"
    tool_timeout_seconds: float = 10.0

    # --- Agent-to-agent governance --------------------------------------------
    governance_timeout_seconds: float = 8.0
    governance_max_retries: int = Field(default=1, ge=0, le=3)  # transient failures only
    max_agent_exchanges: int = Field(default=4, ge=1, le=10)  # per task, loop guard
    governance_decision_ttl_seconds: int = Field(default=60, ge=5, le=600)
    governance_request_max_age_seconds: int = Field(default=60, ge=5, le=600)
    policy_version: str = "local-v1"
    # --- Agent B: just-in-time access grants -----------------------------------
    # A grant gives one permission to one agent for one task and expires by
    # itself. Only these agents can ever receive a grant.
    grant_ttl_seconds: int = Field(default=120, ge=10, le=900)
    grant_targets: str = "healthcare-agent-001"

    # --- Agent B: monitoring of Agent A's work ----------------------------------
    # This many tasks in a row without a result stop the worker agent.
    monitor_failure_threshold: int = Field(default=3, ge=1, le=20)
    # A registered task with no report after this many seconds counts as
    # "no result" and stops the worker agent (rule task-deadline-missed).
    task_deadline_seconds: int = Field(default=300, ge=1, le=3600)
    monitor_sweep_seconds: float = Field(default=3.0, ge=0.5, le=300)
    monitor_timeout_seconds: float = 8.0

    # Automatic stop (quarantine): this many trusted denial events for one agent
    # inside the window (and since its last status change) deactivates it.
    quarantine_enabled: bool = True
    quarantine_threshold: int = Field(default=3, ge=2, le=50)
    quarantine_window_seconds: int = Field(default=300, ge=30, le=86400)
    # Only these agents may ever be quarantined automatically.
    quarantine_targets: str = "healthcare-agent-001"

    # --- LLM ----------------------------------------------------------------
    # "ollama" = local model through Ollama; "rules" = deterministic keyword
    # router (used by the automated tests and as an explicit offline option).
    llm_provider: str = "ollama"
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "qwen2.5:7b"
    llm_timeout_seconds: float = 180.0
    # "deepagent" = router built with the deepagents library on the same
    # Ollama model. Its built-in prompt is about 2,900 tokens, so it needs
    # more time than the plain router on a CPU-only machine.
    deep_agent_timeout_seconds: float = 280.0
    # One context size for both Qwen routers: Ollama reloads the model (minutes
    # on this machine) whenever the context size changes between requests.
    ollama_num_ctx: int = 4096

    # --- Observability --------------------------------------------------------
    otel_enabled: bool = True
    otel_exporter_otlp_endpoint: str = "http://127.0.0.1:4318"
    jaeger_ui_url: str = "http://localhost:16686"
    # Server-side Jaeger query API, used to render traces inside the app so
    # remote viewers never need access to Jaeger itself.
    jaeger_query_url: str = "http://127.0.0.1:16686"

    @property
    def private_key_path(self) -> Path:
        return Path(self.keys_dir) / "signing_key.pem"

    @property
    def public_key_path(self) -> Path:
        return Path(self.keys_dir) / "signing_key.pub.pem"

    # Agent B signs its decisions with its own key so Agent A can verify
    # that a decision really came from the governance agent.
    @property
    def decision_private_key_path(self) -> Path:
        return Path(self.keys_dir) / "governance_decision_key.pem"

    @property
    def decision_public_key_path(self) -> Path:
        return Path(self.keys_dir) / "governance_decision_key.pub.pem"

    # Monitoring is part of Agent B, so the monitor endpoints share its
    # identity, address and audience.
    @property
    def monitor_agent_id(self) -> str:
        return self.governance_agent_id

    @property
    def monitor_api_url(self) -> str:
        return self.governance_api_url

    @property
    def monitor_api_audience(self) -> str:
        return self.governance_api_audience

    @property
    def grant_target_ids(self) -> set[str]:
        return {t.strip() for t in self.grant_targets.split(",") if t.strip()}

    @property
    def quarantine_target_ids(self) -> set[str]:
        return {t.strip() for t in self.quarantine_targets.split(",") if t.strip()}


@lru_cache
def get_settings() -> Settings:
    return Settings()
