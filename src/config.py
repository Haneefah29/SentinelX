"""Application settings.

Settings are read from environment variables (and from a local `.env` file
if one exists). Keeping configuration in one place means no other module
reads `os.environ` directly, and secrets never need to be hard-coded.

Safety-related settings have hard upper bounds (the `le=` limits below).
Even a careless or malicious `.env` file cannot, for example, raise the
request budget to a million or the timeout to an hour: the app refuses to
start instead.
"""

from functools import lru_cache

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    # Each field maps to an environment variable with the SENTINELX_ prefix,
    # e.g. `app_env` is read from SENTINELX_APP_ENV.
    model_config = SettingsConfigDict(
        env_prefix="SENTINELX_",
        env_file=".env",
        extra="ignore",
    )

    app_name: str = "SentinelX"
    app_version: str = "0.1.0"
    app_env: str = "development"

    # --- Host headers the SentinelX API itself will answer to -----------
    # Requests whose Host header is not one of these are rejected (HTTP 400).
    # This defends the local API against DNS-rebinding attacks from web pages
    # open in your browser. Wildcards are not accepted.
    api_allowed_hosts: str = "localhost,127.0.0.1"

    # --- Operator-level target allowlist -------------------------------
    # Comma-separated. A target can only be registered if every one of its
    # hosts and its port appear here. Only a human editing configuration can
    # change these; nothing at runtime (and never the AI) can.
    allowed_target_hosts: str = "localhost,127.0.0.1"
    allowed_target_ports: str = "3000"

    # --- Destination IP allowlist (checked AFTER DNS resolution) --------
    # Comma-separated networks in CIDR form. The HTTP client only ever opens
    # a connection to an IP address inside one of these. Even if an allowed
    # hostname starts resolving somewhere else (DNS rebinding), the
    # connection is refused. Default: loopback only.
    allowed_destination_networks: str = "127.0.0.0/8,::1/128"

    # --- Audit trail ---------------------------------------------------
    audit_log_path: str = "traces/audit.jsonl"

    # --- Request limits (enforced by the policy layer / HTTP client) ---
    max_requests_per_assessment: int = Field(200, ge=1, le=5000)
    request_timeout_seconds: float = Field(10.0, gt=0, le=60)
    max_concurrent_requests: int = Field(2, ge=1, le=10)
    max_response_bytes: int = Field(2_000_000, ge=1024, le=10_000_000)
    max_redirects: int = Field(3, ge=0, le=10)
    max_retries: int = Field(1, ge=0, le=3)

    # --- Claude API (Milestone 7, optional) -------------------------------
    # Read from ANTHROPIC_API_KEY (environment or .env). A SecretStr: its
    # value is never printed, logged, audited or returned by the API. If it
    # is missing, AI test selection reports `model_not_configured`.
    anthropic_api_key: SecretStr | None = Field(default=None, validation_alias="ANTHROPIC_API_KEY")

    def api_host_allowlist(self) -> list[str]:
        return [h.strip() for h in self.api_allowed_hosts.split(",") if h.strip()]

    def target_host_allowlist(self) -> list[str]:
        """Split the comma-separated host list (normalised later)."""
        return [h.strip() for h in self.allowed_target_hosts.split(",") if h.strip()]

    def destination_network_allowlist(self) -> list[str]:
        return [n.strip() for n in self.allowed_destination_networks.split(",") if n.strip()]

    def target_port_allowlist(self) -> frozenset[int]:
        ports = set()
        for raw in self.allowed_target_ports.split(","):
            raw = raw.strip()
            if not raw:
                continue
            port = int(raw)  # a non-number here is a config error: fail loudly
            if not 1 <= port <= 65535:
                raise ValueError(f"Invalid port in SENTINELX_ALLOWED_TARGET_PORTS: {port}")
            ports.add(port)
        return frozenset(ports)


@lru_cache
def get_settings() -> Settings:
    """Return one shared Settings object (created on first use)."""
    return Settings()
