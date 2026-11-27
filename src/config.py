"""Application settings.

Settings are read from environment variables (and from a local `.env` file
if one exists). Keeping configuration in one place means no other module
reads `os.environ` directly, and secrets never need to be hard-coded.
"""

from functools import lru_cache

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


@lru_cache
def get_settings() -> Settings:
    """Return one shared Settings object (created on first use)."""
    return Settings()
