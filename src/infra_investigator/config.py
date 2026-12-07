from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Configuration for the tool-using agent and local inventory DB."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.5-flash"
    request_timeout_seconds: int = 30
    max_agent_steps: int = 6
    db_path: str = "data/cloud_inventory.db"
    output_dir: str = "output"


@lru_cache
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()