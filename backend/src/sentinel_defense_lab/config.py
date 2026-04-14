from __future__ import annotations

from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from .metadata import APP_NAME, APP_VERSION, RELEASE_SERIES

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_DATA_DIR = REPO_ROOT / "data"
DEFAULT_DATABASE_PATH = DEFAULT_DATA_DIR / "sentinel-defense-lab.db"


class Settings(BaseSettings):
    app_name: str = APP_NAME
    app_version: str = APP_VERSION
    release_series: str = RELEASE_SERIES
    environment: str = "development"
    database_url: str = f"sqlite:///{DEFAULT_DATABASE_PATH}"
    api_host: str = "127.0.0.1"
    api_port: int = 8400
    allow_demo_reset: bool = True
    demo_reset_local_only: bool = True
    frontend_origin: list[str] = Field(
        default_factory=lambda: [
            "http://127.0.0.1:5173",
            "http://localhost:5173",
            "http://127.0.0.1:4173",
            "http://localhost:4173",
        ]
    )
    max_parallel_agents: int = 4
    max_parallel_runs: int = 4
    demo_seed_enabled: bool = True
    llm_provider: str = "mock"  # "mock" or "openai"
    llm_api_key: str = ""
    llm_base_url: str = "https://api.openai.com"
    llm_model: str = "gpt-4o-mini"
    agent_max_steps: int = 40
    agent_temperature: float = 0.2

    model_config = SettingsConfigDict(
        env_prefix="SDL_",
        env_file=str(REPO_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @field_validator("frontend_origin", mode="before")
    @classmethod
    def _split_origins(cls, value: object) -> object:
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        return value

    @property
    def sqlite_path(self) -> Path | None:
        if not self.database_url.startswith("sqlite:///"):
            return None
        return Path(self.database_url.removeprefix("sqlite:///"))


settings = Settings()
