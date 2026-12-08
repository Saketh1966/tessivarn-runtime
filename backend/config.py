"""Application configuration via Pydantic settings."""

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for Tessivarn Gateway."""

    model_config = SettingsConfigDict(
        env_prefix="TESSIVARN_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "Tessivarn Runtime Security Gateway"
    env: str = "development"
    host: str = "127.0.0.1"
    port: int = 8000
    database_url: str = "sqlite+aiosqlite:///./tessivarn.db"
    policy_dir: Path = Path("policies")
    model_artifact_path: Path = Path("datasets/isolation_forest_model.joblib")
    audit_hmac_key: str = "tessivarn-local-dev-integrity-key-change-in-prod"
    risk_block_threshold: float = 0.78
    risk_review_threshold: float = 0.48
    anomaly_review_threshold: float = 0.65
    anomaly_block_threshold: float = 0.90
    enable_ollama: bool = False
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "llama3.2"
    log_level: str = "INFO"


settings = Settings()
