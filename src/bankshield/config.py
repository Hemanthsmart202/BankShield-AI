import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    app_name: str = "BankShield AI"
    app_version: str = "0.1.0"
    environment: str = "development"
    log_level: str = "INFO"
    api_host: str = "127.0.0.1"
    api_port: int = 8000
    database_path: str = "data/bankshield.db"


def get_settings() -> Settings:
    environment = os.getenv("BANKSHIELD_ENV", "development").lower()
    log_level = os.getenv("BANKSHIELD_LOG_LEVEL", "INFO").upper()
    api_host = os.getenv("BANKSHIELD_API_HOST", "127.0.0.1")
    database_path = os.getenv(
        "BANKSHIELD_DATABASE_PATH",
        "data/bankshield.db",
    )

    try:
        api_port = int(os.getenv("BANKSHIELD_API_PORT", "8000"))
    except ValueError as exc:
        raise ValueError("BANKSHIELD_API_PORT must be an integer") from exc

    if environment not in {"development", "testing", "production"}:
        raise ValueError("Invalid BankShield environment")

    if log_level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
        raise ValueError("Invalid logging level")

    if not 1 <= api_port <= 65535:
        raise ValueError("API port must be between 1 and 65535")

    if not api_host:
        raise ValueError("API host cannot be empty")

    if not database_path.strip():
        raise ValueError("Database path cannot be empty")

    return Settings(
        environment=environment,
        log_level=log_level,
        api_host=api_host,
        api_port=api_port,
        database_path=database_path,
    )


settings = get_settings()
