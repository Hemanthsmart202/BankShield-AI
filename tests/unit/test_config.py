import pytest

from bankshield.config import get_settings


def test_default_settings(monkeypatch):
    monkeypatch.delenv("BANKSHIELD_ENV", raising=False)
    monkeypatch.delenv("BANKSHIELD_LOG_LEVEL", raising=False)
    monkeypatch.delenv("BANKSHIELD_API_HOST", raising=False)
    monkeypatch.delenv("BANKSHIELD_API_PORT", raising=False)

    settings = get_settings()

    assert settings.environment == "development"
    assert settings.log_level == "INFO"
    assert settings.api_host == "127.0.0.1"
    assert settings.api_port == 8000


def test_invalid_environment(monkeypatch):
    monkeypatch.setenv("BANKSHIELD_ENV", "unknown")

    with pytest.raises(ValueError, match="Invalid BankShield environment"):
        get_settings()


def test_invalid_log_level(monkeypatch):
    monkeypatch.setenv("BANKSHIELD_LOG_LEVEL", "INVALID")

    with pytest.raises(ValueError, match="Invalid logging level"):
        get_settings()


def test_invalid_api_port(monkeypatch):
    monkeypatch.setenv("BANKSHIELD_API_PORT", "70000")

    with pytest.raises(ValueError, match="API port"):
        get_settings()


def test_non_integer_api_port(monkeypatch):
    monkeypatch.setenv("BANKSHIELD_API_PORT", "abc")

    with pytest.raises(ValueError, match="must be an integer"):
        get_settings()

