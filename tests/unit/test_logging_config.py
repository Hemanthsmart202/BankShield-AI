import logging

from bankshield.logging_config import configure_logging, get_logger


def test_get_logger_returns_logger():
    logger = get_logger("bankshield.test")

    assert isinstance(logger, logging.Logger)
    assert logger.name == "bankshield.test"


def test_configure_logging(monkeypatch):
    captured_config = {}

    def mock_basic_config(**kwargs):
        captured_config.update(kwargs)

    monkeypatch.setattr(logging, "basicConfig", mock_basic_config)

    configure_logging()

    assert captured_config["level"] == logging.INFO
    assert "%(asctime)s" in captured_config["format"]
    assert "%(levelname)s" in captured_config["format"]
