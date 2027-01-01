import logging
import os


def configure_logging() -> None:
    log_level = os.getenv("BANKSHIELD_LOG_LEVEL", "INFO").upper()

    numeric_level = getattr(logging, log_level, logging.INFO)

    logging.basicConfig(
        level=numeric_level,
        format=(
            "%(asctime)s | %(levelname)s | "
            "%(name)s | %(message)s"
        ),
    )

def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(name)

