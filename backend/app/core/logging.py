import logging
import sys


def configure_logging() -> None:
    """Plain console logging. Application code must never log passwords, tokens or request bodies."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stdout,
        force=True,
    )
