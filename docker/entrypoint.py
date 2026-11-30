"""Container start-up: apply database migrations, then serve the application.

Migrations run on every start; Alembic does nothing when the schema is already current.
"""
import sys
from pathlib import Path

from alembic import command
from alembic.config import Config

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    command.upgrade(Config(str(ROOT / "backend" / "alembic.ini")), "head")

    import uvicorn

    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, proxy_headers=False, log_level="info")
    return 0


if __name__ == "__main__":
    sys.exit(main())
