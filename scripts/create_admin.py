"""Create (or promote) an administrator account.

Self-registration only creates `viewer` accounts, so the first admin is created here.
Run from the project root (inside the virtual environment):
    python scripts/create_admin.py --username admin --email admin@example.com
The password is asked interactively and is never echoed or stored in shell history.
"""
import argparse
import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from sqlalchemy import select  # noqa: E402

from app.db.session import SessionLocal  # noqa: E402
from app.models import User  # noqa: E402
from app.services.auth_service import DuplicateUserError, create_user  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--username", required=True)
    parser.add_argument("--email", required=True)
    args = parser.parse_args()

    password = getpass.getpass("Password (min 12 characters): ")
    if len(password) < 12 or password != getpass.getpass("Repeat password: "):
        print("Passwords differ or are shorter than 12 characters.")
        return 1

    with SessionLocal() as db:
        try:
            create_user(db, args.username, args.email, password, role="admin")
        except DuplicateUserError:
            print("Username or email already exists.")
            return 1
        print(f"Admin '{args.username}' created.")
        print(f"Total users: {len(db.scalars(select(User)).all())}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
