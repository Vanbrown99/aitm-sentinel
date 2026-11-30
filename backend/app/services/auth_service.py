import logging

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.security import hash_password, verify_password
from app.models import User

logger = logging.getLogger(__name__)


class DuplicateUserError(Exception):
    pass


def create_user(db: Session, username: str, email: str, password: str, role: str = "viewer") -> User:
    user = User(username=username, email=email.lower(), password_hash=hash_password(password), role=role)
    db.add(user)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise DuplicateUserError from exc
    db.refresh(user)
    return user


def authenticate(db: Session, username: str, password: str) -> User | None:
    """Return the user on success. Always performs a hash verification, even for unknown users (timing)."""
    user = db.scalar(select(User).where(User.username == username))
    password_ok = verify_password(password, user.password_hash if user else None)
    if user is None or not password_ok or not user.is_active:
        logger.warning("Failed login attempt")  # no username/password logged
        return None
    return user
