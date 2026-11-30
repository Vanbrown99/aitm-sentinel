"""Phase 2 environment check: Python version, libraries, and a SQLite round trip."""
import importlib
import sys

REQUIRED = [
    "fastapi", "uvicorn", "pydantic", "pydantic_settings", "sqlalchemy", "alembic",
    "argon2", "jwt", "slowapi", "scapy", "sklearn", "pandas", "numpy", "joblib",
    "psutil", "reportlab", "pytest", "httpx",
]


def main() -> int:
    ok = True
    print(f"Python {sys.version.split()[0]}")
    if sys.version_info < (3, 12):
        print("FAIL: Python 3.12+ required")
        ok = False

    for name in REQUIRED:
        try:
            module = importlib.import_module(name)
            print(f"OK   {name} {getattr(module, '__version__', '')}")
        except Exception as exc:
            print(f"FAIL {name}: {exc}")
            ok = False

    from sqlalchemy import create_engine, text

    engine = create_engine("sqlite:///:memory:")
    with engine.connect() as conn:
        conn.execute(text("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)"))
        conn.execute(text("INSERT INTO t (v) VALUES (:v)"), {"v": "hello"})
        value = conn.execute(text("SELECT v FROM t")).scalar_one()
    print(f"OK   SQLite round trip -> {value!r}" if value == "hello" else "FAIL SQLite")
    ok = ok and value == "hello"

    from argon2 import PasswordHasher

    hasher = PasswordHasher()
    ok = ok and hasher.verify(hasher.hash("test-password"), "test-password")
    print("OK   Argon2 hash/verify")

    print("\nENVIRONMENT READY" if ok else "\nENVIRONMENT HAS PROBLEMS")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
