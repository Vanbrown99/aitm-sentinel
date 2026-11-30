"""Create a local .env from .env.example with a freshly generated SECRET_KEY.

Run from the project root:  python scripts/init_env.py (inside the virtual environment)
Never overwrites an existing .env.
"""
import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
example = ROOT / ".env.example"
target = ROOT / ".env"

if target.exists():
    print(".env already exists - not modified.")
else:
    text = example.read_text(encoding="utf-8").replace(
        "SECRET_KEY=CHANGE_ME", f"SECRET_KEY={secrets.token_urlsafe(48)}"
    )
    target.write_text(text, encoding="utf-8")
    print(".env created with a new random SECRET_KEY (it is ignored by Git).")
