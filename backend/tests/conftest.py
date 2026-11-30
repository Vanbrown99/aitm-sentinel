import os

# Must be set BEFORE the application is imported: settings are read once at import time.
os.environ["SECRET_KEY"] = "test-secret-key-for-automated-tests-only-0123456789"
os.environ["DATABASE_URL"] = "sqlite://"
os.environ["RATE_LIMIT_ENABLED"] = "false"

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402

from app.db.base import Base  # noqa: E402
from app.db.session import get_db, make_engine  # noqa: E402
from app.main import app  # noqa: E402
from app.services.auth_service import create_user  # noqa: E402

PASSWORD = "correct-horse-battery"


@pytest.fixture(autouse=True)
def isolated_models_dir(tmp_path, monkeypatch):
    """Every test gets an empty model directory, so no trained model leaks between tests or from the real one."""
    from app.core.config import get_settings
    from app.ml import predictor

    monkeypatch.setattr(get_settings(), "ml_models_dir", str(tmp_path / "models"))
    predictor.clear_cache()
    yield
    predictor.clear_cache()


@pytest.fixture(scope="session")
def lab_pcaps(tmp_path_factory):
    """The synthetic lab captures, generated once per test session into a temp folder."""
    from app.lab.pcap_factory import write_all

    folder = tmp_path_factory.mktemp("lab_pcaps")
    write_all(folder)
    return folder


@pytest.fixture(scope="session")
def trained_models_source(tmp_path_factory):
    """Train ONE small synthetic model per test session (a few seconds) and share it read-only."""
    from app.ml.pipeline import run_training

    root = tmp_path_factory.mktemp("trained_models")
    report = run_training(root, seed=7, samples_per_family=50)
    return root, report


@pytest.fixture()
def active_model(trained_models_source, tmp_path):
    """Copy the pre-trained model into this test's model directory and activate it."""
    import shutil

    from app.core.config import get_settings
    from app.ml import registry

    source, report = trained_models_source
    target = get_settings().ml_models_path
    shutil.copytree(source / report["version"], target / report["version"])
    registry.set_active(target, report["version"])
    return report


@pytest.fixture()
def db_session():
    engine = make_engine("sqlite://")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)()
    yield session
    session.close()
    engine.dispose()


@pytest.fixture()
def client(db_session):
    def override():
        yield db_session

    app.dependency_overrides[get_db] = override
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


@pytest.fixture()
def make_headers(client, db_session):
    """Return a function that creates a user with the given role and returns its Authorization header."""

    def factory(role: str) -> dict[str, str]:
        create_user(db_session, f"{role}_user", f"{role}@example.com", PASSWORD, role=role)
        response = client.post("/api/auth/login", json={"username": f"{role}_user", "password": PASSWORD})
        assert response.status_code == 200, response.text
        return {"Authorization": f"Bearer {response.json()['access_token']}"}

    return factory
