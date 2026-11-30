from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect

from app.db.base import Base

BACKEND = Path(__file__).resolve().parents[2]


def _config(db_path: Path) -> Config:
    config = Config(str(BACKEND / "alembic.ini"))
    config.set_main_option("script_location", str(BACKEND / "alembic"))
    config.set_main_option("sqlalchemy.url", f"sqlite:///{db_path.as_posix()}")
    return config


def test_migrations_create_every_model_table_and_downgrade_cleanly(tmp_path):
    db_path = tmp_path / "migrated.db"
    config = _config(db_path)
    command.upgrade(config, "head")

    engine = create_engine(f"sqlite:///{db_path.as_posix()}")
    tables = set(inspect(engine).get_table_names())
    assert set(Base.metadata.tables) <= tables

    # Indexes declared on the models exist in the migrated schema
    index_names = {i["name"] for t in Base.metadata.tables for i in inspect(engine).get_indexes(t)}
    assert {"ix_users_username", "ix_domains_domain_name", "ix_detections_risk_level"} <= index_names

    command.downgrade(config, "base")
    assert set(Base.metadata.tables).isdisjoint(inspect(engine).get_table_names())
    engine.dispose()
