import logging
import threading

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.ml import predictor, registry
from app.ml.features import FEATURE_NAMES
from app.ml.pipeline import DETECTORS, DISCLAIMER, run_training
from app.models import ModelPerformance
from app.services.realtime import hub

logger = logging.getLogger(__name__)
_train_lock = threading.Lock()

WARNING = ("Models are trained on SYNTHETIC scenarios. Their scores are advisory, are kept separate from the "
           "rule-based risk score, and do not measure real-world effectiveness.")


class TrainingBusyError(Exception):
    pass


def status() -> dict:
    models_dir = get_settings().ml_models_path
    return {
        "active_version": registry.read_active(models_dir),
        "versions": registry.list_versions(models_dir),
        "feature_count": len(FEATURE_NAMES),
        "warning": WARNING,
    }


def train(db: Session, seed: int, samples_per_family: int) -> dict:
    """Train, evaluate, store, record metrics (flagged synthetic) and activate the new version."""
    if not _train_lock.acquire(blocking=False):
        raise TrainingBusyError
    try:
        models_dir = get_settings().ml_models_path
        report = run_training(models_dir, seed, samples_per_family)
        for split in ("test_seen", "test_unseen"):
            for detector in DETECTORS:
                m = report["metrics"][split][detector]
                db.add(ModelPerformance(
                    model_name=f"{detector}|{split}|{report['version']}",
                    accuracy=m["accuracy"], precision=m["precision"], recall=m["recall"], f1_score=m["f1_score"],
                    false_positive_rate=m["false_positive_rate"], is_synthetic_data=True,
                ))
        db.commit()
        registry.set_active(models_dir, report["version"])
        predictor.clear_cache()
        logger.info("Trained and activated model %s", report["version"])
        hub.publish("model_trained", {"version": report["version"]})
        return report
    finally:
        _train_lock.release()


def activate(version: str) -> None:
    registry.set_active(get_settings().ml_models_path, version)
    predictor.clear_cache()


def evaluation(version: str | None) -> dict:
    models_dir = get_settings().ml_models_path
    version = version or registry.read_active(models_dir)
    if version is None:
        raise registry.ModelError("No model has been trained yet")
    return registry.read_evaluation(models_dir, version)
