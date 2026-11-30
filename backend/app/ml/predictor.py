"""Prediction with the ACTIVE model version.

All outputs are about SYNTHETIC-trained models: `rf_probability` is the share of trees voting 'attack-like'
under the synthetic scenario distribution. It is not a calibrated real-world probability and it is kept
separate from the rule-based score.
"""
from __future__ import annotations

import logging
import threading
from dataclasses import dataclass

import numpy as np

from app.core.config import get_settings
from app.ml import registry
from app.ml.features import to_vector

logger = logging.getLogger(__name__)

COMBINED_WEIGHTS = {"rule": 0.4, "random_forest": 0.4, "isolation_forest": 0.2}
NOTE = ("Models were trained on SYNTHETIC scenarios. This probability is not a calibrated real-world "
        "probability and does not replace the rule-based score.")


def normalise_anomaly(raw: float, lo: float, hi: float) -> float:
    return float(min(max((raw - lo) / (hi - lo), 0.0), 1.0)) if hi > lo else 0.0


@dataclass
class Predictor:
    models: registry.LoadedModels

    @property
    def version(self) -> str:
        return self.models.version

    def scores(self, features: dict[str, float], has_browser: bool, has_network: bool, rule_score: int) -> dict[str, float]:
        x = np.asarray([to_vector(features, has_browser, has_network)])
        rf = self.models.random_forest
        rf_probability = float(rf.predict_proba(x)[0][list(rf.classes_).index(1)])
        norm = self.models.metadata["anomaly_normalisation"]
        anomaly = normalise_anomaly(float(-self.models.isolation_forest.score_samples(x)[0]), norm["lo"], norm["hi"])
        rule = rule_score / 100
        combined = (COMBINED_WEIGHTS["rule"] * rule + COMBINED_WEIGHTS["random_forest"] * rf_probability
                    + COMBINED_WEIGHTS["isolation_forest"] * anomaly)
        return {"rule": rule, "random_forest": rf_probability, "isolation_forest": anomaly, "combined": combined}

    def predict(self, features: dict[str, float], has_browser: bool, has_network: bool, rule_score: int) -> dict:
        s = self.scores(features, has_browser, has_network, rule_score)
        thr = self.models.metadata["thresholds"]
        return {
            "model_version": self.version,
            "trained_on": "synthetic_data",
            "rf_probability": round(s["random_forest"], 4),
            "rf_flag": s["random_forest"] >= thr["random_forest"],
            "anomaly_score": round(s["isolation_forest"], 4),
            "anomaly_flag": s["isolation_forest"] >= thr["isolation_forest"],
            "combined_score": round(s["combined"], 4),
            "combined_flag": s["combined"] >= thr["combined"],
            "thresholds": {k: thr[k] for k in ("random_forest", "isolation_forest", "combined")},
            "note": NOTE,
        }


_lock = threading.Lock()
_cache: dict[tuple[str, str], Predictor] = {}


def get_predictor() -> Predictor | None:
    """The active model, or None when nothing has been trained yet. Reloads when the active version changes."""
    models_dir = get_settings().ml_models_path
    version = registry.read_active(models_dir)
    if version is None:
        return None
    key = (str(models_dir), version)
    with _lock:
        if key not in _cache:
            try:
                _cache.clear()
                _cache[key] = Predictor(registry.load_version(models_dir, version))
            except Exception:
                logger.exception("Could not load active ML model %s", version)
                return None
        return _cache[key]


def clear_cache() -> None:
    with _lock:
        _cache.clear()
