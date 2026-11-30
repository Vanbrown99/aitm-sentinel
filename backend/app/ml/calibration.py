"""Calibration of the rule engine's indicator weights on SYNTHETIC training data.

Why: the weights shipped in DetectionConfig (20/20/15/15/15/15) are illustrative. The rule score is
    score = min(100, sum_i round(weight_i * strength_i))      (plus a floor for one very strong indicator)
so the weights can be fitted on labelled data. Method: search over non-negative integer weight vectors that sum to 100
(each at least `minimum`, so no indicator is silenced) maximising the ROC-AUC of the continuous score on the TRAINING
split; the alert threshold is then tuned on the VALIDATION split only (see experiment.py).

Honest caveat: on synthetic data the optimum encodes the assumptions of the scenario generator. A calibrated vector is a
statement about this lab, not about real-world attacks. The shipped defaults are never changed silently; calibrated
weights are exported as an optional JSON file (DETECTION_CONFIG_PATH).
"""
from __future__ import annotations

import numpy as np
from sklearn.metrics import roc_auc_score

from app.detection.config import DEFAULT_WEIGHTS, INDICATORS, DetectionConfig

MIN_WEIGHT = 5
STEP = 5


def score_from_strengths(weights: dict[str, int], strengths: np.ndarray, config: DetectionConfig | None = None) -> np.ndarray:
    """Exactly the engine's scoring, computed from stored strengths (verified against engine.analyze in the tests)."""
    config = config or DetectionConfig()
    w = np.array([weights[name] for name in INDICATORS], dtype=float)
    raw = np.minimum(100, np.round(strengths * w).sum(axis=1))
    floor = (strengths >= config.strong_strength_threshold).any(axis=1) & (raw < config.strong_indicator_floor)
    return np.where(floor, config.strong_indicator_floor, raw)


def _as_vector(weights: dict[str, int]) -> np.ndarray:
    return np.array([weights[name] for name in INDICATORS], dtype=float)


def _as_dict(vector: np.ndarray) -> dict[str, int]:
    return {name: int(v) for name, v in zip(INDICATORS, vector)}


def _round_to_total(raw: np.ndarray, total: int, minimum: int) -> np.ndarray:
    """Integer weights summing to `total`, each >= minimum (largest-remainder rounding)."""
    floor = np.floor(raw).astype(int)
    floor = np.maximum(floor, minimum)
    remainder = total - floor.sum()
    order = np.argsort(-(raw - np.floor(raw)))
    i = 0
    while remainder != 0:
        j = order[i % len(order)]
        if remainder > 0:
            floor[j] += 1
            remainder -= 1
        elif floor[j] > minimum:
            floor[j] -= 1
            remainder += 1
        i += 1
    return floor.astype(float)


def _auc(strengths: np.ndarray, y: np.ndarray, w: np.ndarray) -> float:
    return float(roc_auc_score(y, strengths @ w))


def calibrate_weights(strengths: np.ndarray, y: np.ndarray, seed: int = 0, restarts: int = 300,
                      minimum: int = MIN_WEIGHT, total: int = 100) -> dict:
    """Random restarts on the simplex, then pairwise hill-climbing in steps of 5 points. Deterministic per seed."""
    rng = np.random.default_rng(seed)
    default = _as_vector(DEFAULT_WEIGHTS)
    spare = total - minimum * len(INDICATORS)
    starts = [default] + [
        _round_to_total(minimum + spare * rng.dirichlet(np.ones(len(INDICATORS))), total, minimum) for _ in range(restarts)
    ]
    scored = sorted(((_auc(strengths, y, w), i) for i, w in enumerate(starts)), key=lambda t: -t[0])[:5]

    best_w, best_auc = default, _auc(strengths, y, default)
    for _, index in scored:
        w = starts[index].copy()
        current = _auc(strengths, y, w)
        for _ in range(60):
            candidate, candidate_auc = None, current + 1e-6  # must improve by more than numerical noise
            for i in range(len(INDICATORS)):
                for j in range(len(INDICATORS)):
                    if i != j and w[i] - STEP >= minimum:
                        trial = w.copy()
                        trial[i] -= STEP
                        trial[j] += STEP
                        value = _auc(strengths, y, trial)
                        if value > candidate_auc:
                            candidate, candidate_auc = trial, value
            if candidate is None:
                break
            w, current = candidate, candidate_auc
        if current > best_auc:
            best_w, best_auc = w, current
    return {"weights": _as_dict(best_w), "train_auc": best_auc, "train_auc_default": _auc(strengths, y, default)}


def build_config(weights: dict[str, int], alert_points: float) -> DetectionConfig:
    """A DetectionConfig whose 'high' level (the default alert level) starts at the tuned threshold.
    The level layout is a DESIGN CHOICE, not a validated result: moderate = half the threshold, critical = halfway
    between the threshold and 100."""
    t = int(max(2, min(96, round(alert_points))))
    levels = {"moderate": max(1, t // 2), "high": t, "critical": min(100, t + (100 - t) // 2)}
    return DetectionConfig(weights=dict(weights), level_thresholds=levels, alert_min_level="high")
