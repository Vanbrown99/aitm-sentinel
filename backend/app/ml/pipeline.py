"""End-to-end training and evaluation on SYNTHETIC data.

Data splits
  train / validation / test_seen : different samples of the SAME scenario families (60/20/20 per family)
  test_unseen                    : scenario families that never appear in training or validation
Rules for honesty
  - Random Forest is fitted on train only. Isolation Forest is fitted on BENIGN train samples only.
  - Decision thresholds are tuned on validation only.
  - The test splits are used once, for reporting.
"""
from __future__ import annotations

import platform
import random
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import IsolationForest, RandomForestClassifier

from app.detection import engine
from app.detection.config import DetectionConfig
from app.ml import evaluation as ev
from app.ml import registry, synthetic
from app.ml.features import FEATURE_NAMES, to_vector
from app.ml.predictor import COMBINED_WEIGHTS, normalise_anomaly

DETECTORS = ("rule_based_default", "rule_based_tuned", "random_forest", "isolation_forest", "combined")
DEFAULT_RULE_THRESHOLD = 0.50  # the default alert level ("high" starts at 50/100)
DISCLAIMER = (
    "All data is SYNTHETIC. Labels come from the scenario family that generated each sample. Results show how "
    "the detectors behave on these artificial scenarios and must NOT be read as real-world effectiveness."
)


def _featurize(samples: list[synthetic.SyntheticSample], config: DetectionConfig) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Feature matrix, rule-engine points, and the six per-indicator strengths (0..1) used for weight calibration."""
    rows, rule_scores, strengths = [], [], []
    for s in samples:
        report = engine.analyze(s.browsers, s.networks, config, s.baseline_ms)
        rows.append(to_vector(report.features, bool(s.browsers), bool(s.networks)))
        rule_scores.append(report.risk_score)
        strengths.append([e.strength for e in report.evidence])  # evidence follows INDICATORS order
    return np.asarray(rows, dtype=float), np.asarray(rule_scores, dtype=float), np.asarray(strengths, dtype=float)


def _split_indices(samples: list[synthetic.SyntheticSample], seed: int) -> dict[str, list[int]]:
    """60/20/20 per family so that every split contains every family."""
    by_family: dict[str, list[int]] = {}
    for i, s in enumerate(samples):
        by_family.setdefault(s.family, []).append(i)
    rng = random.Random(f"{seed}:split")
    splits: dict[str, list[int]] = {"train": [], "validation": [], "test_seen": []}
    for indices in by_family.values():
        rng.shuffle(indices)
        a, b = int(len(indices) * 0.6), int(len(indices) * 0.8)
        splits["train"] += indices[:a]
        splits["validation"] += indices[a:b]
        splits["test_seen"] += indices[b:]
    return splits


def _detector_scores(rule: np.ndarray, rf_prob: np.ndarray, anomaly: np.ndarray) -> dict[str, np.ndarray]:
    combined = (COMBINED_WEIGHTS["rule"] * rule + COMBINED_WEIGHTS["random_forest"] * rf_prob
                + COMBINED_WEIGHTS["isolation_forest"] * anomaly)
    return {"rule_based_default": rule, "rule_based_tuned": rule, "random_forest": rf_prob,
            "isolation_forest": anomaly, "combined": combined}


@dataclass
class Prepared:
    """Everything derived from the synthetic scenarios for one seed. Shared by training and the experiment."""
    seen: list
    unseen: list
    x_seen: np.ndarray
    x_unseen: np.ndarray
    rule_seen: np.ndarray
    rule_unseen: np.ndarray
    strengths_seen: np.ndarray
    strengths_unseen: np.ndarray
    y_seen: np.ndarray
    y_unseen: np.ndarray
    fam_seen: np.ndarray
    fam_unseen: np.ndarray
    idx: dict


def prepare(seed: int, samples_per_family: int, config: DetectionConfig | None = None) -> Prepared:
    """Generate the synthetic scenarios, run the rule engine on them, and split them (deterministic per seed)."""
    config = config or DetectionConfig()
    seen = synthetic.generate(seed, samples_per_family, synthetic.TRAIN_FAMILIES)
    unseen = synthetic.generate(seed + 10_000, samples_per_family, synthetic.HELD_OUT_FAMILIES)
    synthetic.apply_modality_dropout(seen, seed)
    synthetic.apply_modality_dropout(unseen, seed + 10_000)
    x_seen, rule_seen, strengths_seen = _featurize(seen, config)
    x_unseen, rule_unseen, strengths_unseen = _featurize(unseen, config)
    return Prepared(
        seen, unseen, x_seen, x_unseen, rule_seen, rule_unseen, strengths_seen, strengths_unseen,
        np.asarray([s.label for s in seen]), np.asarray([s.label for s in unseen]),
        np.asarray([s.family for s in seen]), np.asarray([s.family for s in unseen]),
        {k: np.asarray(v) for k, v in _split_indices(seen, seed).items()},
    )


def fit_models(x_train: np.ndarray, y_train: np.ndarray, seed: int):
    """Random Forest on all training rows; Isolation Forest on BENIGN training rows only (plus its score normalisation)."""
    forest = RandomForestClassifier(
        n_estimators=200, min_samples_leaf=2, class_weight="balanced", random_state=seed, n_jobs=1
    ).fit(x_train, y_train)
    benign_train = x_train[y_train == 0]
    isolation = IsolationForest(n_estimators=200, contamination="auto", random_state=seed, n_jobs=1).fit(benign_train)
    raw_benign = -isolation.score_samples(benign_train)
    norm = {"lo": float(np.percentile(raw_benign, 50)), "hi": float(np.percentile(raw_benign, 99))}
    return forest, isolation, norm


def run_training(models_dir: Path, seed: int = 42, samples_per_family: int = 300) -> dict:
    config = DetectionConfig()
    data = prepare(seed, samples_per_family, config)
    seen, unseen = data.seen, data.unseen
    x_seen, x_unseen, rule_seen, rule_unseen = data.x_seen, data.x_unseen, data.rule_seen, data.rule_unseen
    y_seen, y_unseen, fam_seen, fam_unseen, idx = data.y_seen, data.y_unseen, data.fam_seen, data.fam_unseen, data.idx

    forest, isolation, norm = fit_models(x_seen[idx["train"]], y_seen[idx["train"]], seed)

    def score_split(x: np.ndarray, rule_points: np.ndarray) -> dict[str, np.ndarray]:
        rf_prob = forest.predict_proba(x)[:, list(forest.classes_).index(1)]
        anomaly = np.asarray([normalise_anomaly(v, norm["lo"], norm["hi"]) for v in -isolation.score_samples(x)])
        return _detector_scores(rule_points / 100, rf_prob, anomaly)

    scored = {
        "validation": (score_split(x_seen[idx["validation"]], rule_seen[idx["validation"]]), y_seen[idx["validation"]], fam_seen[idx["validation"]]),
        "test_seen": (score_split(x_seen[idx["test_seen"]], rule_seen[idx["test_seen"]]), y_seen[idx["test_seen"]], fam_seen[idx["test_seen"]]),
        "test_unseen": (score_split(x_unseen, rule_unseen), y_unseen, fam_unseen),
    }

    val_scores, val_y, _ = scored["validation"]
    thresholds = {d: ev.tune_threshold(val_y, val_scores[d]) for d in DETECTORS}
    thresholds["rule_based_default"] = DEFAULT_RULE_THRESHOLD

    metrics: dict[str, dict] = {}
    per_family: dict[str, dict] = {}
    for split, (scores, y, families) in scored.items():
        metrics[split], per_family[split] = {}, {}
        for d in DETECTORS:
            flagged = scores[d] >= thresholds[d]
            metrics[split][d] = {**ev.confusion_metrics(y, flagged), **ev.ranking_metrics(y, scores[d]),
                                 "threshold": thresholds[d]}
            per_family[split][d] = ev.per_family_flag_rate(families, y, flagged)

    performance = _measure_performance(unseen[:200], x_unseen[:200], rule_unseen[:200], config, forest, isolation, norm)

    version_time = datetime.now(timezone.utc).replace(microsecond=0)
    while True:
        version = f"v{version_time:%Y%m%dT%H%M%SZ}-s{seed}"
        if not (models_dir / version).exists():
            break
        version_time += timedelta(seconds=1)

    counts = {
        "samples_per_family": samples_per_family,
        "train_families": list(synthetic.TRAIN_FAMILIES), "held_out_families": list(synthetic.HELD_OUT_FAMILIES),
        "splits": {k: int(len(v)) for k, v in idx.items()} | {"test_unseen": int(len(unseen))},
        "attack_share": {k: float(y_seen[v].mean()) for k, v in idx.items()} | {"test_unseen": float(y_unseen.mean())},
    }
    metadata = {
        "created_at": version_time.isoformat(), "seed": seed, "samples_per_family": samples_per_family,
        "is_synthetic": True, "feature_names": list(FEATURE_NAMES), "thresholds": thresholds,
        "anomaly_normalisation": norm, "combined_weights": COMBINED_WEIGHTS,
        "hyperparameters": {"random_forest": forest.get_params(), "isolation_forest": isolation.get_params()},
        "environment": {"python": sys.version.split()[0], "scikit_learn": sklearn.__version__,
                        "numpy": np.__version__, "pandas": pd.__version__, "platform": platform.platform()},
        "isolation_forest_trained_on": "benign_train_only",
    }
    report = {
        "version": version, "created_at": metadata["created_at"], "is_synthetic": True, "disclaimer": DISCLAIMER,
        "dataset": counts, "thresholds": thresholds, "metrics": metrics, "per_family": per_family,
        "performance": performance, "environment": metadata["environment"],
    }
    target = registry.save_version(models_dir, version, forest, isolation, metadata, report)
    _save_dataset(target / "dataset.csv", seen, unseen, x_seen, x_unseen, rule_seen, rule_unseen, idx)
    return report


def _measure_performance(samples, x, rule_points, config, forest, isolation, norm) -> dict:
    """Timings include feature extraction for the rule-based and combined detectors (it is the same engine pass)
    and cover model inference only for the two ML detectors."""
    one = [row.reshape(1, -1) for row in x]
    return {
        "note": "Measured on up to 200 held-out samples, single-threaded, this machine. Indicative only.",
        "rule_based": ev.measure(lambda s: engine.analyze(s.browsers, s.networks, config, s.baseline_ms), samples),
        "random_forest": ev.measure(lambda row: forest.predict_proba(row), one),
        "isolation_forest": ev.measure(lambda row: isolation.score_samples(row), one),
        "combined": ev.measure(
            lambda s: (engine.analyze(s.browsers, s.networks, config, s.baseline_ms),
                       forest.predict_proba(one[0]), isolation.score_samples(one[0])),
            samples,
        ),
    }


def _save_dataset(path, seen, unseen, x_seen, x_unseen, rule_seen, rule_unseen, idx) -> None:
    split_of = np.empty(len(seen), dtype=object)
    for name, indices in idx.items():
        split_of[indices] = name
    frames = []
    for samples, x, rule, splits in ((seen, x_seen, rule_seen, split_of), (unseen, x_unseen, rule_unseen, ["test_unseen"] * len(unseen))):
        frame = pd.DataFrame(x, columns=list(FEATURE_NAMES))
        frame["rule_score"] = rule
        frame["label"] = [s.label for s in samples]
        frame["family"] = [s.family for s in samples]
        frame["split"] = splits
        frame["is_synthetic"] = True
        frames.append(frame)
    pd.concat(frames, ignore_index=True).to_csv(path, index=False)
