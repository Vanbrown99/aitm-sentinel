"""Reproducible multi-seed experiment on SYNTHETIC data.

Question (research question 1-2 of the report): how do the rule-based detector, Random Forest, Isolation Forest and the
combined framework compare, and does calibrating the rule weights help, on scenario families seen and NOT seen in training?

Protocol (per seed)
  1. Generate synthetic scenarios (see synthetic.py). Labels come from the scenario family, never from the rule engine.
  2. Split the seen families 60/20/20 into train / validation / test_seen. Held-out families form test_unseen.
  3. Fit the Random Forest on train; fit the Isolation Forest on BENIGN train only; calibrate the rule weights on train.
  4. Tune every decision threshold on VALIDATION only (the default rule threshold of 50 is also reported untouched).
  5. Report each detector on test_seen and test_unseen. Test data is used once.
Repeating over many seeds gives a mean and a t-based 95% confidence interval for every metric. The seeds change the
generated data, the split and the model initialisation, but NOT the scenario definitions, so the intervals describe
sampling variability inside this synthetic world, not uncertainty about real attacks.
"""
from __future__ import annotations

import platform
import sys
import time
from datetime import datetime, timezone

import numpy as np
import scipy
import sklearn
from scipy import stats

from app.detection.config import DEFAULT_WEIGHTS, INDICATORS, DetectionConfig
from app.ml import calibration, pipeline
from app.ml import evaluation as ev
from app.ml.predictor import COMBINED_WEIGHTS, normalise_anomaly

DETECTORS = ("rule_default", "rule_default_tuned", "rule_calibrated", "random_forest", "isolation_forest", "combined", "combined_calibrated")
LABELS = {
    "rule_default": "Rule-based (default weights, threshold 50)",
    "rule_default_tuned": "Rule-based (default weights, tuned threshold)",
    "rule_calibrated": "Rule-based (calibrated weights, tuned threshold)",
    "random_forest": "Random Forest",
    "isolation_forest": "Isolation Forest",
    "combined": "Combined (default rule + RF + IF)",
    "combined_calibrated": "Combined (calibrated rule + RF + IF)",
}
METRICS = ("accuracy", "precision", "recall", "f1_score", "false_positive_rate", "roc_auc")
SPLITS = ("test_seen", "test_unseen")
PAIRS = (
    ("rule_calibrated", "rule_default_tuned"), ("random_forest", "rule_calibrated"), ("combined", "rule_calibrated"),
    ("combined_calibrated", "combined"), ("combined", "random_forest"), ("isolation_forest", "random_forest"),
)


def summarize(values) -> dict:
    """Mean, sample standard deviation and a two-sided 95% t-interval (None when fewer than two values)."""
    v = np.asarray([x for x in values if x is not None], dtype=float)
    n = len(v)
    if n == 0:
        return {"n": 0, "mean": None, "std": None, "ci95": None}
    mean = float(v.mean())
    if n < 2:
        return {"n": n, "mean": mean, "std": None, "ci95": None}
    std = float(v.std(ddof=1))
    half = float(stats.t.ppf(0.975, n - 1) * std / np.sqrt(n))
    return {"n": n, "mean": mean, "std": std, "ci95": [mean - half, mean + half]}


def paired(a_values, b_values) -> dict:
    """Mean of per-seed differences a - b with a 95% interval. 'excludes_zero' = the interval does not contain 0."""
    diffs = np.asarray(a_values, dtype=float) - np.asarray(b_values, dtype=float)
    s = summarize(diffs)
    s["excludes_zero"] = bool(s["ci95"] and (s["ci95"][0] > 0 or s["ci95"][1] < 0))
    return s


def _scores(rule_default, rule_calibrated, rf, anomaly) -> dict[str, np.ndarray]:
    def mix(rule):
        return COMBINED_WEIGHTS["rule"] * rule + COMBINED_WEIGHTS["random_forest"] * rf + COMBINED_WEIGHTS["isolation_forest"] * anomaly

    return {"rule_default": rule_default, "rule_default_tuned": rule_default, "rule_calibrated": rule_calibrated,
            "random_forest": rf, "isolation_forest": anomaly, "combined": mix(rule_default), "combined_calibrated": mix(rule_calibrated)}


def run_seed(seed: int, samples_per_family: int, measure: bool = True) -> tuple[dict, dict]:
    """One full repetition. Returns (JSON-serialisable result, arrays kept for the pooled final calibration)."""
    started = time.perf_counter()
    data = pipeline.prepare(seed, samples_per_family)
    idx, y_seen = data.idx, data.y_seen
    forest, isolation, norm = pipeline.fit_models(data.x_seen[idx["train"]], y_seen[idx["train"]], seed)

    train_s, train_y = data.strengths_seen[idx["train"]], y_seen[idx["train"]]
    fit = calibration.calibrate_weights(train_s, train_y, seed=seed)
    weights = fit["weights"]

    def split_scores(x, rule_points, strengths):
        rf = forest.predict_proba(x)[:, list(forest.classes_).index(1)]
        anomaly = np.asarray([normalise_anomaly(v, norm["lo"], norm["hi"]) for v in -isolation.score_samples(x)])
        return _scores(rule_points / 100, calibration.score_from_strengths(weights, strengths) / 100, rf, anomaly)

    val, test_seen = idx["validation"], idx["test_seen"]
    splits = {
        "validation": (split_scores(data.x_seen[val], data.rule_seen[val], data.strengths_seen[val]), y_seen[val], data.fam_seen[val]),
        "test_seen": (split_scores(data.x_seen[test_seen], data.rule_seen[test_seen], data.strengths_seen[test_seen]), y_seen[test_seen], data.fam_seen[test_seen]),
        "test_unseen": (split_scores(data.x_unseen, data.rule_unseen, data.strengths_unseen), data.y_unseen, data.fam_unseen),
    }
    val_scores, val_y, _ = splits["validation"]
    thresholds = {d: ev.tune_threshold(val_y, val_scores[d]) for d in DETECTORS}
    thresholds["rule_default"] = pipeline.DEFAULT_RULE_THRESHOLD

    metrics, per_family = {}, {}
    for split in SPLITS:
        scores, y, families = splits[split]
        metrics[split], per_family[split] = {}, {}
        for d in DETECTORS:
            flagged = scores[d] >= thresholds[d]
            metrics[split][d] = {**ev.confusion_metrics(y, flagged), **ev.ranking_metrics(y, scores[d])}
            per_family[split][d] = ev.per_family_flag_rate(families, y, flagged)

    performance = None
    if measure:
        sample = data.unseen[:100]
        performance = pipeline._measure_performance(sample, data.x_unseen[:100], data.rule_unseen[:100], DetectionConfig(), forest, isolation, norm)
        performance.pop("note", None)

    result = {
        "seed": seed, "metrics": metrics, "per_family": per_family, "thresholds": thresholds,
        "calibration": {"weights": weights, "train_auc": fit["train_auc"], "train_auc_default": fit["train_auc_default"],
                        "alert_points": thresholds["rule_calibrated"] * 100},
        "sizes": {"train": int(len(idx["train"])), "validation": int(len(val)), "test_seen": int(len(test_seen)), "test_unseen": int(len(data.y_unseen))},
        "performance": performance, "seconds": round(time.perf_counter() - started, 1),
    }
    artifacts = {"strengths_train": train_s, "y_train": train_y, "strengths_val": data.strengths_seen[val], "y_val": val_y}
    return result, artifacts


def aggregate(runs: list[dict]) -> dict:
    out: dict = {"metrics": {}, "paired": {}, "per_family": {}, "calibration": {}, "performance": {}}
    for split in SPLITS:
        out["metrics"][split] = {d: {m: summarize([r["metrics"][split][d][m] for r in runs]) for m in METRICS} for d in DETECTORS}
        out["paired"][split] = [{
            "a": a, "b": b,
            **{m: paired([r["metrics"][split][a][m] for r in runs], [r["metrics"][split][b][m] for r in runs]) for m in ("f1_score", "false_positive_rate", "recall")},
        } for a, b in PAIRS]
        families = runs[0]["per_family"][split][DETECTORS[0]].keys()
        out["per_family"][split] = {d: {f: {"label": runs[0]["per_family"][split][d][f]["label"],
                                            **summarize([r["per_family"][split][d][f]["flagged_rate"] for r in runs])} for f in families} for d in DETECTORS}
    out["calibration"] = {
        "weights": {i: summarize([r["calibration"]["weights"][i] for r in runs]) for i in INDICATORS},
        "default_weights": dict(DEFAULT_WEIGHTS),
        "alert_points": summarize([r["calibration"]["alert_points"] for r in runs]),
        "train_auc": summarize([r["calibration"]["train_auc"] for r in runs]),
        "train_auc_default": summarize([r["calibration"]["train_auc_default"] for r in runs]),
    }
    measured = [r["performance"] for r in runs if r["performance"]]
    if measured:
        for name in measured[0]:
            out["performance"][name] = {k: summarize([p[name][k] for p in measured]) for k in ("mean_ms", "p95_ms", "cpu_ms_per_event", "rss_delta_mb")}
    return out


def final_calibration(artifacts: list[dict], seed: int = 0) -> dict:
    """One calibration on the POOLED training data of all seeds, with the alert threshold tuned on pooled validation data."""
    s = np.vstack([a["strengths_train"] for a in artifacts])
    y = np.concatenate([a["y_train"] for a in artifacts])
    fit = calibration.calibrate_weights(s, y, seed=seed)
    vs = np.vstack([a["strengths_val"] for a in artifacts])
    vy = np.concatenate([a["y_val"] for a in artifacts])
    threshold = ev.tune_threshold(vy, calibration.score_from_strengths(fit["weights"], vs) / 100)
    config = calibration.build_config(fit["weights"], threshold * 100)
    return {"weights": fit["weights"], "alert_points": threshold * 100, "train_auc": fit["train_auc"],
            "config": config.to_dict(), "pooled_rows": int(len(y))}


def measure_pipeline_latency(rounds: int = 20) -> dict:
    """End-to-end cost per stored event (ingest + feature extraction + scoring + alerting) in-process on an in-memory
    SQLite database, with NO machine-learning model active. ML inference cost is reported separately above."""
    import psutil
    from sqlalchemy.orm import sessionmaker

    from app.core.config import get_settings
    from app.db.base import Base
    from app.db.session import make_engine
    from app.lab import scenarios
    from app.models import BrowserEvent, NetworkEvent
    from app.services import lab_service, detection_service

    settings = get_settings()
    previous = settings.ml_models_dir
    import tempfile
    with tempfile.TemporaryDirectory() as empty:
        settings.ml_models_dir = empty  # an empty model directory: no stray active model can influence the measurement
        engine = make_engine("sqlite://")
        Base.metadata.create_all(engine)
        db = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)()
        try:
            detection_service.get_detection_config.cache_clear()
            process = psutil.Process()
            rss_before, cpu_before = process.memory_info().rss, time.process_time()
            durations, events = [], 0
            for _ in range(rounds):
                for scenario in scenarios.SCENARIOS:
                    start = time.perf_counter()
                    outcome = lab_service.run_scenario(db, scenario.id, None)
                    durations.append((time.perf_counter() - start) * 1000 / len(outcome["results"]))
                    events += len(outcome["results"])
            stored = db.query(BrowserEvent).count() + db.query(NetworkEvent).count()
            return {"events": events, "stored_events": stored, "mean_ms_per_event": float(np.mean(durations)),
                    "p95_ms_per_event": float(np.percentile(durations, 95)),
                    "cpu_ms_per_event": (time.process_time() - cpu_before) * 1000 / events,
                    "rss_delta_mb": (process.memory_info().rss - rss_before) / 1e6,
                    "note": "In-process, in-memory SQLite, rule engine only, single thread. HTTP and disk I/O are not included."}
        finally:
            db.close()
            engine.dispose()
            settings.ml_models_dir = previous


def run_experiment(seeds: list[int], samples_per_family: int, progress=print, latency_rounds: int = 20) -> dict:
    started = time.perf_counter()
    runs, artifacts = [], []
    for i, seed in enumerate(seeds, 1):
        result, art = run_seed(seed, samples_per_family)
        runs.append(result)
        artifacts.append(art)
        if progress:
            u = result["metrics"]["test_unseen"]
            progress(f"seed {seed} ({i}/{len(seeds)}, {result['seconds']}s): unseen F1 rule_cal={u['rule_calibrated']['f1_score']:.3f} "
                     f"rf={u['random_forest']['f1_score']:.3f} combined={u['combined']['f1_score']:.3f}")
    agg = aggregate(runs)
    final = final_calibration(artifacts)
    return {
        "title": "AiTM Sentinel: detector comparison on SYNTHETIC scenarios",
        "disclaimer": pipeline.DISCLAIMER,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "protocol": {"seeds": seeds, "samples_per_family": samples_per_family, "train_families": list(pipeline.synthetic.TRAIN_FAMILIES),
                     "held_out_families": list(pipeline.synthetic.HELD_OUT_FAMILIES), "combined_weights": COMBINED_WEIGHTS,
                     "threshold_rule": "maximum F1 on the validation split; ties go to the higher threshold",
                     "calibration": "weights fitted on the training split (max ROC-AUC); minimum 5 points per indicator"},
        "sizes": runs[0]["sizes"], "aggregate": agg, "final_calibration": final, "runs": runs,
        "pipeline_latency": measure_pipeline_latency(latency_rounds),
        "environment": {"python": sys.version.split()[0], "scikit_learn": sklearn.__version__, "numpy": np.__version__,
                        "scipy": scipy.__version__, "platform": platform.platform(), "total_seconds": round(time.perf_counter() - started, 1)},
    }
