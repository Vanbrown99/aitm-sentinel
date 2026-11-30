"""Metrics and measurements. Thresholds are tuned on the VALIDATION split only, never on test data."""
from __future__ import annotations

import time
from collections.abc import Callable, Sequence

import numpy as np
import psutil
from sklearn.metrics import average_precision_score, roc_auc_score

THRESHOLD_GRID = np.round(np.linspace(0.01, 1.0, 100), 2)


def confusion_metrics(y_true: np.ndarray, flagged: np.ndarray) -> dict:
    y_true, flagged = np.asarray(y_true).astype(bool), np.asarray(flagged).astype(bool)
    tp = int(np.sum(y_true & flagged))
    fp = int(np.sum(~y_true & flagged))
    tn = int(np.sum(~y_true & ~flagged))
    fn = int(np.sum(y_true & ~flagged))

    def ratio(a: int, b: int) -> float:
        return float(a / b) if b else 0.0

    precision, recall = ratio(tp, tp + fp), ratio(tp, tp + fn)
    return {
        "n": int(len(y_true)), "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "accuracy": ratio(tp + tn, len(y_true)),
        "precision": precision,
        "recall": recall,
        "f1_score": ratio(2 * precision * recall, precision + recall),
        "false_positive_rate": ratio(fp, fp + tn),
    }


def ranking_metrics(y_true: np.ndarray, scores: np.ndarray) -> dict:
    if len(set(np.asarray(y_true).tolist())) < 2:
        return {"roc_auc": None, "average_precision": None}
    return {"roc_auc": float(roc_auc_score(y_true, scores)),
            "average_precision": float(average_precision_score(y_true, scores))}


def tune_threshold(y_true: np.ndarray, scores: np.ndarray) -> float:
    """Threshold maximising F1; ties go to the HIGHER threshold (fewer false alarms)."""
    best_thr, best_f1 = 0.5, -1.0
    for thr in THRESHOLD_GRID:
        f1 = confusion_metrics(y_true, scores >= thr)["f1_score"]
        if f1 >= best_f1:
            best_thr, best_f1 = float(thr), f1
    return best_thr


def per_family_flag_rate(families: Sequence[str], y_true: np.ndarray, flagged: np.ndarray) -> dict:
    """Attack families: share flagged = recall. Benign families: share flagged = false-positive rate."""
    out: dict[str, dict] = {}
    families = np.asarray(families)
    for name in sorted(set(families.tolist())):
        mask = families == name
        out[name] = {
            "label": "attack" if bool(np.asarray(y_true)[mask][0]) else "benign",
            "n": int(mask.sum()),
            "flagged_rate": float(np.mean(np.asarray(flagged)[mask])),
        }
    return out


def measure(fn: Callable, items: Sequence) -> dict:
    """Wall time, CPU time and resident-memory change while calling fn on every item."""
    process = psutil.Process()
    rss_before, cpu_before = process.memory_info().rss, time.process_time()
    durations = []
    for item in items:
        start = time.perf_counter()
        fn(item)
        durations.append((time.perf_counter() - start) * 1000)
    cpu_ms = (time.process_time() - cpu_before) * 1000 / max(len(items), 1)
    return {
        "events": len(items),
        "mean_ms": float(np.mean(durations)),
        "p95_ms": float(np.percentile(durations, 95)),
        "cpu_ms_per_event": float(cpu_ms),
        "rss_delta_mb": float((process.memory_info().rss - rss_before) / 1e6),
    }
