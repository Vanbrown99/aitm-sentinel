"""Quick manual run of the whole ML pipeline (no database needed).

    python scripts/train_models_cli.py --seed 42 --samples-per-family 300
Writes a new model version under ml/models and prints the evaluation. It does NOT activate the version;
use POST /api/ml/train (which activates and records the metrics) or POST /api/ml/activate.
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from app.core.config import get_settings  # noqa: E402
from app.ml.pipeline import DETECTORS, run_training  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--samples-per-family", type=int, default=300)
    args = parser.parse_args()

    report = run_training(get_settings().ml_models_path, args.seed, args.samples_per_family)
    print(f"Version {report['version']}\n{report['disclaimer']}\n")
    print(json.dumps(report["dataset"]["splits"]))
    for split in ("validation", "test_seen", "test_unseen"):
        print(f"\n[{split}]")
        print(f"{'detector':20} {'thr':>5} {'acc':>6} {'prec':>6} {'rec':>6} {'f1':>6} {'fpr':>6} {'auc':>6}")
        for d in DETECTORS:
            m = report["metrics"][split][d]
            print(f"{d:20} {m['threshold']:5.2f} {m['accuracy']:6.3f} {m['precision']:6.3f} {m['recall']:6.3f} "
                  f"{m['f1_score']:6.3f} {m['false_positive_rate']:6.3f} {m['roc_auc']:6.3f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
