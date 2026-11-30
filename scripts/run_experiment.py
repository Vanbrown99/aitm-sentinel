"""Run the full, reproducible detector comparison on SYNTHETIC data and write tables, figures and raw results.

    python scripts/run_experiment.py --seeds 10 --samples-per-family 300
Outputs (default folder docs/results): experiment_results.json, RESULTS.md, calibrated_detection_config.json, figures/*.png
Takes roughly 40-60 seconds per seed.
"""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.ml.experiment import run_experiment  # noqa: E402
from app.ml.report import render_markdown, write_figures  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seeds", type=int, default=10, help="number of repetitions (seeds 1..N)")
    parser.add_argument("--samples-per-family", type=int, default=300)
    parser.add_argument("--out", default=str(ROOT / "docs" / "results"))
    args = parser.parse_args()
    if args.seeds < 2:
        parser.error("use at least 2 seeds so that confidence intervals exist")

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    results = run_experiment(list(range(1, args.seeds + 1)), args.samples_per_family)
    (out / "experiment_results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    (out / "RESULTS.md").write_text(render_markdown(results), encoding="utf-8")
    (out / "calibrated_detection_config.json").write_text(json.dumps(results["final_calibration"]["config"], indent=2), encoding="utf-8")
    figures = write_figures(results, out / "figures")
    print(f"\nWrote {out / 'RESULTS.md'}, experiment_results.json, calibrated_detection_config.json and {len(figures)} figures.")
    print(f"Total time: {results['environment']['total_seconds']} s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
