"""Re-render RESULTS.md and the figures from a saved experiment_results.json (no recomputation).

    python scripts/render_results.py [--folder docs/results]
"""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.ml.report import render_markdown, write_figures  # noqa: E402

parser = argparse.ArgumentParser()
parser.add_argument("--folder", default=str(ROOT / "docs" / "results"))
folder = Path(parser.parse_args().folder)
results = json.loads((folder / "experiment_results.json").read_text(encoding="utf-8"))
(folder / "RESULTS.md").write_text(render_markdown(results), encoding="utf-8")
print(f"Wrote {folder / 'RESULTS.md'} and", len(write_figures(results, folder / "figures")), "figures")
