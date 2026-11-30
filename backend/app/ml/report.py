"""Turns experiment results into Markdown tables and PNG figures. Contains method text and numbers from the run only;
it never states a conclusion on its own (interpretation belongs in the thesis, written by a human who has read the numbers)."""
from __future__ import annotations

from pathlib import Path

from app.detection.config import INDICATORS
from app.ml.experiment import DETECTORS, LABELS, PAIRS

SPLIT_TITLES = {"test_seen": "Test set, scenario families SEEN in training", "test_unseen": "Test set, scenario families NEVER seen in training"}
FAMILY_SHORT = {
    "attack_unusual_tls": "attack: unusual TLS", "attack_latency_anomaly": "attack: latency anomaly",
    "benign_cdn_short_ttl": "benign: CDN short TTL", "benign_legacy_internal": "benign: legacy internal",
}
INDICATOR_NAMES = {
    "domain_similarity": "Domain similarity", "redirect_chain": "Redirect chain", "tls_anomaly": "TLS metadata",
    "certificate": "Certificate", "connection_behavior": "Connection behaviour", "origin_inconsistency": "Browser origin",
}


def _pm(s: dict, digits: int = 3) -> str:
    """mean ± half-width of the 95% interval"""
    if s["mean"] is None:
        return "–"
    if not s["ci95"]:
        return f"{s['mean']:.{digits}f}"
    return f"{s['mean']:.{digits}f} ± {(s['ci95'][1] - s['ci95'][0]) / 2:.{digits}f}"


def _table(header: list[str], rows: list[list[str]]) -> str:
    lines = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    lines += ["| " + " | ".join(r) + " |" for r in rows]
    return "\n".join(lines)


def render_markdown(results: dict) -> str:
    agg, proto = results["aggregate"], results["protocol"]
    n = len(proto["seeds"])
    out = [
        "# Experimental results (SYNTHETIC data)", "",
        f"> **{results['disclaimer']}**", "",
        "## Protocol", "",
        f"- Repetitions: **{n}** seeds ({', '.join(map(str, proto['seeds']))}); {proto['samples_per_family']} samples per scenario family.",
        f"- Training families: {', '.join(proto['train_families'])}.",
        f"- **Held-out families** (test only, never used for training, calibration or tuning): {', '.join(proto['held_out_families'])}.",
        f"- Sizes per seed: {results['sizes']}.",
        f"- Thresholds: {proto['threshold_rule']}. Rule weights: {proto['calibration']}.",
        f"- Combined score = {proto['combined_weights']['rule']}·rule + {proto['combined_weights']['random_forest']}·RF + {proto['combined_weights']['isolation_forest']}·IF (weights fixed in advance, not tuned).",
        "- Cells show **mean ± half-width of the two-sided 95% t-interval across seeds**. The seeds change the generated data, the split and model initialisation, "
        "but not the scenario definitions, so the intervals describe sampling variability inside this synthetic world only.", "",
    ]
    for split in ("test_unseen", "test_seen"):
        out += [f"## {SPLIT_TITLES[split]}", ""]
        rows = [[LABELS[d]] + [_pm(agg["metrics"][split][d][m]) for m in ("accuracy", "precision", "recall", "f1_score", "false_positive_rate", "roc_auc")] for d in DETECTORS]
        out += [_table(["Detector", "Accuracy", "Precision", "Recall", "F1", "False-positive rate", "ROC AUC"], rows), ""]
    out += ["## Paired differences between detectors (same seeds)", "",
            "Difference = first minus second, mean ± 95% half-width. **Yes** means the interval excludes zero.", ""]
    for split in ("test_unseen", "test_seen"):
        out += [f"### {SPLIT_TITLES[split]}", ""]
        rows = []
        for p in agg["paired"][split]:
            rows.append([f"{LABELS[p['a']]} − {LABELS[p['b']]}"] + [f"{_pm(p[m])} ({'Yes' if p[m]['excludes_zero'] else 'no'})" for m in ("f1_score", "recall", "false_positive_rate")])
        out += [_table(["Comparison", "ΔF1", "ΔRecall", "ΔFPR"], rows), ""]

    fam = agg["per_family"]["test_unseen"]
    families = list(next(iter(fam.values())))
    out += ["## Per-family flag rate on the unseen families", "",
            "For attack-like families this is the recall; for benign families it is the false-positive rate.", ""]
    out += [_table(["Detector"] + [f"{FAMILY_SHORT.get(f, f)}" for f in families],
                   [[LABELS[d]] + [_pm(fam[d][f], 2) for f in families] for d in DETECTORS]), ""]

    c = agg["calibration"]
    fin = results["final_calibration"]
    out += ["## Rule-weight calibration", "",
            f"Per-seed fits on the training split (mean ± std over {n} seeds) next to the shipped defaults, and one final fit on the pooled training data.", "",
            _table(["Indicator", "Default", "Calibrated per seed (mean ± std)", "Final pooled fit"],
                   [[INDICATOR_NAMES[i], str(c["default_weights"][i]), (f"{c['weights'][i]['mean']:.1f} ± {c['weights'][i]['std']:.1f}" if c["weights"][i]["std"] is not None else f"{c['weights'][i]['mean']:.1f}"), str(fin["weights"][i])] for i in INDICATORS]), "",
            f"- Training ROC-AUC: default weights {_pm(c['train_auc_default'])} → calibrated {_pm(c['train_auc'])}.",
            f"- Tuned alert threshold (points, mean ± 95%): {_pm(c['alert_points'], 1)}; final pooled: {fin['alert_points']:.0f}.",
            "- The final configuration is exported as `calibrated_detection_config.json` (optional; enable with `DETECTION_CONFIG_PATH`). "
            "It encodes the assumptions of the synthetic generator and is **not** a claim about real-world attacks.", ""]
    if fin["alert_points"] < 25:
        out += [f"> **Caution.** The tuned alert threshold ({fin['alert_points']:.0f} points) is below the default scheme's 'moderate' boundary (25). "
                "This happens because the synthetic benign scenarios leave most indicators at zero, so almost any non-zero evidence separates the classes here. "
                "Real traffic is noisier. **Do not deploy this configuration**: it would alert on far more benign activity than this experiment can show.", ""]

    perf = agg["performance"]
    if perf:
        names = {"rule_based": "Rule engine (incl. feature extraction)", "random_forest": "Random Forest inference", "isolation_forest": "Isolation Forest inference", "combined": "Combined (rule + RF + IF, full pass)"}
        out += ["## Cost per event", "", "Single thread, this machine, 100 held-out events per seed; mean ± 95% half-width over seeds. Indicative only.", "",
                _table(["Detector", "Mean ms", "p95 ms", "CPU ms/event", "RSS change MB"],
                       [[names.get(k, k)] + [_pm(v[m], 2) for m in ("mean_ms", "p95_ms", "cpu_ms_per_event", "rss_delta_mb")] for k, v in perf.items()]), ""]
    p = results["pipeline_latency"]
    out += ["## End-to-end pipeline latency", "",
            f"{p['events']} events through ingest → features → rules → alerting: **{p['mean_ms_per_event']:.2f} ms** mean, {p['p95_ms_per_event']:.2f} ms p95, "
            f"{p['cpu_ms_per_event']:.2f} ms CPU per event. {p['note']}", "",
            "## Reproduce", "", "```powershell",
            f"python scripts/run_experiment.py --seeds {n} --samples-per-family {proto['samples_per_family']}", "```", "",
            f"Environment: {results['environment']}", ""]
    return "\n".join(out)


def write_figures(results: dict, folder: Path) -> list[Path]:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import numpy as np

    folder.mkdir(parents=True, exist_ok=True)
    agg = results["aggregate"]
    colors = ["#8b949e", "#58a6ff", "#1f6feb", "#3fb950", "#d29922", "#a371f7", "#f0883e"]
    short = {"rule_default": "Rule\n(default)", "rule_default_tuned": "Rule\n(tuned thr.)", "rule_calibrated": "Rule\n(calibrated)", "random_forest": "Random\nForest",
             "isolation_forest": "Isolation\nForest", "combined": "Combined", "combined_calibrated": "Combined\n(calibrated)"}
    written = []

    def err(split, metric):
        s = [agg["metrics"][split][d][metric] for d in DETECTORS]
        mean = np.array([x["mean"] for x in s])
        half = np.array([(x["ci95"][1] - x["ci95"][0]) / 2 if x["ci95"] else 0 for x in s])
        return mean, half

    for metric, title, name in (("f1_score", "F1-score", "f1_comparison.png"), ("false_positive_rate", "False-positive rate", "fpr_comparison.png")):
        fig, ax = plt.subplots(figsize=(10, 4.6))
        x = np.arange(len(DETECTORS))
        for k, (split, label, hatch) in enumerate((("test_seen", "seen families", ""), ("test_unseen", "UNSEEN families", "//"))):
            mean, half = err(split, metric)
            ax.bar(x + (k - 0.5) * 0.38, mean, 0.38, yerr=half, capsize=3, label=label, hatch=hatch, color=colors, edgecolor="black", linewidth=0.6, alpha=0.9 if k else 0.55)
        ax.set_xticks(x, [short[d] for d in DETECTORS], fontsize=8)
        ax.set_ylim(0, 1.05)
        ax.set_ylabel(title)
        ax.set_title(f"{title} (mean ± 95% CI over {len(results['protocol']['seeds'])} seeds; SYNTHETIC data)", fontsize=10)
        ax.legend(handles=[plt.Rectangle((0, 0), 1, 1, fc="white", ec="black", alpha=0.55, label="seen families"),
                           plt.Rectangle((0, 0), 1, 1, fc="white", ec="black", hatch="//", label="UNSEEN families")], loc="best")
        fig.tight_layout()
        fig.savefig(folder / name, dpi=160)
        plt.close(fig)
        written.append(folder / name)

    fam = agg["per_family"]["test_unseen"]
    families = list(next(iter(fam.values())))
    grid = np.array([[fam[d][f]["mean"] for f in families] for d in DETECTORS])
    fig, ax = plt.subplots(figsize=(8.5, 4.6))
    image = ax.imshow(grid, vmin=0, vmax=1, cmap="viridis", aspect="auto")
    ax.set_xticks(range(len(families)), [FAMILY_SHORT.get(f, f).replace(": ", ":\n") for f in families], fontsize=8)
    ax.set_yticks(range(len(DETECTORS)), [short[d].replace("\n", " ") for d in DETECTORS], fontsize=8)
    for i in range(grid.shape[0]):
        for j in range(grid.shape[1]):
            ax.text(j, i, f"{grid[i, j]:.2f}", ha="center", va="center", color="white" if grid[i, j] < 0.6 else "black", fontsize=9)
    ax.set_title("Flag rate on UNSEEN families (attack = recall, benign = false-positive rate)", fontsize=10)
    fig.colorbar(image, ax=ax, fraction=0.04)
    fig.tight_layout()
    fig.savefig(folder / "per_family_unseen.png", dpi=160)
    plt.close(fig)
    written.append(folder / "per_family_unseen.png")

    c = agg["calibration"]
    fig, ax = plt.subplots(figsize=(8.5, 4.2))
    x = np.arange(len(INDICATORS))
    ax.bar(x - 0.28, [c["default_weights"][i] for i in INDICATORS], 0.27, label="default (shipped)", color="#8b949e")
    ax.bar(x, [c["weights"][i]["mean"] for i in INDICATORS], 0.27, yerr=[c["weights"][i]["std"] or 0 for i in INDICATORS], capsize=3, label="calibrated per seed (mean ± std)", color="#1f6feb")
    ax.bar(x + 0.28, [results["final_calibration"]["weights"][i] for i in INDICATORS], 0.27, label="final pooled fit", color="#3fb950")
    ax.set_xticks(x, [INDICATOR_NAMES[i].replace(" ", "\n") for i in INDICATORS], fontsize=8)
    ax.set_ylabel("weight (points out of 100)")
    ax.set_title("Rule-engine weights: defaults vs calibration on SYNTHETIC training data", fontsize=10)
    ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(folder / "weights.png", dpi=160)
    plt.close(fig)
    written.append(folder / "weights.png")

    perf = agg["performance"]
    if perf:
        keys = list(perf)
        fig, ax = plt.subplots(figsize=(7, 3.8))
        ax.barh(keys, [perf[k]["mean_ms"]["mean"] for k in keys], xerr=[((perf[k]["mean_ms"]["ci95"][1] - perf[k]["mean_ms"]["ci95"][0]) / 2) if perf[k]["mean_ms"]["ci95"] else 0 for k in keys], color="#58a6ff", capsize=3)
        ax.set_xlabel("milliseconds per event (mean ± 95% CI)")
        ax.set_title("Detection latency (single thread)", fontsize=10)
        fig.tight_layout()
        fig.savefig(folder / "latency.png", dpi=160)
        plt.close(fig)
        written.append(folder / "latency.png")
    return written
