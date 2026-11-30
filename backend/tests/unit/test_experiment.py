import numpy as np
import pytest

from app.core.config import get_settings
from app.detection import engine
from app.detection.config import DEFAULT_WEIGHTS, INDICATORS, DetectionConfig
from app.ml import calibration, experiment, pipeline, synthetic
from app.ml.report import render_markdown, write_figures


@pytest.fixture(scope="module")
def prepared():
    return pipeline.prepare(3, 50)


class TestScoreFromStrengths:
    def test_reproduces_the_engine_with_default_weights(self, prepared):
        computed = calibration.score_from_strengths(dict(DEFAULT_WEIGHTS), prepared.strengths_seen)
        assert np.array_equal(computed, prepared.rule_seen)

    def test_reproduces_the_engine_with_other_weights(self, prepared):
        weights = {"domain_similarity": 35, "redirect_chain": 5, "tls_anomaly": 10, "certificate": 20, "connection_behavior": 25, "origin_inconsistency": 5}
        config = DetectionConfig(weights=weights)
        for sample, strengths in list(zip(prepared.seen, prepared.strengths_seen))[:80]:
            expected = engine.analyze(sample.browsers, sample.networks, config, sample.baseline_ms).risk_score
            assert calibration.score_from_strengths(weights, strengths[None, :], config)[0] == expected


class TestCalibration:
    def test_result_is_a_valid_weight_vector_and_never_worse_than_default_on_training_data(self, prepared):
        idx = prepared.idx["train"]
        fit = calibration.calibrate_weights(prepared.strengths_seen[idx], prepared.y_seen[idx], seed=1, restarts=60)
        w = fit["weights"]
        assert set(w) == set(INDICATORS) and sum(w.values()) == 100 and min(w.values()) >= calibration.MIN_WEIGHT
        assert all(isinstance(v, int) for v in w.values())
        assert fit["train_auc"] >= fit["train_auc_default"]
        DetectionConfig(weights=w)  # accepted by the engine's own validation

    def test_deterministic_for_a_seed(self, prepared):
        idx = prepared.idx["train"]
        a = calibration.calibrate_weights(prepared.strengths_seen[idx], prepared.y_seen[idx], seed=5, restarts=40)
        b = calibration.calibrate_weights(prepared.strengths_seen[idx], prepared.y_seen[idx], seed=5, restarts=40)
        assert a == b

    def test_concentrates_weight_on_the_only_informative_indicator(self):
        rng = np.random.default_rng(0)
        y = rng.integers(0, 2, 600)
        strengths = rng.random((600, 6))                         # five pure-noise indicators
        strengths[:, 2] = 0.35 * y + 0.65 * rng.random(600)      # one weakly informative indicator (index 2): AUC well below 1
        fit = calibration.calibrate_weights(strengths, y, seed=0, restarts=80)
        w = fit["weights"]
        assert w[INDICATORS[2]] == max(w.values()) and w[INDICATORS[2]] >= 50
        assert fit["train_auc"] > fit["train_auc_default"] + 0.02

    @pytest.mark.parametrize("points", [0, 1, 2, 10, 33, 50, 96, 99, 150])
    def test_build_config_always_yields_a_valid_ordered_level_scheme(self, points):
        config = calibration.build_config(dict(DEFAULT_WEIGHTS), points)
        t = config.level_thresholds
        assert 0 < t["moderate"] < t["high"] < t["critical"] <= 100 and config.alert_min_level == "high"

    def test_rounding_keeps_the_total_and_minimum(self):
        for raw in (np.array([60.2, 9.9, 9.9, 9.9, 5.05, 5.05]), np.array([16.6] * 5 + [17.0])):
            w = calibration._round_to_total(raw, 100, 5)
            assert w.sum() == 100 and w.min() >= 5


class TestStatistics:
    def test_summarize_known_values(self):
        s = experiment.summarize([1, 2, 3])
        assert s["mean"] == 2 and s["std"] == pytest.approx(1.0)
        assert s["ci95"][0] == pytest.approx(2 - 4.302653 / np.sqrt(3), abs=1e-4)
        assert experiment.summarize([5.0])["ci95"] is None and experiment.summarize([])["mean"] is None
        assert experiment.summarize([1, None, 3])["n"] == 2

    def test_paired_difference_and_significance_flag(self):
        clearly_better = experiment.paired([0.9, 0.91, 0.92, 0.93], [0.5, 0.52, 0.49, 0.51])
        assert clearly_better["excludes_zero"] and clearly_better["mean"] > 0.3
        noisy = experiment.paired([0.5, 0.6, 0.4, 0.55], [0.55, 0.45, 0.5, 0.5])
        assert not noisy["excludes_zero"]


@pytest.fixture(scope="module")
def tiny():
    return experiment.run_experiment([1, 2], 50, progress=None, latency_rounds=1)


class TestExperiment:
    def test_run_seed_is_deterministic(self):
        a, _ = experiment.run_seed(4, 50, measure=False)
        b, _ = experiment.run_seed(4, 50, measure=False)
        a.pop("seconds"), b.pop("seconds")
        assert a == b

    def test_thresholds_come_from_validation_and_the_default_stays_fixed(self, tiny):
        for run in tiny["runs"]:
            assert run["thresholds"]["rule_default"] == 0.5
            assert all(0 < t <= 1 for t in run["thresholds"].values())

    def test_all_detectors_splits_and_metrics_are_present_and_valid(self, tiny):
        agg = tiny["aggregate"]
        for split in ("test_seen", "test_unseen"):
            assert set(agg["metrics"][split]) == set(experiment.DETECTORS)
            for detector in experiment.DETECTORS:
                for metric in experiment.METRICS:
                    s = agg["metrics"][split][detector][metric]
                    assert s["n"] == 2 and s["ci95"] is not None and 0 <= s["mean"] <= 1

    def test_unseen_split_only_contains_held_out_families(self, tiny):
        families = set(tiny["aggregate"]["per_family"]["test_unseen"]["random_forest"])
        assert families == set(synthetic.HELD_OUT_FAMILIES)
        assert not families & set(synthetic.TRAIN_FAMILIES)

    def test_paired_comparisons_cover_the_declared_pairs(self, tiny):
        pairs = {(p["a"], p["b"]) for p in tiny["aggregate"]["paired"]["test_unseen"]}
        assert pairs == set(experiment.PAIRS)

    def test_final_calibration_is_a_loadable_detection_config(self, tiny):
        final = tiny["final_calibration"]
        config = DetectionConfig.from_dict(final["config"])
        assert config.weights == final["weights"] and sum(final["weights"].values()) == 100
        assert final["pooled_rows"] == 2 * tiny["sizes"]["train"]

    def test_performance_and_pipeline_latency_are_measured(self, tiny):
        assert {"rule_based", "random_forest", "isolation_forest", "combined"} <= set(tiny["aggregate"]["performance"])
        p = tiny["pipeline_latency"]
        assert p["events"] > 0 and p["mean_ms_per_event"] > 0 and p["stored_events"] == p["events"]

    def test_latency_measurement_restores_settings_and_uses_no_model(self):
        before = get_settings().ml_models_dir
        experiment.measure_pipeline_latency(rounds=1)
        assert get_settings().ml_models_dir == before


class TestReport:
    def test_markdown_states_the_limits_and_contains_every_detector(self, tiny):
        text = render_markdown(tiny)
        assert "SYNTHETIC" in text and "NEVER seen in training" in text and "Held-out families" not in text.replace("**Held-out families**", "")
        for label in experiment.LABELS.values():
            assert label in text
        assert "95%" in text and "Reproduce" in text and "calibrated_detection_config.json" in text
        assert "outperform" not in text.lower() and "proves" not in text.lower()  # no conclusions invented by the generator

    def test_figures_are_written(self, tiny, tmp_path):
        paths = write_figures(tiny, tmp_path / "figures")
        assert {p.name for p in paths} >= {"f1_comparison.png", "fpr_comparison.png", "per_family_unseen.png", "weights.png", "latency.png"}
        assert all(p.stat().st_size > 5000 and p.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n" for p in paths)
