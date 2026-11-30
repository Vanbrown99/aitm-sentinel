import json
import shutil

import numpy as np
import pytest

from app.core.config import get_settings
from app.ml import evaluation as ev
from app.ml import predictor, registry, synthetic
from app.ml.features import FEATURE_NAMES, MISSING, to_vector


class TestSyntheticData:
    def test_generation_is_deterministic_per_seed(self):
        a = synthetic.generate(1, 5, synthetic.TRAIN_FAMILIES)
        b = synthetic.generate(1, 5, synthetic.TRAIN_FAMILIES)
        c = synthetic.generate(2, 5, synthetic.TRAIN_FAMILIES)
        key = lambda s: [x.browsers[0].page_origin for x in s]  # noqa: E731
        assert key(a) == key(b) and key(a) != key(c)

    def test_labels_follow_the_scenario_family(self):
        for samples in (synthetic.generate(3, 5, synthetic.TRAIN_FAMILIES), synthetic.generate(3, 5, synthetic.HELD_OUT_FAMILIES)):
            for s in samples:
                assert s.label == (1 if s.family.startswith("attack_") else 0)

    def test_held_out_families_are_disjoint_from_training_families(self):
        assert not set(synthetic.TRAIN_FAMILIES) & set(synthetic.HELD_OUT_FAMILIES)
        held = set(synthetic.HELD_OUT_FAMILIES)
        assert any(f.startswith("attack_") for f in held) and any(f.startswith("benign_") for f in held)

    def test_benign_families_include_suspicious_looking_cases(self):
        assert {"benign_vpn_latency", "benign_corporate_gateway", "benign_cdn_short_ttl",
                "benign_legacy_internal"} <= set(synthetic.TRAIN_FAMILIES) | set(synthetic.HELD_OUT_FAMILIES)

    def test_modality_dropout_never_leaves_a_sample_empty_and_is_label_blind(self):
        samples = synthetic.generate(4, 300, synthetic.TRAIN_FAMILIES)
        synthetic.apply_modality_dropout(samples, 4)
        assert all(s.browsers or s.networks for s in samples)
        for label in (0, 1):
            group = [s for s in samples if s.label == label]
            share = sum(1 for s in group if not s.networks) / len(group)
            assert 0.2 < share < 0.4


class TestFeatures:
    def test_vector_has_fixed_length_and_marks_missing_values(self):
        vector = to_vector({"redirect_hops": 3.0}, has_browser=True, has_network=False)
        assert len(vector) == len(FEATURE_NAMES)
        assert vector[FEATURE_NAMES.index("redirect_hops")] == 3.0
        assert vector[FEATURE_NAMES.index("cert_age_days")] == MISSING
        assert vector[FEATURE_NAMES.index("has_browser")] == 1.0 and vector[FEATURE_NAMES.index("has_network")] == 0.0

    def test_rule_strength_outputs_are_not_model_inputs(self):
        assert not [n for n in FEATURE_NAMES if n.endswith("_strength")]


class TestEvaluation:
    def test_confusion_metrics(self):
        m = ev.confusion_metrics(np.array([1, 1, 1, 0, 0, 0, 0, 0]), np.array([1, 1, 0, 1, 0, 0, 0, 0]))
        assert (m["tp"], m["fn"], m["fp"], m["tn"]) == (2, 1, 1, 4)
        assert m["accuracy"] == pytest.approx(6 / 8) and m["precision"] == pytest.approx(2 / 3)
        assert m["recall"] == pytest.approx(2 / 3) and m["false_positive_rate"] == pytest.approx(1 / 5)

    def test_metrics_do_not_divide_by_zero(self):
        m = ev.confusion_metrics(np.array([0, 0]), np.array([0, 0]))
        assert m["precision"] == m["recall"] == m["f1_score"] == 0.0

    def test_tuned_threshold_separates_clean_scores_and_prefers_higher_on_ties(self):
        y = np.array([0, 0, 0, 1, 1, 1])
        scores = np.array([0.1, 0.2, 0.3, 0.7, 0.8, 0.9])
        thr = ev.tune_threshold(y, scores)
        assert 0.3 < thr <= 0.7
        assert ev.confusion_metrics(y, scores >= thr)["f1_score"] == 1.0
        assert thr == 0.7

    def test_per_family_rates(self):
        out = ev.per_family_flag_rate(["a", "a", "b", "b"], np.array([1, 1, 0, 0]), np.array([1, 0, 0, 0]))
        assert out["a"] == {"label": "attack", "n": 2, "flagged_rate": 0.5}
        assert out["b"]["label"] == "benign" and out["b"]["flagged_rate"] == 0.0


class TestTrainingPipeline:
    def test_report_is_labelled_synthetic_and_has_every_detector_and_split(self, trained_models_source):
        _, report = trained_models_source
        assert report["is_synthetic"] is True and "SYNTHETIC" in report["disclaimer"]
        for split in ("validation", "test_seen", "test_unseen"):
            assert set(report["metrics"][split]) == {"rule_based_default", "rule_based_tuned", "random_forest",
                                                     "isolation_forest", "combined"}
            for m in report["metrics"][split].values():
                assert all(0 <= m[k] <= 1 for k in ("accuracy", "precision", "recall", "f1_score", "false_positive_rate"))
        assert {"mean_ms", "p95_ms", "cpu_ms_per_event", "rss_delta_mb"} <= set(report["performance"]["random_forest"])

    def test_unseen_test_set_only_contains_held_out_families(self, trained_models_source):
        _, report = trained_models_source
        assert set(report["per_family"]["test_unseen"]["random_forest"]) == set(synthetic.HELD_OUT_FAMILIES)
        assert set(report["per_family"]["test_seen"]["random_forest"]) == set(synthetic.TRAIN_FAMILIES)

    def test_thresholds_come_from_validation_and_rule_default_is_fixed(self, trained_models_source):
        _, report = trained_models_source
        assert report["thresholds"]["rule_based_default"] == 0.5
        assert all(0 < t <= 1 for t in report["thresholds"].values())

    def test_saved_files_and_metadata(self, trained_models_source):
        root, report = trained_models_source
        folder = root / report["version"]
        assert {p.name for p in folder.iterdir()} >= {"random_forest.joblib", "isolation_forest.joblib",
                                                      "metadata.json", "evaluation.json", "dataset.csv"}
        meta = json.loads((folder / "metadata.json").read_text())
        assert meta["isolation_forest_trained_on"] == "benign_train_only" and meta["is_synthetic"] is True
        assert meta["feature_names"] == list(FEATURE_NAMES) and set(meta["sha256"]) == {"random_forest", "isolation_forest"}

    def test_dataset_csv_is_flagged_synthetic_and_splits_are_disjoint_families(self, trained_models_source):
        import pandas as pd

        root, report = trained_models_source
        frame = pd.read_csv(root / report["version"] / "dataset.csv")
        assert frame["is_synthetic"].all()
        assert set(frame[frame["split"] == "test_unseen"]["family"]) == set(synthetic.HELD_OUT_FAMILIES)
        assert not set(frame[frame["split"] != "test_unseen"]["family"]) & set(synthetic.HELD_OUT_FAMILIES)
        assert report["dataset"]["splits"]["train"] + report["dataset"]["splits"]["validation"] \
            + report["dataset"]["splits"]["test_seen"] == len(frame[frame["split"] != "test_unseen"])


class TestRegistryAndPredictor:
    def test_no_active_model_means_no_predictor(self):
        assert predictor.get_predictor() is None

    def test_active_model_predicts_in_range(self, active_model):
        p = predictor.get_predictor()
        assert p is not None and p.version == active_model["version"]
        out = p.predict({"redirect_hops": 5.0, "domain_has_auth_word": 1.0}, True, False, rule_score=40)
        assert 0 <= out["rf_probability"] <= 1 and 0 <= out["anomaly_score"] <= 1 and 0 <= out["combined_score"] <= 1
        assert out["trained_on"] == "synthetic_data" and "SYNTHETIC" in out["note"]

    def test_tampered_model_file_is_rejected(self, active_model):
        folder = get_settings().ml_models_path / active_model["version"]
        with (folder / "random_forest.joblib").open("ab") as handle:
            handle.write(b"tamper")
        with pytest.raises(registry.ModelError):
            registry.load_version(get_settings().ml_models_path, active_model["version"])
        assert predictor.get_predictor() is None  # failure is contained, not raised

    @pytest.mark.parametrize("bad", ["../etc", "v1", "v20250101T000000Z-s1/../x", ""])
    def test_invalid_version_names_rejected(self, bad):
        with pytest.raises(registry.ModelError):
            registry.read_metadata(get_settings().ml_models_path, bad)

    def test_rolling_back_to_another_version(self, active_model, trained_models_source):
        source, report = trained_models_source
        models_dir = get_settings().ml_models_path
        older = "v20200101T000000Z-s7"
        shutil.copytree(source / report["version"], models_dir / older)
        registry.set_active(models_dir, older)
        assert registry.read_active(models_dir) == older
        assert {v["version"] for v in registry.list_versions(models_dir)} == {older, report["version"]}
        assert sum(v["active"] for v in registry.list_versions(models_dir)) == 1
