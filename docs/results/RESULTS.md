# Experimental results (SYNTHETIC data)

> **All data is SYNTHETIC. Labels come from the scenario family that generated each sample. Results show how the detectors behave on these artificial scenarios and must NOT be read as real-world effectiveness.**

## Protocol

- Repetitions: **10** seeds (1, 2, 3, 4, 5, 6, 7, 8, 9, 10); 300 samples per scenario family.
- Training families: benign_official, benign_generic, benign_sso, benign_corporate_gateway, benign_vpn_latency, attack_lookalike_domain, attack_redirect_abuse, attack_reverse_proxy, attack_combined.
- **Held-out families** (test only, never used for training, calibration or tuning): benign_cdn_short_ttl, benign_legacy_internal, attack_unusual_tls, attack_latency_anomaly.
- Sizes per seed: {'train': 1620, 'validation': 540, 'test_seen': 540, 'test_unseen': 1200}.
- Thresholds: maximum F1 on the validation split; ties go to the higher threshold. Rule weights: weights fitted on the training split (max ROC-AUC); minimum 5 points per indicator.
- Combined score = 0.4·rule + 0.4·RF + 0.2·IF (weights fixed in advance, not tuned).
- Cells show **mean ± half-width of the two-sided 95% t-interval across seeds**. The seeds change the generated data, the split and model initialisation, but not the scenario definitions, so the intervals describe sampling variability inside this synthetic world only.

## Test set, scenario families NEVER seen in training

| Detector | Accuracy | Precision | Recall | F1 | False-positive rate | ROC AUC |
|---|---|---|---|---|---|---|
| Rule-based (default weights, threshold 50) | 0.512 ± 0.003 | 0.954 ± 0.051 | 0.025 ± 0.005 | 0.048 ± 0.009 | 0.001 ± 0.001 | 0.713 ± 0.011 |
| Rule-based (default weights, tuned threshold) | 0.654 ± 0.010 | 0.646 ± 0.008 | 0.685 ± 0.019 | 0.665 ± 0.013 | 0.376 ± 0.010 | 0.713 ± 0.011 |
| Rule-based (calibrated weights, tuned threshold) | 0.631 ± 0.015 | 0.624 ± 0.016 | 0.662 ± 0.021 | 0.642 ± 0.013 | 0.401 ± 0.033 | 0.689 ± 0.015 |
| Random Forest | 0.876 ± 0.007 | 1.000 ± 0.000 | 0.753 ± 0.013 | 0.859 ± 0.008 | 0.000 ± 0.000 | 0.986 ± 0.004 |
| Isolation Forest | 0.854 ± 0.013 | 0.911 ± 0.009 | 0.786 ± 0.027 | 0.843 ± 0.016 | 0.077 ± 0.009 | 0.941 ± 0.013 |
| Combined (default rule + RF + IF) | 0.888 ± 0.004 | 1.000 ± 0.001 | 0.777 ± 0.009 | 0.874 ± 0.006 | 0.000 ± 0.001 | 0.986 ± 0.003 |
| Combined (calibrated rule + RF + IF) | 0.883 ± 0.005 | 0.994 ± 0.004 | 0.771 ± 0.011 | 0.868 ± 0.006 | 0.005 ± 0.004 | 0.984 ± 0.003 |

## Test set, scenario families SEEN in training

| Detector | Accuracy | Precision | Recall | F1 | False-positive rate | ROC AUC |
|---|---|---|---|---|---|---|
| Rule-based (default weights, threshold 50) | 0.617 ± 0.006 | 1.000 ± 0.000 | 0.137 ± 0.013 | 0.241 ± 0.020 | 0.000 ± 0.000 | 0.983 ± 0.003 |
| Rule-based (default weights, tuned threshold) | 0.973 ± 0.004 | 0.997 ± 0.003 | 0.942 ± 0.007 | 0.969 ± 0.004 | 0.002 ± 0.002 | 0.983 ± 0.003 |
| Rule-based (calibrated weights, tuned threshold) | 0.979 ± 0.005 | 0.994 ± 0.005 | 0.958 ± 0.008 | 0.976 ± 0.006 | 0.005 ± 0.004 | 0.989 ± 0.003 |
| Random Forest | 0.999 ± 0.001 | 1.000 ± 0.000 | 0.997 ± 0.003 | 0.998 ± 0.001 | 0.000 ± 0.000 | 1.000 ± 0.000 |
| Isolation Forest | 0.866 ± 0.012 | 0.807 ± 0.019 | 0.918 ± 0.020 | 0.859 ± 0.012 | 0.176 ± 0.023 | 0.932 ± 0.007 |
| Combined (default rule + RF + IF) | 0.999 ± 0.001 | 1.000 ± 0.000 | 0.998 ± 0.003 | 0.999 ± 0.001 | 0.000 ± 0.000 | 1.000 ± 0.000 |
| Combined (calibrated rule + RF + IF) | 0.999 ± 0.001 | 1.000 ± 0.000 | 0.999 ± 0.002 | 0.999 ± 0.001 | 0.000 ± 0.000 | 1.000 ± 0.000 |

## Paired differences between detectors (same seeds)

Difference = first minus second, mean ± 95% half-width. **Yes** means the interval excludes zero.

### Test set, scenario families NEVER seen in training

| Comparison | ΔF1 | ΔRecall | ΔFPR |
|---|---|---|---|
| Rule-based (calibrated weights, tuned threshold) − Rule-based (default weights, tuned threshold) | -0.023 ± 0.016 (Yes) | -0.023 ± 0.029 (no) | 0.025 ± 0.029 (no) |
| Random Forest − Rule-based (calibrated weights, tuned threshold) | 0.217 ± 0.016 (Yes) | 0.090 ± 0.028 (Yes) | -0.401 ± 0.033 (Yes) |
| Combined (default rule + RF + IF) − Rule-based (calibrated weights, tuned threshold) | 0.232 ± 0.015 (Yes) | 0.114 ± 0.025 (Yes) | -0.401 ± 0.033 (Yes) |
| Combined (calibrated rule + RF + IF) − Combined (default rule + RF + IF) | -0.006 ± 0.004 (Yes) | -0.006 ± 0.006 (Yes) | 0.004 ± 0.003 (Yes) |
| Combined (default rule + RF + IF) − Random Forest | 0.015 ± 0.007 (Yes) | 0.024 ± 0.011 (Yes) | 0.000 ± 0.001 (no) |
| Isolation Forest − Random Forest | -0.016 ± 0.018 (no) | 0.033 ± 0.032 (Yes) | 0.077 ± 0.009 (Yes) |

### Test set, scenario families SEEN in training

| Comparison | ΔF1 | ΔRecall | ΔFPR |
|---|---|---|---|
| Rule-based (calibrated weights, tuned threshold) − Rule-based (default weights, tuned threshold) | 0.007 ± 0.004 (Yes) | 0.016 ± 0.006 (Yes) | 0.002 ± 0.004 (no) |
| Random Forest − Rule-based (calibrated weights, tuned threshold) | 0.023 ± 0.006 (Yes) | 0.038 ± 0.010 (Yes) | -0.005 ± 0.004 (Yes) |
| Combined (default rule + RF + IF) − Rule-based (calibrated weights, tuned threshold) | 0.023 ± 0.006 (Yes) | 0.040 ± 0.010 (Yes) | -0.005 ± 0.004 (Yes) |
| Combined (calibrated rule + RF + IF) − Combined (default rule + RF + IF) | 0.000 ± 0.001 (no) | 0.001 ± 0.002 (no) | 0.000 ± 0.000 (no) |
| Combined (default rule + RF + IF) − Random Forest | 0.001 ± 0.001 (no) | 0.001 ± 0.002 (no) | 0.000 ± 0.000 (no) |
| Isolation Forest − Random Forest | -0.140 ± 0.012 (Yes) | -0.079 ± 0.021 (Yes) | 0.176 ± 0.023 (Yes) |

## Per-family flag rate on the unseen families

For attack-like families this is the recall; for benign families it is the false-positive rate.

| Detector | attack: latency anomaly | attack: unusual TLS | benign: CDN short TTL | benign: legacy internal |
|---|---|---|---|---|
| Rule-based (default weights, threshold 50) | 0.00 ± 0.00 | 0.05 ± 0.01 | 0.00 ± 0.00 | 0.00 ± 0.00 |
| Rule-based (default weights, tuned threshold) | 0.56 ± 0.03 | 0.81 ± 0.03 | 0.14 ± 0.02 | 0.61 ± 0.02 |
| Rule-based (calibrated weights, tuned threshold) | 0.50 ± 0.04 | 0.83 ± 0.02 | 0.16 ± 0.06 | 0.64 ± 0.04 |
| Random Forest | 1.00 ± 0.00 | 0.51 ± 0.03 | 0.00 ± 0.00 | 0.00 ± 0.00 |
| Isolation Forest | 0.97 ± 0.03 | 0.60 ± 0.04 | 0.01 ± 0.01 | 0.15 ± 0.01 |
| Combined (default rule + RF + IF) | 1.00 ± 0.00 | 0.55 ± 0.02 | 0.00 ± 0.00 | 0.00 ± 0.00 |
| Combined (calibrated rule + RF + IF) | 1.00 ± 0.00 | 0.54 ± 0.02 | 0.00 ± 0.00 | 0.01 ± 0.01 |

## Rule-weight calibration

Per-seed fits on the training split (mean ± std over 10 seeds) next to the shipped defaults, and one final fit on the pooled training data.

| Indicator | Default | Calibrated per seed (mean ± std) | Final pooled fit |
|---|---|---|---|
| Domain similarity | 20 | 52.1 ± 4.9 | 50 |
| Redirect chain | 20 | 9.6 ± 3.1 | 11 |
| TLS metadata | 15 | 10.7 ± 6.4 | 7 |
| Certificate | 15 | 12.1 ± 1.7 | 11 |
| Connection behaviour | 15 | 5.4 ± 0.7 | 6 |
| Browser origin | 15 | 10.1 ± 4.7 | 15 |

- Training ROC-AUC: default weights 0.979 ± 0.002 → calibrated 0.986 ± 0.001.
- Tuned alert threshold (points, mean ± 95%): 8.1 ± 0.9; final pooled: 8.
- The final configuration is exported as `calibrated_detection_config.json` (optional; enable with `DETECTION_CONFIG_PATH`). It encodes the assumptions of the synthetic generator and is **not** a claim about real-world attacks.

> **Caution.** The tuned alert threshold (8 points) is below the default scheme's 'moderate' boundary (25). This happens because the synthetic benign scenarios leave most indicators at zero, so almost any non-zero evidence separates the classes here. Real traffic is noisier. **Do not deploy this configuration**: it would alert on far more benign activity than this experiment can show.

## Cost per event

Single thread, this machine, 100 held-out events per seed; mean ± 95% half-width over seeds. Indicative only.

| Detector | Mean ms | p95 ms | CPU ms/event | RSS change MB |
|---|---|---|---|---|
| Rule engine (incl. feature extraction) | 7.08 ± 2.06 | 16.65 ± 5.47 | 6.50 ± 1.47 | 0.00 ± 0.00 |
| Random Forest inference | 23.35 ± 7.60 | 43.33 ± 22.42 | 21.44 ± 5.58 | 0.13 ± 0.12 |
| Isolation Forest inference | 23.51 ± 5.16 | 39.93 ± 13.80 | 22.05 ± 4.00 | 0.28 ± 0.16 |
| Combined (rule + RF + IF, full pass) | 56.97 ± 15.81 | 92.38 ± 44.31 | 52.00 ± 11.74 | 0.78 ± 0.11 |

## End-to-end pipeline latency

440 events through ingest → features → rules → alerting: **13.80 ms** mean, 28.18 ms p95, 11.65 ms CPU per event. In-process, in-memory SQLite, rule engine only, single thread. HTTP and disk I/O are not included.

## Reproduce

```powershell
python scripts/run_experiment.py --seeds 10 --samples-per-family 300
```

Environment: {'python': '3.14.3', 'scikit_learn': '1.9.1', 'numpy': '2.5.5', 'scipy': '1.18.1', 'platform': 'Windows-11-10.0.26300-SP0', 'total_seconds': 446.8}
