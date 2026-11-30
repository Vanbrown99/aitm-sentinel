# Chapter 5 – Experimental evaluation

> **All data in this chapter is SYNTHETIC.** Labels come from the scenario family that generated each sample. The results show how detectors behave on artificial scenarios designed by the author and must not be read as real-world effectiveness. The complete tables, figures and raw numbers are in [../results/RESULTS.md](../results/RESULTS.md) and `experiment_results.json`; the numbers below are copied from there.

## 5.1 Protocol

| Item | Value |
|---|---|
| Repetitions | 10 seeds (1–10); each seed changes the generated data, the split and model initialisation, not the scenario definitions |
| Samples | 300 per scenario family |
| Sizes per seed | train 1620, validation 540, test-seen 540, test-unseen 1200 |
| Training families | benign_official, benign_generic, benign_sso, benign_corporate_gateway, benign_vpn_latency, attack_lookalike_domain, attack_redirect_abuse, attack_reverse_proxy, attack_combined |
| Held-out families | benign_cdn_short_ttl, benign_legacy_internal, attack_unusual_tls, attack_latency_anomaly (never used for training, calibration or tuning) |
| Threshold selection | Maximum F1 on the validation split; ties go to the higher threshold |
| Rule weights (calibrated variant) | Fitted on the training split only (max ROC-AUC, integers, sum 100, minimum 5) |
| Combined score | 0.4 × rule + 0.4 × Random Forest + 0.2 × Isolation Forest; weights fixed in advance, not tuned |
| Statistics | Mean ± half-width of the two-sided 95 % t-interval across the 10 seeds; paired differences on identical seeds |

The intervals describe sampling variability *inside this synthetic world*. They do not describe uncertainty about real attacks.

## 5.2 Detectors

1. Rule-based, default weights, default threshold 50.
2. Rule-based, default weights, tuned threshold.
3. Rule-based, calibrated weights, tuned threshold.
4. Random Forest.
5. Isolation Forest.
6. Combined (default rule + RF + IF).
7. Combined (calibrated rule + RF + IF).

## 5.3 Results on families never seen in training

| Detector | F1 | Recall | False-positive rate | ROC AUC |
|---|---|---|---|---|
| Rule, default threshold 50 | 0.048 ± 0.009 | 0.025 ± 0.005 | 0.001 ± 0.001 | 0.713 ± 0.011 |
| Rule, default weights, tuned threshold | 0.665 ± 0.013 | 0.685 ± 0.019 | 0.376 ± 0.010 | 0.713 ± 0.011 |
| Rule, calibrated weights, tuned threshold | 0.642 ± 0.013 | 0.662 ± 0.021 | 0.401 ± 0.033 | 0.689 ± 0.015 |
| Random Forest | 0.859 ± 0.008 | 0.753 ± 0.013 | 0.000 ± 0.000 | 0.986 ± 0.004 |
| Isolation Forest | 0.843 ± 0.016 | 0.786 ± 0.027 | 0.077 ± 0.009 | 0.941 ± 0.013 |
| Combined (default rule) | 0.874 ± 0.006 | 0.777 ± 0.009 | 0.000 ± 0.001 | 0.986 ± 0.003 |
| Combined (calibrated rule) | 0.868 ± 0.006 | 0.771 ± 0.011 | 0.005 ± 0.004 | 0.984 ± 0.003 |

## 5.4 Results on seen families (same families as training, new samples)

| Detector | F1 | Recall | False-positive rate |
|---|---|---|---|
| Rule, default threshold 50 | 0.241 ± 0.020 | 0.137 ± 0.013 | 0.000 ± 0.000 |
| Rule, default weights, tuned threshold | 0.969 ± 0.004 | 0.942 ± 0.007 | 0.002 ± 0.002 |
| Rule, calibrated weights, tuned threshold | 0.976 ± 0.006 | 0.958 ± 0.008 | 0.005 ± 0.004 |
| Random Forest | 0.998 ± 0.001 | 0.997 ± 0.003 | 0.000 ± 0.000 |
| Isolation Forest | 0.859 ± 0.012 | 0.918 ± 0.020 | 0.176 ± 0.023 |
| Combined (default rule) | 0.999 ± 0.001 | 0.998 ± 0.003 | 0.000 ± 0.000 |

Near-perfect scores on seen families show that the synthetic scenarios are easy to separate once a model has seen them. They are **not** evidence of strong real-world performance.

## 5.5 Paired differences on unseen families

| Comparison | ΔF1 | Interval excludes 0? |
|---|---|---|
| Calibrated rules − default rules (tuned thresholds) | −0.023 ± 0.016 | Yes (calibration slightly worse) |
| Random Forest − calibrated rules | +0.217 ± 0.016 | Yes |
| Combined (default) − calibrated rules | +0.232 ± 0.015 | Yes |
| Combined (default) − Random Forest | +0.015 ± 0.007 | Yes |
| Isolation Forest − Random Forest | −0.016 ± 0.018 | No |

## 5.6 Per-family flag rates on unseen families

For attack families the value is recall; for benign families it is the false-positive rate.

| Detector | attack: latency anomaly | attack: unusual TLS | benign: CDN short TTL | benign: legacy internal |
|---|---|---|---|---|
| Rule, default weights, tuned threshold | 0.56 | 0.81 | 0.14 | 0.61 |
| Rule, calibrated weights, tuned threshold | 0.50 | 0.83 | 0.16 | 0.64 |
| Random Forest | 1.00 | 0.51 | 0.00 | 0.00 |
| Isolation Forest | 0.97 | 0.60 | 0.01 | 0.15 |
| Combined (default rule) | 1.00 | 0.55 | 0.00 | 0.00 |

## 5.7 Calibration outcome

| Indicator | Default | Calibrated, per seed (mean ± std) | Final pooled fit |
|---|---|---|---|
| Domain similarity | 20 | 52.1 ± 4.9 | 50 |
| Redirect chain | 20 | 9.6 ± 3.1 | 11 |
| TLS metadata | 15 | 10.7 ± 6.4 | 7 |
| Certificate | 15 | 12.1 ± 1.7 | 11 |
| Connection behaviour | 15 | 5.4 ± 0.7 | 6 |
| Browser origin | 15 | 10.1 ± 4.7 | 15 |

Training ROC-AUC rose from 0.979 ± 0.002 to 0.986 ± 0.001, but the tuned alert threshold fell to about 8 points. That is not deployable: it would raise alerts on very little evidence, and the synthetic benign scenarios leave most indicators at zero, which is what makes such a threshold look good here.

## 5.8 Cost (single thread, development machine, indicative only)

| Component | Mean ms per event | p95 ms |
|---|---|---|
| Rule engine (incl. feature extraction) | 7.08 ± 2.06 | 16.65 ± 5.47 |
| Random Forest inference | 23.35 ± 7.60 | 43.33 ± 22.42 |
| Isolation Forest inference | 23.51 ± 5.16 | 39.93 ± 13.80 |
| Combined full pass | 56.97 ± 15.81 | 92.38 ± 44.31 |

End-to-end (ingest → features → rules → alerting, in-process, in-memory SQLite, rules only, no HTTP): 13.80 ms mean, 28.18 ms p95 over 440 events.

## 5.9 Answers to the research questions

- **RQ1.** With the default threshold of 50, the rule score has almost no recall on unseen synthetic attacks (0.025) although its ranking quality is moderate (AUC 0.713). With a threshold tuned on validation data it reaches F1 0.665 on unseen families but at a false-positive rate of 0.376; legacy internal servers are flagged in about 61 % of cases. So a transparent score *ranks* suspicious scenarios reasonably but is a poor alert trigger without further work.
- **RQ2.** Within this synthetic world, yes: the Random Forest exceeds the calibrated rules by ΔF1 0.217 ± 0.016 with a false-positive rate near zero. The combined detector is slightly better again (+0.015 ± 0.007 over the Random Forest). All models still miss a large share of one unseen attack family (unusual TLS: recall 0.51–0.60).
- **RQ3.** No. Calibration improved the fit on training and seen families (ΔF1 +0.007 ± 0.004) but was slightly worse on unseen families (−0.023 ± 0.016), consistent with weights adapting to the generator's assumptions.

## 5.10 Threats to validity

| Threat | Effect |
|---|---|
| **Synthetic data designed by the author** | Detectors can exploit the generator's regularities; the "unseen" families are still drawn from the same designer's imagination. Dominant limitation |
| Label = generating family | No ambiguity or label noise, unlike real incidents |
| Class mix fixed by the generator | Real deployments are heavily imbalanced; precision would be far lower |
| Seeds vary data, not scenario definitions | Intervals understate real uncertainty |
| Single machine for timing | Cost numbers are indicative |
| No adaptive attacker | Attackers who know the indicators can avoid them |
| Same author wrote generator, rules and models | Risk of unconscious alignment; an independent dataset would be needed |
