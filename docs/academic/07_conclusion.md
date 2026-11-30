# Chapter 7 – Conclusion and future work

## 7.1 Summary

AiTM Sentinel is a working prototype that combines browser telemetry (origins only), offline network metadata and a transparent rule engine, with advisory machine-learning models and a dashboard that explains each verdict. It is covered by 447 automated tests, was exercised end to end through its API and as a Docker container, and is accompanied by a reproducible experiment.

On synthetic data, ML models outperformed the rule score on scenario families they had never seen, while a rule score is easier to explain but needs a better threshold and is prone to false alarms on legacy infrastructure. Calibrating rule weights on training scenarios did not generalise.

## 7.2 Objectives revisited

| Objective | Outcome |
|---|---|
| O1 Indicators | Six indicators designed and documented (Ch. 3) |
| O2 Explainable engine and workflow | Implemented and tested |
| O3 ML without leakage, unseen test families | Done; unseen families show a gap to seen-family results |
| O4 Dashboard and extension | Dashboard verified in a browser; extension verified only by tests, **not in real Chrome** |
| O5 Test and report honestly | 447 tests; limitations listed (Ch. 6) |
| O6 Reproducible packaging and docs | Docker image built and exercised; documentation set in `docs/` |

## 7.3 Contributions

- An inspectable end-to-end platform with privacy-minimal data collection.
- An evaluation design that separates training, validation, seen-test and unseen-test families, with repeated seeds and confidence intervals.
- Honest evidence of where simple detection fails (default threshold, calibration, unseen TLS anomalies).

## 7.4 Future work

| Priority | Item | Why |
|---|---|---|
| 1 | Evaluate on **real** data (authorised captures of real login flows, public phishing feeds where legally usable) | The biggest validity gap |
| 2 | Verify and fix the extension in real Chrome; consider `declarativeNetRequest` for pre-load blocking | Not verified; user-facing |
| 3 | Re-think thresholds: per-indicator caps, interaction terms, and calibration with benign noise | Default recall is very low |
| 4 | Add Certificate Transparency lookups and WHOIS/registration-age features | Stronger, real-world signals |
| 5 | Feedback loop: analyst labels used for retraining with drift monitoring | Today labels do not affect scoring |
| 6 | Hardening: reverse-proxy-aware rate limiting, refresh/revocation, dashboard MFA, audit log, dependency scanning, external security review | Listed in SECURITY.md |
| 7 | Adversarial evaluation: an attacker who knows the indicators | Currently not modelled |
| 8 | PostgreSQL and multi-process deployment | Currently SQLite and one process |
| 9 | Usability study and accessibility audit | Not done |

## 7.5 Closing statement

The project demonstrates a careful engineering approach to a security problem, and it is equally a demonstration of why evaluation on synthetic data must be read cautiously. Its value for a real user would depend on the real-data validation listed first in the future work.
