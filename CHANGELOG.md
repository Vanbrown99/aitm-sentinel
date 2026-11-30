# Changelog

Versions follow the development phases (0.N.0). The project is a prototype; no 1.0 release is claimed.

## 0.10.0 – Phase 10: deployment and documentation
- Docker image (`docker/Dockerfile`, non-root, read-only root filesystem, capabilities dropped) and `docker-compose.yml` (loopback-only port, `/data` volume). Verified: build, start, migration, health check, login, ML training, lab run, reports, PCAP upload.
- Documentation set: README, QUICKSTART, INSTALLATION, USER_MANUAL, ARCHITECTURE (UML as Mermaid), API, DATABASE, SECURITY, TESTING, TROUBLESHOOTING, DEMO_SCENARIO.
- Academic draft: chapters 1–7, references (with a list of sources the student still has to find), defense outline.
- Test that every API path is documented and that documentation links resolve.
- Tests: 348 backend, 50 frontend, 49 extension.

## 0.9.0 – Phase 9: integration and evaluation
- End-to-end workflow test.
- Rule-weight calibration (`ml/calibration.py`), repeatable experiment (10 seeds × 300 samples/family, 4 held-out families, 7 detectors, 95 % CIs, paired differences, cost and latency), generated report and figures in `docs/results/`.
- Findings: default threshold has very low recall on unseen synthetic attacks; calibration did not generalise; ML exceeded rules on unseen synthetic families. All results synthetic.
- Tests: 346 backend, 50 frontend, 49 extension.

## 0.8.0 – Phase 8: dashboard
- 13-page dashboard, live WebSocket, threat graph, simulation lab, reports (PDF/CSV/JSON), system settings, strict CSP, Chart.js with SRI.

## 0.7.0 – Phase 7: network analysis
- Offline PCAP analysis with Scapy (DNS/TLS/certificate/timing metadata), 8 synthetic lab PCAPs, upload API, Zeek import, gated live capture (never run).

## 0.6.0 – Phase 6: Chrome extension
- Manifest V3, origins only, minimal permissions, three warning modes. Not verified in real Chrome.

## 0.5.0 – Phase 5: machine learning
- Synthetic scenario generator with held-out families, Random Forest and Isolation Forest, validation-only threshold tuning, checksum-verified model registry, `/api/ml/*`.

## 0.4.0 – Phase 4: detection engine
- Six-indicator rule engine, configurable weights and thresholds, confidence, explanations, correlation, de-duplicated alerts.

## 0.3.0 – Phase 3: backend
- FastAPI, Argon2 + JWT, RBAC, nine SQLAlchemy models with Alembic migration, core API routes.

## 0.2.0 – Phase 2: environment
- Python 3.14 virtual environment, pinned dependencies, configuration, environment check.

## 0.1.0 – Phase 1: planning
- Project skeleton, problem definition, architecture, roadmap, risk list.
