# Testing

## Run everything

```powershell
cd backend;   ..\.venv\Scripts\python.exe -m pytest -q       # about 3 minutes
cd frontend;  npm test                                        # under 1 second
cd extension; npm test                                        # under 1 second
```

Last result (Phase 10): **348 backend, 50 frontend, 49 extension tests passed**.

## What is covered

| Area | Tests | Files (backend/tests/…) |
|---|---|---|
| Auth, RBAC, rate limits | 17 + 23 | `integration/test_auth_api.py`, `unit/test_core.py` |
| Database, migrations, schemas | 14 + 1 + 21 | `unit/test_database.py`, `integration/test_migrations.py`, `unit/test_schemas.py` |
| Rule engine and domain analysis | 25 + 46 | `unit/test_detection_engine.py`, `unit/test_domain_analysis.py` |
| Event ingestion and detection pipeline | 15 + 14 | `integration/test_events_api.py`, `integration/test_detection_pipeline.py` |
| Network analysis (TLS, PCAP, Zeek, capture safeguards) | 15 + 21 + 12 + 16 | `unit/test_network_tls.py`, `unit/test_pcap_analysis.py`, `unit/test_zeek_capture.py`, `integration/test_network_api.py` |
| ML, calibration, experiment | 24 + 27 + 11 | `unit/test_ml.py`, `unit/test_experiment.py`, `integration/test_ml_api.py` |
| Dashboard backend (alerts, lab, reports, threats, settings) | 18 + 6 | `integration/test_platform_api.py`, `integration/test_dashboard_static.py` |
| WebSocket | 16 | `integration/test_live_ws.py` |
| Extension/backend contract | 3 | `integration/test_extension_contract.py` |
| **End-to-end workflow** | 1 | `integration/test_end_to_end.py` |
| Documentation consistency (every API path documented, links resolve) | 2 | `integration/test_docs.py` |

The end-to-end test registers and promotes users, sends extension-style telemetry, uploads a real lab PCAP, trains models, receives a WebSocket push from a lab run, raises an alert, opens an investigation, builds the threat graph, generates reports (real and simulated data labelled), checks that dashboard numbers agree with the API, verifies access control and deactivation.

Frontend tests (Node's built-in runner, no packages): rendering and page logic against a small fake DOM, API client, router, and **static security scans** that fail if the sources contain HTML-parsing APIs or inline scripts. Extension tests: origin/redirect handling, verdict rendering, settings, background wiring and a manifest permission check.

## Experiment (not a unit test)

`scripts/run_experiment.py` repeats the synthetic-data comparison over several seeds and writes [results/RESULTS.md](results/RESULTS.md). Unit tests check that its calibration scoring equals the engine's scoring on the same inputs, but a passing test suite says nothing about detection quality.

## Verified manually (during development)

- Dashboard in an integrated browser: login, CSP and SRI loading, charts, WebSocket live push, all 13 pages, relationship graph.
- Docker (Phase 10): image build, start, migration, health check, admin creation, login, ML training with the read-only filesystem, lab run, three report types, PCAP upload, non-root user, no `.env` in the image.

## NOT verified

- **The extension in a real Chrome.** Chrome 158 ignored `--load-extension` in the available setup, so only Node tests and the HTTP contract test were run.
- **Live capture** (needs Npcap, administrator rights, an authorised interface): deliberately never run.
- Desktop-width layout, keyboard/screen-reader accessibility, Firefox/Safari/Edge.
- Detection on **real** attacks or real traffic: none was available. All ML numbers use synthetic data.
- PostgreSQL, multi-process deployment, load/stress behaviour, long-running stability.
- Security: no penetration test, no dependency vulnerability scan.

## Adding tests

Backend tests use isolated temporary databases and an autouse fixture that gives each test its own ML directory. Reuse the `lab_pcaps` and `trained_models_source` session fixtures from `backend/tests/conftest.py` instead of regenerating data. Keep timing-sensitive measurements away from parallel test runs.
