# AiTM Sentinel – Development Checklist

Status legend: [x] done and verified, [ ] not started.

## Phase 1 – Requirements and planning
- [x] Problem and research gap defined
- [x] Objectives, scope, architecture and stack defined
- [x] Directory skeleton created
- [x] Roadmap and risks documented
- [x] Student confirmation to proceed to Phase 2

## Phase 2 – Environment setup
- [x] Python 3.12+ installed and verified (3.14.3 via `py -3.14`)
- [x] Virtual environment created (.venv)
- [x] Git initialised (.gitignore, first commit)
- [x] Dependencies pinned in backend/requirements.txt
- [x] SQLite database connection verified (scripts/verify_env.py)
- [ ] Student confirmation to proceed to Phase 3

## Phase 3 – Backend
- [x] FastAPI app and configuration (.env.example)
- [x] SQLAlchemy models and Alembic migration
- [x] Authentication (Argon2, JWT) and role-based authorization
- [x] REST endpoints (auth, dashboard, events, detection results, alerts, investigations) and tests (91 passing)
- [ ] Deferred to later phases: POST /api/detection/analyze (4), /api/ml/* (5), /api/threats/* (4/7), /api/lab/* (9), /api/reports/* (10), WebSocket (8)
- [ ] Student confirmation to proceed to Phase 4

## Phase 4 – Detection engine
- [x] Feature extraction, domain analysis, DNS/TLS analysis
- [x] Configurable risk scoring and explanations
- [x] POST /api/detection/analyze, GET /api/detection/config, automatic analysis on ingestion, alert creation (176 tests passing)
- [ ] Weights/thresholds are illustrative; calibrate in Phase 9
- [ ] Student confirmation to proceed to Phase 5

## Phase 5 – Machine learning
- [x] Labelled synthetic dataset (clearly marked) and splits (train/validation/test_seen + held-out test_unseen families)
- [x] Random Forest and Isolation Forest, evaluation (rule vs RF vs IF vs combined), serialization with versioning and SHA-256 check
- [x] /api/ml/status, train, predict, evaluation, activate; ML score stored in Detection.model_prediction (separate from rule score); 211 tests passing
- [ ] Rule weights are uncalibrated: default threshold (50) has very low recall on synthetic data -> calibrate in Phase 9
- [ ] Student confirmation to proceed to Phase 6

## Phase 6 – Browser extension
- [x] Manifest V3 (minimal permissions, enforced by tests), navigation/redirect monitoring, warnings (badge / notification / confirm-to-continue page), backend link, report button
- [x] 49 Node tests + 3 Python contract tests + live end-to-end run (real extension modules -> real backend)
- [ ] NOT verified: loading in real Chrome (branded Chrome 158 ignores --load-extension; load manually via chrome://extensions)
- [ ] Student confirmation to proceed to Phase 7

## Phase 7 – Network monitoring
- [x] Offline PCAP analysis (Scapy + cryptography): DNS, TLS handshake, certificate, timing metadata only; 8 synthetic lab PCAPs
- [x] POST /api/network/pcap (analyst/admin, size/magic checks), GET /api/network/overview, detection integration; 278 tests passing
- [x] Optional Zeek ssl.log/dns.log import; gated live-capture module (safeguards unit-tested)
- [ ] NOT verified: live capture itself (needs Npcap + admin + an authorised interface; deliberately not run)
- [ ] Student confirmation to proceed to Phase 8

## Phase 8 – Frontend dashboard
- [x] 13 pages (login + 12) wired to real backend data, charts (Chart.js 4.6.2 from jsDelivr, SRI-pinned), live WebSocket, SVG relationship graph
- [x] Backend completed for the dashboard: /ws/live, /api/threats*, /api/lab/*, /api/reports*, /api/system/settings, static hosting at /app/ with strict CSP
- [x] 318 backend + 50 frontend + 49 extension tests passing; verified in a real browser (login, CSP/SRI, charts, WebSocket push, all pages, graph)
- [ ] Not verified: desktop-width layout visually (embedded browser window was narrow), keyboard/screen-reader pass, other browsers
- [ ] Student confirmation to proceed to Phase 9

## Phase 9 – Integration and testing
- [x] End-to-end workflow test (register -> telemetry -> PCAP -> ML -> WebSocket -> alert -> investigation -> graph -> reports -> access control)
- [x] Repeatable experiment: 10 seeds x 300 samples/family, 4 held-out families, 7 detectors, 95% CIs, paired differences, cost and latency (docs/results/)
- [x] Rule-weight calibration (train split only) exported as an optional config; shipped defaults unchanged
- [x] 346 backend + 50 frontend + 49 extension tests passing
- [ ] All results are SYNTHETIC; calibrated weights did not close the unseen-family gap; calibrated threshold (8 points) must not be deployed
- [ ] Not verified: real-world data, extension in real Chrome, live capture
- [ ] Student confirmation to proceed to Phase 10

## Phase 10 – Deployment and documentation
- [x] Docker image + Compose (non-root, read-only FS, caps dropped, loopback port); built and exercised: migration, health, login, ML training, lab run, 3 report types, PCAP upload
- [x] Documentation: README, QUICKSTART, INSTALLATION, USER_MANUAL, ARCHITECTURE (7 Mermaid diagrams, all render), API, DATABASE, SECURITY, TESTING, TROUBLESHOOTING, DEMO_SCENARIO, CHANGELOG
- [x] Academic draft chapters 1–7, REFERENCES, DEFENSE outline (docs/academic/)
- [x] Doc-drift tests: every API path documented, relative links resolve
- [ ] Student TODO: literature review (REFERENCES.md lists missing topics), verify every reference, rewrite chapters in own voice, build slides
- [ ] Not verified: Docker on Linux hosts other than this Windows machine, TLS reverse proxy setup, extension in real Chrome, live capture, real data
- [ ] Student sign-off on the final project
