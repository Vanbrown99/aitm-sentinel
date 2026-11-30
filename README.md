# AiTM Sentinel

An **explainable, adaptive detector for Adversary-in-the-Middle (AiTM) phishing indicators**, built as a bachelor's final-year project.

AiTM phishing places a reverse proxy between a victim and a real login page, so passwords **and** session cookies are captured even when MFA is used. AiTM Sentinel combines three views of one login attempt and explains every verdict:

| View | What is observed | Where |
|---|---|---|
| Browser | Origin of the page and of the redirects that led to it (never paths, cookies or form data) | Chrome extension |
| Network | DNS, TLS and timing *metadata* from PCAP / Zeek files (never payloads) | Scapy analysis |
| Intelligence | Lookalike-domain checks, certificate age, history of domains | Rule engine + ML |

> **Read this first.** A risk score is an *indicator of suspicion*, not proof of an attack. All machine-learning results in this repository come from **synthetic data** and describe behaviour on artificial scenarios, not real-world effectiveness. See [docs/results/RESULTS.md](docs/results/RESULTS.md).

## Features

- Transparent rule engine: six weighted indicators (domain similarity, redirect chain, TLS, certificate, connection behaviour, origin), a 0–100 score, a confidence value and a plain-language explanation per indicator.
- Two ML models trained on synthetic scenarios (Random Forest, Isolation Forest) shown *next to* the rule score, never replacing it.
- Alerts with de-duplication, investigations with analyst notes, relationship graph of domains.
- Dashboard (13 pages, vanilla JS, live WebSocket updates), PDF/CSV/JSON reports, role-based access (viewer / analyst / admin).
- Simulation laboratory with 9 labelled scenarios and 8 synthetic lab PCAP files. Simulated and real events are never mixed or correlated.
- Chrome Manifest V3 extension with minimal permissions and three warning modes.

## Quick start

Docker (recommended for a demo):

```powershell
python scripts/init_env.py                     # creates .env with a generated SECRET_KEY
docker compose up --build -d
docker compose exec -it sentinel python scripts/create_admin.py --username admin --email admin@example.com
# open http://127.0.0.1:8000/app/   (set HOST_PORT=8770 first if port 8000 is taken)
```

Without Docker, and everything else: [docs/QUICKSTART.md](docs/QUICKSTART.md) and [docs/INSTALLATION.md](docs/INSTALLATION.md).

## Documentation

| Document | Content |
|---|---|
| [QUICKSTART](docs/QUICKSTART.md) / [INSTALLATION](docs/INSTALLATION.md) | Run it in minutes / full setup |
| [USER_MANUAL](docs/USER_MANUAL.md) | Every dashboard page, roles, extension |
| [ARCHITECTURE](docs/ARCHITECTURE.md) | Components, data flow, UML diagrams |
| [API](docs/API.md) / [DATABASE](docs/DATABASE.md) | Endpoints and permissions / schema |
| [SECURITY](docs/SECURITY.md) | Threat model, controls, limits, privacy |
| [TESTING](docs/TESTING.md) | Test suites, what is and is not verified |
| [TROUBLESHOOTING](docs/TROUBLESHOOTING.md) | Common problems |
| [DEMO_SCENARIO](docs/DEMO_SCENARIO.md) | A scripted 10-minute demonstration |
| [Experiment results](docs/results/RESULTS.md) | Synthetic-data evaluation, 10 seeds |
| [Academic report](docs/academic/) | Chapters 1–7, references, defense outline |
| [CHANGELOG](CHANGELOG.md) | History per phase |

## Repository layout

```
backend/    FastAPI app, detection engine, ML, network analysis, tests, Alembic migrations
frontend/   Dashboard (served by the backend at /app/) and its tests
extension/  Chrome MV3 extension and its tests
lab/        Synthetic lab PCAP files
scripts/    Admin, training, PCAP, experiment and demo command-line tools
docker/     Dockerfile and container entrypoint
docs/       Guides, results, academic material
```

## Tests

```powershell
cd backend;   ..\.venv\Scripts\python.exe -m pytest -q     # 348 tests
cd frontend;  npm test                                      # 50 tests
cd extension; npm test                                      # 49 tests
```

## Ethics and limits

- Defensive purpose only. The project contains no phishing kit, no credential or token collection and no attack tooling; the lab uses synthetic data and reserved example domains.
- Live packet capture is disabled unless you list an interface you are authorised to monitor, and it has **not** been run during development.
- The extension has **not** been loaded in a real Chrome instance (see [TESTING](docs/TESTING.md)).
- Do not expose the application to the internet without a TLS reverse proxy and a review of [SECURITY](docs/SECURITY.md).

## Licence

No licence has been chosen yet. Until the author adds one, all rights are reserved.
