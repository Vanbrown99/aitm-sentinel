# Installation

## Requirements

| Item | Version tested | Notes |
|---|---|---|
| OS | Windows 11 | The Docker image is Linux (`python:3.14-slim`); local paths below are Windows/PowerShell |
| Python | 3.14.3 | Dependencies are pinned in `backend/requirements.txt` for this version |
| Node.js | 24 | Only for the front-end and extension tests (no packages to install) |
| Docker | 29.8.1 | Optional; Compose v2 |
| Chrome | not verified | See [TESTING](TESTING.md): the extension was not loaded in a real Chrome |
| Npcap | – | Only for live capture, which is disabled by default |

## 1. Local installation

```powershell
cd aitm-sentinel
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
.\.venv\Scripts\python.exe scripts\verify_env.py      # prints versions and checks imports
.\.venv\Scripts\python.exe scripts\init_env.py        # creates .env
```

`backend/requirements.in` lists direct dependencies; `requirements.txt` contains the exact tested versions. To upgrade, edit `.in`, regenerate the pinned file, and re-run all tests.

### Configuration (`.env`)

| Variable | Default | Meaning |
|---|---|---|
| `APP_ENV` | `development` | `production` adds the HSTS header |
| `DATABASE_URL` | SQLite file under `backend/` | Only SQLite has been tested |
| `SECRET_KEY` | – (required) | At least 32 random characters; the app refuses to start otherwise |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | 60 | Token lifetime; there are no refresh tokens |
| `CORS_ORIGINS` | localhost:8000 | Comma-separated origins allowed to call the API from a browser |
| `DETECTION_CONFIG_PATH` | empty | Optional JSON overriding weights, thresholds, brands, allow-list |
| `ML_MODELS_DIR` | `ml/models` | Where trained model versions are stored |
| `MAX_PCAP_MB` | 20 | Upload cap |
| `LAB_ENABLED` | true | Simulation laboratory; set to `false` in production |
| `REPORTS_DIR` | `reports_output` | Generated reports |
| `NETWORK_CAPTURE_INTERFACES` | empty | Interfaces you are authorised to capture on. Empty = live capture refused |

Never commit `.env`. It is in `.gitignore` and `.dockerignore`.

### Database

```powershell
cd backend
..\.venv\Scripts\python.exe -m alembic upgrade head
```

### First administrator

Self-registration creates read-only *viewers* only.

```powershell
.\.venv\Scripts\python.exe scripts\create_admin.py --username admin --email admin@example.com
```

### Run

```powershell
cd backend
..\.venv\Scripts\python.exe -m uvicorn app.main:app --port 8000
```

- Dashboard: `http://127.0.0.1:8000/app/`
- Interactive API documentation: `http://127.0.0.1:8000/docs`
- Health: `http://127.0.0.1:8000/api/health`

## 2. Docker

See [QUICKSTART](QUICKSTART.md). Details of the container:

- Image from `docker/Dockerfile` (about 1 GB, mostly scientific Python packages), runs as the unprivileged user `sentinel` (uid 10001).
- `docker/entrypoint.py` applies Alembic migrations, then starts Uvicorn on port 8000.
- Compose publishes the port on `127.0.0.1` only, makes the root filesystem read-only, drops all Linux capabilities and sets `no-new-privileges`. `/data` (volume) is the only writable location.
- `APP_ENV=production` inside the container, so the HSTS header is sent. Browsers ignore HSTS over plain HTTP; use a TLS-terminating reverse proxy before exposing the service.
- Live capture is not possible in the container (no capabilities, no host network) and is not supported.
- Only SQLite in the volume is supported. PostgreSQL has **not** been tested and no driver is installed.

## 3. Chrome extension

See [../extension/README.md](../extension/README.md). The extension talks to `127.0.0.1:8765` or `localhost:8765` without extra prompts; for another port, Chrome asks for host permission at sign-in.

## 4. Optional tools

```powershell
.\.venv\Scripts\python.exe scripts\train_models_cli.py --seed 42 --samples-per-family 300   # writes a model version, does NOT activate it
.\.venv\Scripts\python.exe scripts\analyze_pcap.py lab\pcaps\combined_indicators.pcap --score   # no database needed
.\.venv\Scripts\python.exe scripts\import_zeek.py --ssl ssl.log --dns dns.log   # optional Zeek import (stored as SIMULATED unless --real)
.\.venv\Scripts\python.exe scripts\demo_detection.py          # rule-engine output for hand-written synthetic cases
.\.venv\Scripts\python.exe scripts\run_experiment.py --seeds 10 --samples-per-family 300   # about 8 minutes
.\.venv\Scripts\python.exe scripts\render_results.py          # re-render docs/results without recomputing
.\.venv\Scripts\python.exe scripts\make_lab_pcaps.py          # regenerate the synthetic lab captures
```
