# Quick start

Pick one path. Both end at the dashboard login page.

## A. Docker (about 5 minutes, includes a one-time image build)

Requires Docker with Compose v2 and Python 3 (only to generate the secret).

```powershell
cd aitm-sentinel
python scripts/init_env.py                 # writes .env with a random SECRET_KEY (never overwrites)
$env:HOST_PORT = "8000"                    # change if 8000 is already used
docker compose up --build -d
docker compose logs -f                     # wait for "Application startup complete"
docker compose exec -it sentinel python scripts/create_admin.py --username admin --email admin@example.com
```

Open `http://127.0.0.1:<HOST_PORT>/app/` and sign in. Data (database, trained models, reports) lives in the `sentinel-data` volume and survives restarts.

```powershell
docker compose down        # stop, keep data
docker compose down -v     # stop and DELETE all data
```

## B. Local Python (Windows, PowerShell)

Requires Python 3.14 (the tested version) and Node.js 20+ only if you want to run the front-end/extension tests.

```powershell
cd aitm-sentinel
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
.\.venv\Scripts\python.exe scripts\init_env.py
cd backend
..\.venv\Scripts\python.exe -m alembic upgrade head
cd ..
.\.venv\Scripts\python.exe scripts\create_admin.py --username admin --email admin@example.com
cd backend
..\.venv\Scripts\python.exe -m uvicorn app.main:app --port 8000
```

Open `http://127.0.0.1:8000/app/`.

## First five minutes in the dashboard

1. Sign in as the admin you created.
2. **ML performance** (admin only): press *Generate synthetic data and train* (about 40 s). Models are trained on synthetic data and are labelled as such.
3. **Simulation laboratory**: run *domain_impersonation*. Watch **Live monitoring** update and open the detection under **Detection explanations**.
4. **Network analysis**: upload `lab/pcaps/reverse_proxy_delay.pcap`.
5. **Reports**: generate a PDF summary.

For a scripted walkthrough see [DEMO_SCENARIO.md](DEMO_SCENARIO.md).
