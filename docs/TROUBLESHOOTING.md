# Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| App exits at start with "SECRET_KEY must be at least 32 characters" | `.env` missing or still `CHANGE_ME` | `python scripts/init_env.py` (never overwrites an existing `.env`; edit it by hand if needed) |
| `docker compose up` says "Run scripts/init_env.py first" | Compose cannot find `SECRET_KEY` | Create `.env` in the project root, or `$env:SECRET_KEY = "<32+ random characters>"` |
| Port already in use (Windows: another app on 8000) | Another process owns the port | Local: `--port 8770`. Docker: `$env:HOST_PORT = "8770"`. Also update the extension's backend URL |
| Dashboard shows a blank page or no charts | CDN script blocked or offline | Charts need `cdn.jsdelivr.net`; tables still work without them. Check the browser console for CSP/SRI errors |
| Login says "Too many requests" (429) | Rate limit (login 10/min, register 5/min) | Wait a minute. Restarting the process also clears the in-memory counters |
| Registered but buttons are disabled | New accounts are viewers | An admin promotes you in Settings, or run `scripts/create_admin.py` |
| 401 after about an hour | Token expired (no refresh tokens) | Sign in again |
| Live monitoring says disconnected | Token expired (close 4401), bad Origin (1008), or too many clients (1013) | Reload and sign in; make sure you open the dashboard through an address listed in `CORS_ORIGINS` or the server's own host |
| ML page: "No model trained yet" | Models are not shipped | An admin presses *Generate synthetic data and train* (about 40 s) |
| `Integrity check failed for ...` when activating or predicting | Model files changed after training | Delete that version folder under `ML_MODELS_DIR` and retrain |
| PCAP upload: 415 / 413 / 422 | Not a pcap/pcapng, too large, or empty/unparseable | Check the file; raise `MAX_PCAP_MB` if appropriate |
| PCAP uploaded but 0 events | No TLS handshakes or DNS answers in it | Check the warnings under the upload result. TLS 1.3 hides certificates; QUIC is not parsed |
| Scapy packets look raw or events are missing | Scapy layers not loaded | Use the provided analysis code paths; do not open captures with bare `scapy.all.rdpcap` in your own scripts without importing the layers first |
| Live capture refused | Interface not in `NETWORK_CAPTURE_INTERFACES`, no `--i-am-authorized`, no Npcap or administrator rights | By design. Prefer offline PCAP analysis |
| Extension badge shows `!` | Not signed in or token expired | Open its Settings and sign in with an analyst account |
| Extension: "permission needed" for backend | Backend is not on `127.0.0.1:8765` / `localhost:8765` | Accept Chrome's host-permission prompt or run the backend on 8765 |
| Extension events rejected with 403 | Viewer account | Use an analyst account |
| `alembic` errors about missing revision | Database created by a different version | Back up, delete the SQLite file/volume for a demo, run `alembic upgrade head` |
| Container is "unhealthy" | Still starting, migrations failing, or port conflict inside | `docker compose logs`; the health check calls `/api/health` |
| Container cannot write files | Read-only root filesystem by design | Only `/data` and `/tmp` are writable; set `ML_MODELS_DIR`/`REPORTS_DIR` under `/data` (already the default in the image) |
| `pytest` is slow | ML and PCAP tests are real computations | About 3 minutes is normal; run a single file while developing |
| Experiment takes long | 10 seeds × 300 samples | About 8 minutes; use `--seeds 3` for a quick look and `scripts/render_results.py` to re-render without recomputing |
| Running `docker` from PowerShell shows red "NativeCommandError" | PowerShell treats Docker's progress output on stderr as errors | Cosmetic; check `docker compose ps` and `$LASTEXITCODE` instead |

## Collecting information for a bug report

```powershell
docker compose logs --tail 100          # or the uvicorn console output
curl http://127.0.0.1:8000/api/health
.\.venv\Scripts\python.exe scripts\verify_env.py
```

Do not paste `.env`, tokens, or real captured data into bug reports.
