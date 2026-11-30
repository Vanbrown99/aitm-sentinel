# API reference

Base URL `http://127.0.0.1:8000`. Interactive documentation (generated from the code, always current): `/docs`.

- All endpoints return JSON except report downloads and the WebSocket.
- Authentication: `Authorization: Bearer <JWT>` obtained from `POST /api/auth/login`. The role is read from the database on every request, so demoting or deactivating a user takes effect immediately.
- Errors: `{"detail": "..."}`. Unhandled errors return a generic 500; details go only to the server log.
- Roles: **viewer** (read-only), **analyst** (viewer + ingest, analyse, triage, run lab, upload, report), **admin** (analyst + users, ML training, system settings).
- Rate limits (per client address): register 5/min, login 10/min, ML train 5/h, PCAP upload 10/h, report generation 20/h, lab run 30/h.
- Lists are paged with `limit` and `offset` and return `{items, total, limit, offset}`.

## Endpoints

| Method | Path | Minimum role | Purpose |
|---|---|---|---|
| GET | `/api/health` | none | Liveness check |
| POST | `/api/auth/register` | none | Create a **viewer** account (password ≥ 12 characters) |
| POST | `/api/auth/login` | none | Returns `access_token` |
| GET | `/api/auth/me` | viewer | Current user |
| GET | `/api/auth/users` | admin | List users |
| PATCH | `/api/auth/users/{user_id}` | admin | Change role / active flag |
| POST | `/api/events/browser` | analyst | Ingest browser telemetry (origin and redirect origins only); runs detection and returns the verdict unless `?analyze=false` |
| POST | `/api/events/network` | analyst | Ingest network metadata (same `analyze` option) |
| GET | `/api/events` | viewer | Combined event list |
| GET | `/api/events/browser/{event_id}` | viewer | One browser event |
| GET | `/api/events/network/{event_id}` | viewer | One network event |
| POST | `/api/detection/analyze` | analyst | Score an event (rules, optional ML, alert) |
| GET | `/api/detection/results` | viewer | List detections |
| GET | `/api/detection/config` | viewer | Active weights and thresholds |
| GET | `/api/detection/{detection_id}` | viewer | One detection with its explanation |
| GET | `/api/alerts` | viewer | List alerts |
| GET | `/api/alerts/{alert_id}` | viewer | One alert |
| PATCH | `/api/alerts/{alert_id}` | analyst | Change alert status |
| POST | `/api/investigations` | analyst | Open an investigation for an alert |
| GET | `/api/investigations` | viewer | List investigations |
| PATCH | `/api/investigations/{investigation_id}` | analyst | Update notes / status |
| GET | `/api/dashboard/overview` | viewer | Counters and latest items |
| GET | `/api/dashboard/statistics` | viewer | Time series (`days` 1–90) |
| POST | `/api/network/pcap` | analyst | Upload a capture for offline analysis (multipart `file`) |
| GET | `/api/network/overview` | viewer | Network summary |
| GET | `/api/ml/status` | viewer | Model versions, active version |
| POST | `/api/ml/train` | admin | Generate synthetic data, train, evaluate, activate |
| POST | `/api/ml/activate` | admin | Activate a stored version (checksum verified) |
| POST | `/api/ml/predict` | analyst | Advisory prediction for given features |
| GET | `/api/ml/evaluation` | viewer | Stored evaluation of the active version |
| GET | `/api/threats` | viewer | Domain intelligence list |
| GET | `/api/threats/relationships` | viewer | Domain/redirect/network graph data |
| PATCH | `/api/threats/{domain_id}` | analyst | Set the analyst reputation label |
| GET | `/api/lab/scenarios` | viewer | Lab scenarios |
| POST | `/api/lab/run` | analyst | Run a scenario (stores events flagged `is_simulated`) |
| POST | `/api/reports/generate` | analyst | `summary_pdf`, `detections_csv` or `evidence_json` |
| GET | `/api/reports` | viewer | List reports |
| GET | `/api/reports/{report_id}/download` | viewer | Download a report |
| GET | `/api/system/settings` | admin | Read-only view of effective settings |
| WS | `/ws/live` | viewer | Live pushes (see below) |

## WebSocket `/ws/live`

1. Connect from an allowed `Origin` (the configured CORS origins or the server's own host); otherwise the server closes with code 1008. Clients that send no `Origin` (non-browser) still need a valid token.
2. Within 5 seconds send `{"type": "auth", "token": "<JWT>"}`. The token is never put in the URL, so it does not appear in access logs. Anything else closes with 1008.
3. The server answers `{"type": "ready", "user": "<username>"}` and then pushes `{"type", "at", "data"}` messages. Types: `detection`, `alert_updated`, `model_trained`. After a slow client has dropped messages the server sends `{"type": "resync"}`; reload the data.
4. Close codes: 1008 bad origin/auth, 1013 too many connected clients, **4401** token expired.

## Example

```powershell
$base = "http://127.0.0.1:8000"
$tok = (Invoke-RestMethod -Method Post "$base/api/auth/login" -ContentType application/json `
  -Body (@{username="analyst1"; password="<your password>"} | ConvertTo-Json)).access_token
$h = @{Authorization = "Bearer $tok"}
Invoke-RestMethod "$base/api/dashboard/overview" -Headers $h
```

## Conventions that matter for clients

- `is_simulated: true` marks lab data. Simulated and real events are never correlated, and reports label them.
- `risk_score` / `risk_level` come from the rule engine. `model_prediction` is an advisory probability from models trained on **synthetic** data; it never changes the score.
- Request bodies are validated strictly: unknown fields are rejected with 422.
