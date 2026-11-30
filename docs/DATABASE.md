# Database

SQLAlchemy 2.x models in `backend/app/models/`, schema managed by Alembic (`backend/alembic/versions/`). Tested with SQLite only; timestamps are stored and returned in UTC.

```mermaid
erDiagram
    users ||--o{ browser_events : "reporter_id"
    users ||--o{ reports : "generated_by"
    users ||--o{ investigations : "created_by"
    domains ||--o{ browser_events : "domain_id"
    browser_events ||--o{ detections : "browser_event_id"
    network_events ||--o{ detections : "network_event_id"
    detections ||--o{ alerts : "detection_id"
    alerts ||--o{ investigations : "alert_id"
```

`model_performance` stands alone (one row per evaluated model version).

## Tables

| Table | Key columns | Notes |
|---|---|---|
| `users` | `username` (unique), `email` (unique), `password_hash`, `role`, `is_active` | Argon2 hash; role is `viewer`, `analyst` or `admin` |
| `domains` | `domain_name` (unique), `first_seen`, `last_seen`, `reputation_status` | Reputation is an analyst label and does not change scoring |
| `browser_events` | `domain_id` → domains, `page_origin`, `redirect_count`, `redirect_metadata` (JSON), `user_reported`, `is_simulated`, `reporter_id` | Origins only; no paths, cookies or form data |
| `network_events` | `source`, `destination`, `protocol`, `tls_metadata` (JSON), `dns_metadata` (JSON), `latency`, `event_status`, `is_simulated` | Handshake/DNS metadata only |
| `detections` | `browser_event_id` / `network_event_id` (both nullable; one is set per detection), `risk_score` 0–100, `risk_level`, `model_prediction`, `confidence`, `explanation` (JSON) | `model_prediction` is advisory and from synthetic-trained models |
| `alerts` | `detection_id` → detections, `title`, `description`, `severity`, `status` | De-duplicated for 60 minutes per subject |
| `investigations` | `alert_id` → alerts, `analyst_notes`, `investigation_status`, `created_by` | Notes are plain text |
| `reports` | `report_type`, `file_path`, `generated_at`, `generated_by` | File lives under `REPORTS_DIR`; downloads are path-checked |
| `model_performance` | `model_name`, `accuracy`, `precision`, `recall`, `f1_score`, `false_positive_rate`, `is_synthetic_data`, `evaluated_at` | `is_synthetic_data` is true for every row produced by this project |

Indexes exist on timestamps, `is_simulated`, `domain_id`, `destination`, `risk_level`, alert `status`/`severity` and the foreign keys used by list queries.

## Migrations

```powershell
cd backend
..\.venv\Scripts\python.exe -m alembic upgrade head          # apply
..\.venv\Scripts\python.exe -m alembic revision --autogenerate -m "describe change"   # after editing a model; review the file
```

The Docker entrypoint runs `upgrade head` on every start. There is one migration (`4b030b5128cb_initial_schema`). Back up the SQLite file (or the `sentinel-data` volume) before upgrading a database that holds data you care about.

## Data retention

Nothing is deleted automatically. Uploaded PCAP files are deleted right after analysis; only extracted metadata is stored. There is no UI for deleting events; remove the database file or volume to reset a demo.
