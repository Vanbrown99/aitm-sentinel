# Architecture

Diagrams use [Mermaid](https://mermaid.js.org/) text and render on GitHub and in VS Code's Markdown preview. They are hand-written to match the code; if you change the code, update them.

## 1. Goal and principles

1. **Explainable first.** The rule engine produces the risk score; every point can be traced to a named indicator with a human-readable reason.
2. **ML is advisory.** Models trained on synthetic data appear *beside* the score and never change it.
3. **Data minimisation.** Only origins and handshake/DNS/timing metadata are processed. No cookies, tokens, passwords, paths, or payloads.
4. **Simulation is separate.** Simulated and real events carry `is_simulated` and are never correlated with each other.
5. **Honest limits.** Scores are indicators of suspicion, not proof.

## 2. Components

```mermaid
flowchart LR
  subgraph Client
    EXT[Chrome extension<br/>MV3, origins only]
    DASH[Dashboard<br/>vanilla JS + Chart.js]
  end
  subgraph Backend["FastAPI backend"]
    API[REST + WebSocket<br/>auth, RBAC, rate limits]
    SVC[Services<br/>correlation, alerts, reports]
    DET[Detection engine<br/>pure functions]
    ML[ML package<br/>RF + Isolation Forest]
    NET[Network analysis<br/>Scapy offline PCAP, Zeek import]
  end
  DB[(SQLite)]
  FS[(Models, reports)]
  PCAP[/PCAP or Zeek logs/]
  EXT -- "origin + redirect origins" --> API
  DASH -- "REST + /ws/live" --> API
  PCAP --> NET --> SVC
  API --> SVC
  SVC --> DET
  SVC --> ML
  SVC --> DB
  ML --> FS
  SVC --> FS
```

| Package (`backend/app/`) | Responsibility |
|---|---|
| `api/` | Routers, dependencies (`any_user`, `analyst_or_admin`, `admin_only`) |
| `core/` | Settings, Argon2/JWT, rate limiter, logging, input validators |
| `db/`, `models/` | SQLAlchemy engine/session, nine tables |
| `schemas/` | Pydantic request/response models (`extra="forbid"`) |
| `services/` | Use cases: events, detection, alerts, network, ML, reports, threats, lab, realtime hub |
| `detection/` | Pure rule engine: no database, no I/O. Fully unit-testable |
| `ml/` | Synthetic generator, features, training, evaluation, registry (SHA-256 checked), predictor, calibration, experiment |
| `network/` | TLS/certificate parsing, PCAP analysis, Zeek import, gated live capture |
| `lab/` | Labelled scenarios and synthetic PCAP factory |

## 3. Detection pipeline (one event)

```mermaid
sequenceDiagram
  actor A as Analyst / extension
  participant API as FastAPI route
  participant S as detection_service
  participant D as detection.engine
  participant M as ML predictor
  participant DB as Database
  participant H as Realtime hub
  A->>API: POST /api/events/browser (origin, redirect origins)
  API->>DB: store event (+ domain)
  API->>S: analyze_event (on by default, skip with ?analyze=false)
  S->>DB: gather related events (same host, 15 min window, same simulation flag)
  S->>D: analyze(browser obs, network obs, config)
  D-->>S: DetectionReport (score, level, confidence, evidence, summary, actions)
  S->>M: predict(features) if a model is active
  M-->>S: advisory probability (synthetic-trained)
  S->>DB: store Detection, then create or de-duplicate Alert if level >= high
  S->>H: publish "detection"
  H-->>A: WebSocket push to dashboards
  S-->>API: result
  API-->>A: stored event + verdict (score, level, explanation)
  Note over A,API: POST /api/detection/analyze re-runs the same analysis for an existing event
```

### Scoring

Six indicators with default weights summing to 100: domain similarity 20, redirect chain 20, TLS metadata 15, certificate 15, connection behaviour 15, browser origin 15.

- Each indicator yields a strength between 0 and 1; its points are `round(weight × strength)`. An indicator with no data available (for example no network capture) is *not applicable*: it scores 0 and lowers the coverage.
- Score = sum of points, capped at 100. **Floor:** if any applicable indicator has strength ≥ 0.9 and the score is below 25, the score is raised to 25, so one very strong indicator is not diluted. The explanation records that the floor was applied.
- Levels: low < 25 ≤ moderate < 50 ≤ high < 75 ≤ critical. An alert is created at `high` or above.
- **Coverage** = sum of the weights of applicable indicators / 100. **Confidence** = coverage × (0.5 + 0.5 × share of applicable indicators that fired) when anything fired, otherwise the coverage. It expresses how much evidence was available and how well it is corroborated, *not* the probability of an attack.
- All values are configurable (`DETECTION_CONFIG_PATH`) and are **illustrative defaults**, not scientifically validated constants.

## 4. Detection engine classes

```mermaid
classDiagram
  class DetectionConfig {
    +dict weights
    +dict level_thresholds
    +str alert_min_level
    +dict brands
    +from_dict(data)
  }
  class BrowserObservation
  class NetworkObservation
  class IndicatorResult {
    +str name
    +bool applicable
    +float strength
    +list reasons
    +dict features
  }
  class Evidence {
    +str indicator
    +int points
    +int max_points
    +float strength
    +list reasons
  }
  class DetectionReport {
    +int risk_score
    +str risk_level
    +float confidence
    +float coverage
    +str summary
    +list recommended_actions
    +bool floor_applied
    +to_explanation()
  }
  DetectionConfig --> IndicatorResult : parameterises
  BrowserObservation --> IndicatorResult : input
  NetworkObservation --> IndicatorResult : input
  IndicatorResult ..> Evidence : weighted into
  DetectionReport "1" o-- "6" Evidence
```

## 5. Data model

See [DATABASE.md](DATABASE.md) for the ER diagram and column list.

## 6. Roles and use cases

```mermaid
flowchart TB
  V([Viewer]) --> V1[View dashboard, alerts, explanations, reports]
  AN([Analyst]) --> V1
  AN --> A1[Ingest telemetry, upload PCAP, run lab]
  AN --> A2[Triage alerts, investigations, domain labels]
  AN --> A3[Generate reports]
  AD([Admin]) --> A1
  AD --> A2
  AD --> A3
  AD --> D1[Manage users]
  AD --> D2[Train / activate ML models]
  AD --> D3[View system settings]
```

## 7. Machine-learning workflow

```mermaid
flowchart LR
  G[Synthetic scenario generator<br/>9 training + 4 held-out families] --> F[Features<br/>indicator strengths + context]
  F --> S[Split: train / validation / test seen / test unseen]
  S --> T[Fit Random Forest and Isolation Forest]
  S --> V[Tune thresholds on validation only]
  T --> E[Evaluate on test sets]
  V --> E
  E --> R[(Versioned registry<br/>SHA-256 checked)]
  R --> P[Predictor: advisory probability]
```

Held-out families are never used for training, calibration or threshold tuning, so the "unseen" test measures generalisation to *new synthetic scenarios*, which is still not generalisation to real attacks.

## 8. Deployment

```mermaid
flowchart LR
  B[Browser: dashboard + extension] -- "HTTP(S)" --> RP[TLS reverse proxy<br/>not included]
  RP --> C
  subgraph Docker host
    subgraph C["Container: aitm-sentinel (non-root, read-only FS)"]
      U[Uvicorn :8000] --> APP[FastAPI app + static dashboard]
    end
    VOL[(Volume /data<br/>SQLite, models, reports)]
    APP --- VOL
  end
```

Compose publishes the port on `127.0.0.1` only. The reverse proxy is the operator's responsibility.

## 9. Security architecture (summary)

Strict Content-Security-Policy per area (API denies everything; dashboard allows only self plus one pinned CDN script with a Subresource Integrity hash), no inline scripts, token kept in `sessionStorage`, WebSocket authenticated by first message with Origin check, role re-read from the database per request, Argon2 password hashing, rate limiting, upload size/magic-byte checks, CSV formula guarding, path-traversal guard on downloads. Details and limits: [SECURITY.md](SECURITY.md).

## 10. Known architectural limits

- Single process, single SQLite file: no horizontal scaling, no high availability.
- The WebSocket hub and rate limiter are in-memory, so they work for one process only.
- No refresh tokens, no MFA for the dashboard itself, no audit log table.
- The extension sees only requested/final URLs of server redirects, not each hop.
- Rule weights are not empirically validated; ML data is synthetic.
