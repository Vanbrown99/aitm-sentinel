# Chapter 4 – Implementation

## 4.1 Technology and versions

| Layer | Technology (tested versions) |
|---|---|
| Language | Python 3.14.3; JavaScript (ES modules) for the dashboard and extension; Node 24 for tests |
| Backend | FastAPI 0.165, Pydantic 2.14, SQLAlchemy 2.1, Alembic, slowapi (rate limits), Uvicorn |
| Security libraries | argon2-cffi (Argon2), PyJWT (HS256), cryptography (certificate parsing) |
| Network | Scapy 2.8 (offline PCAP), optional Zeek log import |
| ML | scikit-learn 1.9.1, pandas, NumPy, SciPy (confidence intervals), joblib |
| Reports | ReportLab (PDF), CSV/JSON, Matplotlib (experiment figures) |
| Frontend | Vanilla JavaScript, Chart.js 4.6.2 from jsDelivr with an SRI hash |
| Packaging | Docker (`python:3.14-slim`), Docker Compose |

Dependencies are pinned in `backend/requirements.txt`.

## 4.2 Backend structure

See [ARCHITECTURE.md §2](../ARCHITECTURE.md). Routers only validate input, check the role and call services. Services hold use cases (ingest, correlation, detection, alerting, reports). The **pure** `detection/` package takes plain observation objects and a configuration and returns a report; it has no database or network access.

Notable implementation details:

- **Correlation.** Browser and network events for the same host within a 15-minute window are analysed together. Events flagged simulated are never correlated with real ones.
- **Alerting.** Alerts are created at level *high* or above and de-duplicated for 60 minutes per subject.
- **Failure isolation.** If detection fails after ingestion, the event is still stored and the response says `detection_status: "failed"`.
- **Strict schemas.** Request models reject unknown fields, so extra data such as cookies cannot be stored by accident.
- **Real-time.** An in-process hub fans out `detection`, `alert_updated` and `model_trained` messages to authenticated WebSocket clients (maximum 100).

## 4.3 Network analysis

Scapy parses captures offline. DNS answers, TLS ClientHello/ServerHello fields and certificates (TLS 1.2) are turned into metadata events; TLS 1.3 certificates are encrypted and therefore unavailable. Latency is taken from the response delay or the TCP round-trip time. The code imports Scapy's protocol layers before opening a capture; otherwise packets are returned unparsed, which was found and fixed during development. Eight synthetic lab PCAPs are generated with `scripts/make_lab_pcaps.py`. A TCP round trip does not reveal a reverse proxy, which limits the connection indicator.

## 4.4 Machine learning

1. **Generator** (`ml/synthetic.py`): thirteen scenario families (nine for training, four held out).
2. **Features** (`ml/features.py`): indicator strengths and context features from the same engine the product uses, with a missing-value marker for absent data.
3. **Pipeline** (`ml/pipeline.py`): `prepare()` builds and splits the data; `fit_models()` trains a Random Forest and an Isolation Forest; thresholds are chosen on the validation split only (maximum F1, ties to the higher threshold).
4. **Registry** (`ml/registry.py`): versioned directories, SHA-256 per file, checked on load.
5. **Predictor** (`ml/predictor.py`): advisory probability attached to detections. It never changes the score.
6. **Calibration** (`ml/calibration.py`): fits rule weights on the training split by maximising ROC-AUC (random restarts plus pairwise hill-climbing, integer weights summing to 100, minimum 5 each). A test proves that its scoring equals the engine's scoring.

## 4.5 Dashboard

Thirteen pages in vanilla JavaScript (see [USER_MANUAL.md](../USER_MANUAL.md)). Data is rendered as text nodes only, never parsed as markup, and static tests enforce this. The session token lives in `sessionStorage`. The backend serves the dashboard at `/app/` with a strict Content-Security-Policy.

## 4.6 Chrome extension

Manifest V3, permissions `webNavigation`, `storage`, `notifications`. It sends only origins, supports three warning modes, ignores private windows and keeps a short allow period after "Continue anyway". Limitations: intermediate server-side redirect hops are invisible, warnings appear after the page begins to load, and it was **not verified in a real Chrome**.

## 4.7 Testing

348 backend, 50 frontend and 49 extension tests ([TESTING.md](../TESTING.md)), including an end-to-end workflow test, static security scans and documentation-consistency tests. Unit tests for the experiment check statistical helpers and engine equivalence.

## 4.8 Deployment

A single container image (`docker/Dockerfile`) runs migrations and Uvicorn through `docker/entrypoint.py`, as a non-root user with a read-only root filesystem and all capabilities dropped; Compose publishes the port on the loopback interface only. In Phase 10 the image was built, started and exercised through the API (login, ML training, lab run, reports, PCAP upload); the image is about 1 GB.

## 4.9 Difficulties and lessons

| Issue | Resolution / lesson |
|---|---|
| Scapy returned raw packets | Import protocol layers before reading captures |
| The lab's synthetic addresses appeared as "shared infrastructure" in the threat graph | Fixed in Phase 8 so that this lab artefact no longer shows up as a finding |
| A toy test with saturated AUC proved nothing | Redesigned the test so the metric can distinguish outcomes |
| Chrome ignored `--load-extension` in the available setup | Extension verified by Node tests and an HTTP contract test only; reported as a limitation |
| Parallel tool calls produced a false "live push broken" conclusion | Run dependent checks sequentially; do not time measurements while other work runs |
