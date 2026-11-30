# Chapter 3 – Requirements and design

## 3.1 Stakeholders and use cases

| Stakeholder | Needs |
|---|---|
| End user (browser) | Be warned before entering credentials on a suspicious page, without leaking personal data |
| Security analyst | See what was flagged and *why*, triage alerts, keep notes, produce reports |
| Administrator | Manage users and roles, train/activate models, see effective configuration |
| Examiner / supervisor | Reproduce the results, see honest limitations |

Use-case and role diagrams: [ARCHITECTURE.md §6](../ARCHITECTURE.md).

## 3.2 Functional requirements

| ID | Requirement | Status |
|---|---|---|
| F1 | Accept browser telemetry limited to origins and redirect origins | Implemented, tested |
| F2 | Analyse DNS/TLS/certificate/timing metadata from PCAP (offline) and Zeek logs | Implemented, tested with synthetic captures |
| F3 | Compute a 0–100 rule-based risk score from six indicators with per-indicator reasons | Implemented, tested |
| F4 | Report confidence/coverage and recommended actions | Implemented, tested |
| F5 | Provide advisory ML predictions (Random Forest, Isolation Forest) trained on synthetic data | Implemented, tested |
| F6 | Create de-duplicated alerts and investigations | Implemented, tested |
| F7 | Dashboard with live updates, explanations, threat graph, reports (PDF/CSV/JSON) | Implemented; manually checked in a browser |
| F8 | Role-based access (viewer, analyst, admin) | Implemented, tested |
| F9 | Simulation lab with labelled scenarios; simulated data never mixed with real | Implemented, tested |
| F10 | Warn the user in the browser (badge, notification, warning page) | Implemented; **not verified in real Chrome** |
| F11 | Live network capture | Implemented behind safeguards; **never run** |

## 3.3 Non-functional requirements

| ID | Requirement | How addressed |
|---|---|---|
| N1 | Explainability | Score is a sum of named, reasoned indicators; ML is advisory |
| N2 | Privacy by design | Origins and metadata only; strict schemas reject extra fields |
| N3 | Security | Argon2, JWT with DB-checked role, rate limits, strict CSP, SRI, input validation (see SECURITY.md) |
| N4 | Reproducibility | Pinned dependencies, seeds, scripted experiment, Docker image |
| N5 | Testability | Pure detection package; 447 automated tests |
| N6 | Honest reporting | Every ML output labelled synthetic; reports label simulated data |
| N7 | Performance (indicative) | Rule engine ≈ 7 ms/event, ML ≈ 23 ms per model, pipeline ≈ 14 ms/event on the development machine |

## 3.4 Threat model of the *tool* and of the *attacker*

The attacker considered is a reverse-proxy AiTM operator who controls a lookalike domain, a certificate for it, and the relay. The attacker can reduce indicators (for example by choosing a convincing domain, a well-established certificate authority, a nearby server). The tool's own attack surface (authentication, uploads, dashboard) is analysed in [SECURITY.md](../SECURITY.md).

## 3.5 Architecture

Component, sequence, class, ER, deployment and ML-workflow diagrams are in [ARCHITECTURE.md](../ARCHITECTURE.md) and [DATABASE.md](../DATABASE.md). Key decisions:

| Decision | Alternatives | Reason |
|---|---|---|
| Pure `detection/` package with no I/O | Logic inside route handlers | Testable in isolation; the same scoring is reused by the experiment (tested for equivalence) |
| Weighted rules produce the score; ML advisory | ML as the primary score | Explainability; ML is trained on synthetic data and should not silently decide |
| Six indicators, weights 20/20/15/15/15/15 | Learned weights only | Starting values are human-readable; calibration is offered as an *optional* config and did not generalise (Ch. 5) |
| FastAPI + SQLAlchemy + Alembic + SQLite | Django, PostgreSQL | Typed schemas and automatic OpenAPI; SQLite keeps the lab simple (PostgreSQL untested) |
| Vanilla JS dashboard, Chart.js from a pinned CDN with SRI | React/Vue build chain | No build step, small attack surface, easy to audit; strict CSP |
| Offline PCAP analysis; live capture gated | Live capture first | Safer and reproducible; legal/ethical risk of sniffing |
| Extension sends origins only; MV3 with three permissions | Full URL/`webRequest` | Privacy; trade-off is losing intermediate server-redirect hops |
| Simulated vs real flag everywhere | Single pool | Prevents lab data from contaminating or being mistaken for real detections |

## 3.6 Indicator design

| Indicator (default weight) | Evidence used | Examples of what raises it (from the rules) |
|---|---|---|
| Domain similarity (20) | Host names of the page, redirects, DNS names | Homoglyphs, brand in subdomain, one-or-two-edit typosquats, brand keyword on an unrelated registrable domain, mixed-script IDN |
| Redirect chain (20) | Redirect hops | Long chains, hops across unrelated domains, HTTPS-to-HTTP redirects, script/meta-tag redirects, hops through lookalike domains. Capped when all hops stay on one domain or all are official/allow-listed |
| TLS metadata (15) | Version, cipher, SNI, fingerprint | Legacy version, weak cipher, missing SNI, SNI differing from the destination or the resolved DNS name, fingerprint in an (empty by default) threat list |
| Certificate (15) | Validity and name coverage | Self-signed, expired, not yet valid, name not covered, issued only days before the connection |
| Connection behaviour (15) | Latency against a baseline, DNS TTL, direct-to-IP TLS | Large absolute and relative latency increase, very short DNS TTL, encrypted connection straight to an IP address |
| Browser origin (15) | The page's own URL features | Bare IP address, login-looking page over HTTP or on a non-standard port, login-looking page forwarding to another domain |

Indicators with no data are *not applicable* and reduce **coverage**, which in turn limits **confidence**. Formulas: [ARCHITECTURE.md §3](../ARCHITECTURE.md). The weights and cut-offs are illustrative starting values chosen by reasoning, not empirically derived.

## 3.7 Data design

Nine tables ([DATABASE.md](../DATABASE.md)). Browser events hold only the page origin, redirect origins and counts; network events hold protocol, endpoints, TLS/DNS metadata and latency. Detections store the score, level, confidence, advisory model probability and a JSON explanation.

## 3.8 Machine-learning design

A synthetic generator produces labelled samples from scenario *families*. Nine families are used for training, validation and a "seen" test; four are **held out** and appear only in the "unseen" test. Splits are by sample within seen families and by family for unseen. Thresholds are tuned on validation data only. Models are stored as versioned files with SHA-256 checks.

| Role | Families |
|---|---|
| Training (seen) | benign_official, benign_generic, benign_sso, benign_corporate_gateway, benign_vpn_latency, attack_lookalike_domain, attack_redirect_abuse, attack_reverse_proxy, attack_combined |
| Held out (unseen) | benign_cdn_short_ttl, benign_legacy_internal, attack_unusual_tls, attack_latency_anomaly |

## 3.9 Ethical and legal design choices

No payload capture, no credential/token handling, authorisation gate for live capture, private-window exclusion in the extension, reserved example domains in the lab.
