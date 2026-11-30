# Security

AiTM Sentinel is a defensive research platform. This document states what it protects, how, and where it does **not** protect you. It is a design review by the author, not an independent audit or penetration test.

## 1. What the tool handles

| Data | Handled? | Notes |
|---|---|---|
| Page **origin** and redirect **origins** | Yes | Sent by the extension, stored in `browser_events` |
| DNS / TLS handshake metadata, timing | Yes | Extracted offline from PCAP or Zeek logs |
| Passwords, cookies, session tokens, form data, page content, URL paths/queries | **No** | Not collected by the extension; the API rejects unknown fields (`extra="forbid"`) so they cannot be smuggled into telemetry |
| Packet payloads | **No** | Only handshake metadata is kept; uploaded files are deleted right after analysis; nothing is decrypted |
| Dashboard user passwords | Hashed | Argon2 (library defaults), never stored or logged in clear |

## 2. Threat model (what the platform defends against)

| Threat | Control |
|---|---|
| Stolen or guessed passwords | Argon2; minimum 12 characters; login 10/min and register 5/min per address; a dummy hash equalises timing so usernames cannot be enumerated by response time |
| Privilege escalation | Role stored in the database and re-read on every request; self-registration creates viewers only; admin-only user management; deactivation is immediate |
| Token abuse | JWT HS256 with `exp`, `iss`, `sub` required; secret ≥ 32 characters enforced at start-up; token in `sessionStorage` (not `localStorage`, not cookies) so there is no CSRF-by-cookie surface |
| Cross-site WebSocket hijacking | Origin check, token sent in the first message (not in the URL), 5 s auth timeout, close 4401 at expiry, bounded client count |
| XSS in the dashboard | No inline scripts; strict CSP (`script-src 'self' https://cdn.jsdelivr.net`); no HTML parsing of data anywhere (text nodes only); static tests scan the sources for forbidden APIs |
| Supply chain (Chart.js CDN) | Pinned version 4.6.2 with a Subresource Integrity hash |
| Malicious uploads | Size cap (`MAX_PCAP_MB`), magic-number check, streamed to a temp file, deleted afterwards; Scapy is used for **offline parsing** only |
| Path traversal | Report downloads resolve inside `REPORTS_DIR` only |
| CSV injection | Cells starting with `=`, `+`, `-`, `@` are neutralised in CSV reports |
| PDF injection | Text is XML-escaped before layout |
| Information leakage | Generic 500 responses; details only in server logs; `Cache-Control: no-store` on API responses |
| Clickjacking / sniffing | `X-Frame-Options: DENY`, `frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, restrictive `Permissions-Policy`, `Referrer-Policy: no-referrer` |
| Tampered ML files | Registry stores a SHA-256 per model version and checks it before loading (pickle-based `joblib` files must never come from untrusted sources) |
| Container escape / abuse | Non-root user, read-only root filesystem, all capabilities dropped, `no-new-privileges`, port bound to loopback |

## 3. What is NOT protected (known limitations)

1. **No TLS inside the application.** Serve it behind a TLS-terminating reverse proxy. The HSTS header only has an effect over HTTPS.
2. **Rate limiting is per process and per client address.** The container runs Uvicorn without trusting proxy headers, so behind a reverse proxy all clients share the proxy's address. Configure rate limiting at the proxy or add trusted-proxy support before real use.
3. **No dashboard MFA, no refresh tokens, no token revocation list.** A stolen token works until it expires (default 60 minutes) or the account is deactivated.
4. **No audit log table.** Who did what is only in application logs.
5. **Single SQLite file, no encryption at rest.** Protect the volume or disk.
6. **Dependencies are pinned but not continuously scanned.** Run a vulnerability scanner (for example `pip-audit`) before any real deployment; this was not done.
7. **The Chart.js CDN is a third-party dependency** (mitigated by SRI). For an offline or high-assurance setup, vendor the file locally and tighten the CSP.
8. **No independent security testing.** The test suite checks the controls above, which is not the same as an attacker's review.
9. **The detector itself can be evaded or fooled.** An attacker who controls timing, certificates and domain naming can lower indicators. The rule weights are illustrative; ML models learn a synthetic world. Treat every score as a hint for a human.

## 4. Privacy and ethics

- Collect and analyse only traffic you own or are authorised to monitor. Live capture is refused unless the interface is listed in `NETWORK_CAPTURE_INTERFACES` **and** the command carries an explicit authorisation flag; it needs administrator rights and Npcap, and it has not been run during development.
- The extension never runs in private windows, can be paused, and shows exactly what it sends (see [extension/README.md](../extension/README.md)).
- The lab produces synthetic data using reserved example domains. The repository contains no phishing kit, no credential or token harvesting, and no attack tooling.
- Reports mark simulated data. Do not present lab results as real detections.

## 5. Hardening checklist for a real deployment

- [ ] Reverse proxy with TLS and rate limiting; do not publish the container port directly
- [ ] Strong `SECRET_KEY`, stored in a secret manager, rotated when exposed
- [ ] `LAB_ENABLED=false`
- [ ] Restrict `CORS_ORIGINS` to the real dashboard origin
- [ ] Run `pip-audit` / `npm audit` and rebuild the image regularly
- [ ] Back up and encrypt the data volume
- [ ] Review `docker compose logs` for repeated 401/403/429 responses
- [ ] Decide on retention: nothing is deleted automatically

## 6. Reporting a vulnerability

This is a student project without a security contact. If you find an issue, contact the author privately (see the repository owner's profile) rather than publishing details.
