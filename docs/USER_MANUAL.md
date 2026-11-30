# User manual

For students, security analysts and demo audiences. Concepts are explained as they appear.

## 1. Key ideas

- **AiTM (Adversary-in-the-Middle) phishing.** A fake site relays everything between you and the real site. You really log in (even with MFA), but the attacker keeps your **session cookie** and becomes you. The page often *looks* perfect, so detection looks at indirect signs: lookalike domain, unusual redirects, a brand-new certificate, unusual TLS behaviour, extra delay from the relay.
- **Risk score (0–100).** A transparent sum of weighted indicators. It means "how suspicious", **not** "how likely an attack is".
- **Confidence.** How much evidence was available and how well it agrees. A browser-only event has lower coverage than one that also has network data.
- **ML probability.** A second, advisory opinion from models trained on **synthetic** data. It is shown next to the score and never changes it.
- **Simulated vs real.** Lab data is tagged `SIMULATED` everywhere and is never mixed with real events.

## 2. Roles

| Role | Can do |
|---|---|
| Viewer | Look at everything except administration. New self-registered accounts are viewers |
| Analyst | Viewer + send telemetry, upload PCAPs, run lab scenarios, triage alerts, write investigation notes, label domains, generate reports |
| Admin | Analyst + manage users and roles, train/activate ML models, view system settings |

Buttons a role may not use are disabled and say why. An admin promotes users in **Settings → Users and roles**.

## 3. Signing in

Open `http://127.0.0.1:8000/app/`. Use an account created by an administrator, or create a read-only viewer account on the login page (password at least 12 characters). Your session ends when the tab is closed or after about 60 minutes; sign in again.

## 4. The pages

| Page | What it shows | Notes |
|---|---|---|
| **Overview** | Counters, events per day, detections by risk level, open alerts by severity, most visited domains, latest open alerts | Click an alert row to see its explanation |
| **Live monitoring** | New detections the instant the backend creates them (WebSocket) | Shows "Waiting for detections" until something happens; nothing is simulated by the page |
| **Network analysis** | TLS versions, protocols, top destinations, recent network events; analysts can upload a `.pcap`/`.pcapng` | Only handshake metadata is extracted; the file is deleted after analysis. Keep "simulated" ticked unless the capture is real and authorised |
| **Browser protection** | Browser telemetry, redirect statistics | Fed by the Chrome extension or the lab |
| **Threat intelligence** | Domain list with analyst reputation labels, and a relationship graph of domains, redirects, DNS answers and certificates | Labels are notes; they do not change scores. "Shared infrastructure" lists domains sharing an address or certificate |
| **Detection explanations** | One detection in full: rule score, ML view, evidence per indicator with reasons, recommended actions, notes | Start here to understand *why* |
| **Alerts** | Alerts raised at level *high* or above (de-duplicated for 60 minutes) | Analysts change status or open an investigation |
| **Investigations** | Notes and status per alert | Notes are plain text |
| **ML performance** | Model versions and test results; admins can train a new version | All data synthetic; compare rule-based, Random Forest, Isolation Forest, combined |
| **Simulation laboratory** | 9 labelled scenarios: 6 attack-like (one combining all indicators), 2 benign anomalies, 1 legitimate login | Safe for demos; results are tagged simulated |
| **Reports** | Generate and download PDF summary, CSV of detections, JSON evidence | Simulated data is labelled; you can exclude it |
| **Settings** | Your account; admins see users, detection configuration and non-secret system settings | Read-only |

## 5. Reading a detection

Example structure (values vary):

1. **Summary**: score, level, main evidence.
2. **Evidence table**: for each of the six indicators, points earned out of the maximum, and reasons such as "domain contains the brand name 'microsoft' but is not an official domain". Indicators without data show 0 and the note "No data of this kind was available".
3. **Floor**: if one indicator is very strong the score is raised to 25 and this is stated.
4. **ML view**: advisory probability; may disagree with the rules, which is informative.
5. **Recommended actions** and **notes** (e.g. "only browser data was available").

**Benign look-alikes exist.** CDNs with short DNS TTLs, VPNs with high latency and legacy internal servers with old TLS can score above zero. This is why the score is a hint for a human, and why alerts start at *high*.

## 6. Levels

| Level | Score | Meaning |
|---|---|---|
| Low | 0–24 | Little or no evidence |
| Moderate | 25–49 | Worth a look if other context is odd |
| High | 50–74 | Alert raised; verify before entering credentials |
| Critical | 75–100 | Several strong, agreeing indicators |

Thresholds can be changed by the administrator via a configuration file; the defaults are illustrative.

## 7. The Chrome extension

Install and options: [extension/README.md](../extension/README.md). It sends only the origin of the page and of redirects, never cookies or form data, ignores private windows, and can be paused. Choose a warning mode: badge only, badge and notification (default), or a full warning page. The badge uses letters (OK / M / H / C) as well as colours. **Note:** the extension was not tested in a real Chrome; see [TESTING](TESTING.md).

## 8. What to do when you get an alert

1. Do **not** enter credentials on the page. Open the real site by typing its address.
2. Look at the explanation: lookalike domain? brand-new certificate? unexpected redirects?
3. If you are an analyst, open an investigation, record what you checked and set a status.
4. If the cause was a benign anomaly, note it; the tool does not learn from your labels automatically.
5. If it looks real, follow your organisation's phishing procedure: report it, and reset credentials and revoke sessions of anyone who signed in.

## 9. Limits you should tell your audience

- Trained and evaluated on synthetic scenarios only.
- A missed attack and a false alarm are both possible; the experiment shows both ([results](results/RESULTS.md)).
- TLS 1.3 hides certificates from passive capture, and a fast relay close to the real site may add almost no delay.
