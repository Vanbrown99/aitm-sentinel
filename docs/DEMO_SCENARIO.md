# Demo scenario (about 10 minutes)

A scripted walk-through for a supervisor or defense audience. Everything uses the **simulation laboratory** and synthetic lab PCAPs, so no real traffic or accounts are involved. The scores below were measured on the default configuration with models trained at seed 42 (Phase 10); they are deterministic enough to quote, but run the demo once beforehand and check your own screen.

## Preparation (before the audience arrives)

```powershell
docker compose up --build -d          # or the local uvicorn command from QUICKSTART
docker compose exec -it sentinel python scripts/create_admin.py --username admin --email admin@example.com
```

Sign in, open **ML performance** and train a model (about 40 s). Keep **Live monitoring** open in a second tab.

## Script

| Min | Action | What to say | What you should see |
|---|---|---|---|
| 0–1 | Slide / README intro | "AiTM phishing relays the real login page, so MFA does not help against stolen session cookies. The tool looks for indirect signs and explains them." | – |
| 1–2 | **Simulation laboratory → legitimate_authentication** | "Baseline: a normal login." | Score **0**, level low, ML probability about 2% |
| 2–4 | **domain_impersonation** | "Lookalike domain, nothing else suspicious." | Score **31**, *moderate*, confidence 0.75, no alert. **Detection explanations**: domain-similarity evidence with reasons |
| 4–5 | **reverse_proxy_indicators** | "A proxy adds delay and a fresh certificate." | Score **43**, moderate, ML about 98% |
| 5–6 | **combined_indicators** | "Several independent indicators agree." | Score **80**, *critical*, confidence 0.92, **alert raised**; appears instantly on Live monitoring |
| 6–7 | **Alerts → open investigation** | "An analyst records what was checked." | Investigation created; type a note and save |
| 7–8 | **Network analysis**: upload `lab/pcaps/reverse_proxy_delay.pcap` (keep *simulated* ticked) | "Only handshake metadata is read; the file is deleted." | Events extracted from DNS/TLS; detections created |
| 8–9 | **benign_vpn_latency** and **benign_cdn_short_ttl** | "Legitimate things can look odd." | Scores **8** and **11**, level low. Note: the ML model gives the CDN case about 51%, which is an honest weakness |
| 9–10 | **Threat intelligence** graph, then **Reports → PDF summary** | "Relationships between domains, and a report that labels simulated data." | Graph with shared infrastructure; downloadable PDF |

## Honest talking points (say these unprompted)

1. **Most single-indicator attacks do not reach an alert** at the default threshold of 50: `domain_impersonation` 31, `abnormal_redirects` 25, `unusual_tls_metadata` 30, and `abnormal_latency` only 12 (connection behaviour is capped at 15 points). Only the combined scenario crosses it. The Phase 9 experiment found the same: recall of the default rule at threshold 50 on the held-out synthetic families was 0.025 (see RESULTS.md). Lowering the threshold raises recall but also false alarms.
2. **ML numbers are synthetic.** In the experiment the Random Forest scored F1 0.859 on held-out *synthetic* families; that is not real-world accuracy.
3. **ML and rules can disagree**; the tool shows both and never lets ML change the score.
4. **Not tested:** the Chrome extension in real Chrome and live capture.

## Likely questions

| Question | Short answer |
|---|---|
| Does it stop the attack? | No. It raises suspicion and explains why; a human or policy acts |
| Would it detect Evilginx-style kits in the wild? | Unknown. It was evaluated on synthetic scenarios the author modelled on general public descriptions of AiTM behaviour, not on real kit traffic |
| Why not train on real phishing data? | None was available to the project; the report lists this as the main limitation and a clear next step |
| Why are the weights "illustrative"? | They were chosen by reasoning, then calibrated on synthetic data; calibration did not generalise to held-out scenarios (Chapter 5) |
| Is user data collected? | Only origins and handshake metadata; never cookies, passwords, paths or payloads |

## Reset after the demo

```powershell
docker compose down -v       # deletes the demo database, models and reports
```
