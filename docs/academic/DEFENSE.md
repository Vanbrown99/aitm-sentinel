# Defense presentation outline

Target: **15 minutes + 10 minutes questions**, 14 content slides. Build the slides in your own tool; this file provides content, timing and speaker notes. Figures are in `docs/results/figures/`; UML diagrams are in [ARCHITECTURE.md](../ARCHITECTURE.md) (copy the Mermaid text into <https://mermaid.live> or a VS Code preview and export as images).

| # | Slide | Time | Content | Speaker notes |
|---|---|---|---|---|
| 1 | Title | 0:20 | Title, name, supervisor, date | – |
| 2 | The problem | 1:00 | Passwords + MFA are not enough against AiTM: attacker relays the real page and keeps the **session cookie** [1] | Keep it concrete: victim sees the real page |
| 3 | Gap and goal | 1:00 | Explainable, privacy-minimal, multi-view prototype with honest evaluation | "I do not claim to beat commercial products" |
| 4 | Research questions | 0:40 | RQ1 rules, RQ2 ML vs rules on unseen families, RQ3 calibration | Return to these on slide 12 |
| 5 | Indicators | 1:30 | Six indicators and their weights; score 0–100; confidence = evidence availability | Weights are illustrative; show the evidence table of one detection |
| 6 | Architecture | 1:30 | Component diagram, data flow: extension → API → engine → alerts → dashboard | Pure detection package; ML advisory |
| 7 | Privacy and security | 1:00 | Origins only, no cookies/payloads; Argon2, RBAC, CSP+SRI; SECURITY.md limits | Mention what is *not* protected |
| 8 | **Live demo** | 3:00 | Lab scenarios: legit (0), domain_impersonation (31), combined (80, alert), PCAP upload, explanation page | Follow [DEMO_SCENARIO.md](../DEMO_SCENARIO.md); have screenshots as backup |
| 9 | ML design | 1:00 | Synthetic families; 4 held out; thresholds tuned on validation only | Why held-out families matter [3, 4] |
| 10 | Results: unseen families | 1:30 | `f1_comparison.png`: Rule 0.665 (tuned) / 0.048 (default), RF 0.859, Combined 0.874; FPR 0.376 vs 0.000 | State "synthetic" on the slide itself |
| 11 | Where it fails | 1:00 | Default threshold recall 0.025; calibration did not generalise (ΔF1 −0.023); unusual-TLS recall 0.51–0.60; legacy internal 61 % false alarms | Showing failures is a strength |
| 12 | Answers to RQs | 0:40 | RQ1 ranks but poor trigger; RQ2 yes (synthetic); RQ3 no | |
| 13 | Testing and verification | 0:40 | 447 automated tests; E2E; Docker verified. **Not verified:** real Chrome, live capture, real data | Be explicit |
| 14 | Limits and future work | 1:00 | Real data first; thresholds; extension in Chrome; hardening | Table from Chapter 7 |

Total 15:30; cut slide 7 detail if you run over.

## Anticipated questions

| Question | Answer (short) |
|---|---|
| Why synthetic data? | No real AiTM captures were available to the project; synthetic scenarios let me test the pipeline and design a held-out evaluation, but results do not transfer automatically |
| Why is rule recall so low at threshold 50? | Single indicators are capped by their weights (15–20 points) so one strong signal rarely reaches 50; weights were illustrative. The report shows tuning the threshold helps but raises false alarms |
| Why keep ML advisory? | It is trained on synthetic data and is less explainable; showing it beside the rules exposes disagreement |
| Could an attacker evade it? | Yes: choose a convincing domain, a known CA and a nearby server. Adversarial evaluation is future work |
| What does MFA/WebAuthn do instead? | Origin-bound credentials are designed to resist this class of attack [10]; this tool is detection, a complementary control |
| Is the extension tested? | By 49 automated tests and an HTTP contract test; not in real Chrome |
| What would you do next? | Real data, Chrome verification, threshold redesign |
| How do I reproduce the numbers? | `python scripts/run_experiment.py --seeds 10 --samples-per-family 300` (about 8 minutes) |
| Why are error bars so small yet results not trustworthy? | They show variability across seeds in the same synthetic world, not uncertainty about reality |
| Is this ethical? | Defensive only; no payloads or credentials; live capture gated and never run |

## Checklist before the defense

- [ ] Run the demo once on the presentation machine (Docker or local), models trained, tab for Live monitoring open
- [ ] Screenshots of every demo step as a fallback
- [ ] `RESULTS.md` figures embedded; "SYNTHETIC" visible on each
- [ ] References verified and formatted per template
- [ ] Printed or offline copy of the README and SECURITY limits
- [ ] Be ready to show the code for one indicator and one test
