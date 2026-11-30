# Chapter 6 – Discussion

## 6.1 What the results do and do not show

**They show** that on synthetic scenarios, supervised and unsupervised ML separate attack-like from benign samples far better than hand-weighted rules, and that a weighted rule score has useful ranking ability but a poorly chosen alert threshold.

**They do not show** how any of this behaves on real traffic. The generator encodes the author's assumptions about what AiTM relays look like. A detector trained on such data can score well simply by learning those assumptions. This is the "lab-only evaluation" pitfall described in the literature [4], and the project cannot remove it without real, labelled data.

## 6.2 Findings worth reporting even though they are unflattering

1. **The default rule threshold is too high for the default weights.** Most single-indicator attack scenarios in the lab score *moderate* (domain_impersonation 31, abnormal_redirects 25, unusual_tls_metadata 30) and the abnormal-latency scenario only 12. Only the multi-indicator scenario (80) reaches the alert level. This is consistent with a recall of 0.025 at threshold 50 on unseen families.
2. **Weights calibrated on seen families did not generalise** (Section 5.9, RQ3).
3. **The rule engine false-alarms on legacy internal servers** (about 61 % flagged at the tuned threshold): old TLS and self-signed certificates look suspicious by design.
4. **ML misses about half of unusual-TLS attacks** from an unseen family, even though it catches all latency-anomaly attacks. Generalisation depends strongly on which features a family shares with training families.
5. **ML and rules disagree on some benign cases**, for example the lab's CDN scenario receives a model probability around 51 % while the rule score is low (11). Showing both makes this visible, which supports the decision to keep ML advisory.
6. **TLS 1.3 reduces passive visibility**, and a TCP round-trip time does not reveal a reverse proxy. Some indicators are therefore weaker in practice than in the synthetic world.

## 6.3 Explainability

Every point of the rule score traces to a named indicator with reasons. This costs accuracy relative to ML on unseen families but makes the verdict checkable by a human, which was the project's stated priority. The ML view is explicitly labelled advisory and synthetic. No formal user study of explanation quality was performed.

## 6.4 Privacy trade-offs

Limiting the extension to origins protects users but removes information: path-specific attacks on a legitimate site, and intermediate server-side redirect hops, are invisible. The project accepted that loss deliberately.

## 6.5 Limitations (consolidated)

| Area | Limitation |
|---|---|
| Data | Synthetic only; no real AiTM traces; no real benign traffic baseline |
| Detection | Illustrative weights; evadable by an informed attacker; TLS 1.3 and QUIC limit visibility |
| ML | Trained on synthetic data; small feature set; not retrained from analyst feedback |
| Extension | Not verified in real Chrome; Chrome-only; warnings appear after load starts |
| Network | Offline analysis; live capture never run |
| Platform | SQLite, single process, no MFA for dashboard users, no refresh tokens, no audit table |
| Security | No penetration test or dependency scan |
| Usability | No user study; accessibility not formally checked |

## 6.6 Process reflection (optional section for the student)

Working phase by phase with testing at each step caught real defects (for example the Scapy layer-loading problem and a test that could not fail). Running the experiment last, with held-out families, was what exposed the weak recall; had evaluation been done only on seen families the results would have looked excellent. Adapt this section to your own experience.
