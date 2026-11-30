# Chapter 2 – Background and related work

> **Student TODO (important).** This chapter covers only the sources listed in [REFERENCES.md](REFERENCES.md), each of which exists and is relevant. It is **not** a systematic literature review. Before submission you must search for and read academic work on AiTM/reverse-proxy phishing detection, phishing-URL and certificate-based detection, and explainable detection, add what you find, and verify every attribution below against the original text.

## 2.1 How AiTM phishing works

A victim receives a link to the attacker's domain. The attacker's server proxies requests to the legitimate service and forwards the responses, so the victim sees the genuine sign-in flow. Two TLS sessions exist: victim ↔ attacker and attacker ↔ legitimate service. The attacker reads credentials and the session cookie from the relayed traffic and replays the cookie later, bypassing MFA that was completed during the relayed session [1]. Open-source toolkits can automate the process [1].

Observable consequences, which motivate the indicators used here (this reasoning is the author's, not a claim from the cited source):

| Consequence of the relay | Indicator in this project |
|---|---|
| Domain differs from the legitimate one but imitates it | Lookalike analysis: homoglyphs, typosquats, brand in subdomain, brand keyword on another registrable domain |
| Phishing links often pass through intermediate redirects | Redirect-chain length, domains crossed, lookalike hops |
| Certificate issued for the attacker's domain, often recently | Certificate age and name coverage |
| Attacker's TLS stack differs from the genuine service | TLS version/cipher/SNI consistency (limited: TLS 1.3 encrypts certificates [8]) |
| Extra network hop adds delay | Response delay / round-trip time relative to a baseline |
| Credential pages hosted in unusual ways | Page-origin features: bare IP, HTTP, non-standard port, forwarding to another domain |

## 2.2 Defences and where this project fits

- **Phishing-resistant authentication.** Credentials bound to the genuine origin, as in Web Authentication [10], are designed so that a credential cannot be used on a different origin. Deployment is a separate, stronger control than detection; this project does not replace it.
- **Vendor guidance.** The Microsoft analysis [1] describes mitigations such as conditional access and unfamiliar sign-in alerts on the server side. AiTM Sentinel instead observes the *client* side and the network path.
- **Certificate Transparency** [9] makes certificate issuance publicly auditable; the project uses certificate age as an indicator but does not query CT logs (a possible extension).

## 2.3 Machine learning for detection

Phishing detection with supervised learning has a long history; for example, a classifier over email features was published by Fette et al. [2]. Two methods are used here:

- **Random Forest** [5]: an ensemble of decision trees, robust on tabular features and giving probability estimates.
- **Isolation Forest** [6]: an unsupervised anomaly detector that isolates points with random splits; it needs no attack labels.

Both are used through scikit-learn [7].

## 2.4 Pitfalls when evaluating security ML

Two studies shape the evaluation protocol:

- Sommer and Paxson [3] argue that finding attacks is fundamentally different from other machine-learning applications, which they connect to the rarity of machine learning in operational intrusion detection, and they give guidelines for future research.
- Arp et al. [4] identify ten recurring pitfalls (such as sampling bias, spurious correlation, inappropriate threat models, lab-only evaluation and inappropriate performance measures) and report that these are common in published work.

Consequences for this project: split data so that training, validation and test are separate; keep whole scenario families **out** of training; tune thresholds on validation data only; report false-positive rates, not only accuracy; use repeated runs with confidence intervals; and state plainly that the data is synthetic. The synthetic design itself is a pitfall of the "lab-only evaluation" kind and is treated as the primary limitation (Chapter 6). Precision–recall measures matter when classes are imbalanced [13]; here the class mix is fixed by the generator and is not representative of real traffic, which is another way the experiment differs from deployment.

## 2.5 Technical building blocks

- **TLS 1.3** [8] encrypts the certificate and most extensions, so passive observers see less than with TLS 1.2; the network indicators degrade accordingly.
- **Password hashing**: Argon2 [11]. **Tokens**: JSON Web Tokens [12].
- **Packet parsing**: Scapy is used for offline PCAP parsing (see References for its documentation).

## 2.6 Research gap, stated carefully

Based on the sources above, the project's position is modest: it offers an explainable multi-view prototype and an honest synthetic-data evaluation. Whether comparable published systems exist and how they perform is something the literature review you still have to write must establish.
