# Synthetic lab captures

**Everything here is artificial.** Hosts are fictional (`*.example`), IP addresses are private or documentation ranges, certificates come from a throw-away "Synthetic Lab CA", and "application data" is placeholder text. No real service was contacted, no real traffic was recorded, and no credentials, cookies or tokens exist in these files.

Regenerate with `python scripts/make_lab_pcaps.py` (certificates and sequence numbers change each run; the scenario parameters in `MANIFEST.json` do not).

| File | Design intent | What it exercises |
|---|---|---|
| `legitimate_auth_tls12` | benign | Normal TLS 1.2 sign-in host, long-lived certificate |
| `legitimate_tls13` | benign | TLS 1.3: the certificate is encrypted, so none is visible |
| `impersonation_fresh_cert` | attack-like | Look-alike brand domain, certificate issued 4 h earlier |
| `reverse_proxy_delay` | attack-like | Look-alike domain, fresh certificate, short DNS TTL, 650 ms response delay |
| `unusual_tls_metadata` | attack-like | TLS 1.0, RC4, self-signed certificate not covering the requested name |
| `combined_indicators` | attack-like | All of the above together |
| `benign_vpn_slow_link` | **benign anomaly** | Slow VPN: high RTT and response delay on a normal site |
| `benign_cdn_short_ttl` | **benign anomaly** | CDN with a 30 s DNS TTL and a certificate renewed 2 days ago |

"Design intent" is the label the scenario was built to represent. It is **not** a detection result.

## Use

```powershell
python scripts/analyze_pcap.py lab/pcaps/combined_indicators.pcap --score
```
or upload through `POST /api/network/pcap` (analyst or admin; events are stored as **simulated** by default).

## What the analyzer extracts (and never extracts)

Extracted: DNS names, answers and TTLs; TLS version, cipher suite, SNI, JA3/JA3S fingerprints; certificate subject, issuer, validity dates, SANs, fingerprint (TLS ≤ 1.2 only); TCP round-trip time; time between the first client and first server application-data records.
Never extracted: application-data bytes, HTTP content, cookies, tokens, form data. Nothing is decrypted. Only the first 64 KB of each direction is read, and only to parse the handshake.

## Known limitations

- TLS 1.3 hides the certificate from a passive observer.
- TCP RTT measures the client-to-first-hop distance. A reverse proxy that answers the victim directly shows **no** extra RTT; any relay delay appears in the response delay instead, which slow servers, VPNs and congestion also cause.
- Only DNS over UDP and TLS over TCP are parsed (no QUIC/HTTP3, DoH, DoT or IPv6 extension headers beyond what Scapy handles).
