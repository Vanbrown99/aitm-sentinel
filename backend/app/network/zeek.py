"""OPTIONAL: import Zeek logs (ssl.log and dns.log) as network events.

Zeek is a network sensor that writes tab-separated (or JSON) logs. If you already run Zeek on a network you are
authorised to monitor, its logs can feed the same pipeline as PCAP analysis.

Limitations (honest): certificates live in Zeek's separate x509.log and are NOT joined here, so Zeek-sourced
events have no certificate metadata; Zeek's ssl.log has no TCP/response timing either. Only ssl.log and dns.log
are read.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from app.network.pcap import PcapAnalysis, PcapEvent

MAX_ROWS = 50_000
VERSIONS = {"TLSv13": "TLS1.3", "TLSv12": "TLS1.2", "TLSv11": "TLS1.1", "TLSv10": "TLS1.0", "SSLv3": "SSL3.0"}


class ZeekError(Exception):
    pass


def read_log(path: str | Path) -> list[dict]:
    """Rows of a Zeek log (TSV with '#fields' header, or JSON lines). Unset values ('-', '(empty)') become None."""
    rows: list[dict] = []
    fields: list[str] | None = None
    unset, empty, sep = "-", "(empty)", "\t"
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.rstrip("\n")
                if not line:
                    continue
                if line.startswith("#"):
                    if line.startswith("#separator"):
                        sep = bytes.fromhex(line.split()[1].replace("\\x", "")).decode() if "\\x" in line else sep
                    elif line.startswith("#unset_field"):
                        unset = line.split(sep)[1]
                    elif line.startswith("#empty_field"):
                        empty = line.split(sep)[1]
                    elif line.startswith("#fields"):
                        fields = line.split(sep)[1:]
                    continue
                if len(rows) >= MAX_ROWS:
                    break
                if line.startswith("{"):
                    try:
                        rows.append({k: (None if v in (None, unset, empty) else v) for k, v in json.loads(line).items()})
                    except ValueError:
                        continue
                elif fields:
                    values = line.split(sep)
                    rows.append({k: (None if v in (unset, empty) else v) for k, v in zip(fields, values)})
    except OSError as exc:
        raise ZeekError("Could not read the log file") from exc
    return rows


def _ts(value) -> str | None:
    try:
        return datetime.fromtimestamp(float(value), tz=timezone.utc).isoformat()
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _as_list(value) -> list[str]:
    if value is None:
        return []
    return [str(v) for v in value] if isinstance(value, list) else str(value).split(",")


def analyze_zeek(ssl_log: str | Path | None = None, dns_log: str | Path | None = None) -> PcapAnalysis:
    stats = {"ssl_rows": 0, "dns_rows": 0, "skipped_rows": 0, "source": "zeek"}
    dns_events: dict[str, dict] = {}
    for row in read_log(dns_log) if dns_log else []:
        stats["dns_rows"] += 1
        ts, query = _ts(row.get("ts")), (row.get("query") or "").lower().rstrip(".")
        if ts is None or not query:
            stats["skipped_rows"] += 1
            continue
        answers = [a for a in _as_list(row.get("answers")) if a][:50]
        ttls = []
        for t in _as_list(row.get("TTLs")):
            try:
                ttls.append(int(float(t)))
            except ValueError:
                continue
        dns_events.setdefault(query, {
            "ts": ts, "client": row.get("id.orig_h"), "resolver": row.get("id.resp_h"),
            "meta": {"query": query, "query_type": (row.get("qtype_name") or "A").upper()[:10], "answers": answers,
                     "ttl": min(ttls) if ttls else None, "response_code": (row.get("rcode_name") or "")[:16] or None},
        })

    events: list[PcapEvent] = []
    used: set[str] = set()
    for row in read_log(ssl_log) if ssl_log else []:
        stats["ssl_rows"] += 1
        ts, source, dest = _ts(row.get("ts")), row.get("id.orig_h"), row.get("server_name") or row.get("id.resp_h")
        if ts is None or not source or not dest:
            stats["skipped_rows"] += 1
            continue
        sni = (row.get("server_name") or "").lower().rstrip(".") or None
        meta = {"version": VERSIONS.get(row.get("version") or "", row.get("version")), "cipher_suite": row.get("cipher"), "sni": sni}
        dns = dns_events.get(sni) if sni else None
        if dns:
            used.add(sni)
        events.append(PcapEvent({
            "source": source, "destination": str(dest).lower(), "protocol": "TLS", "timestamp": ts,
            "tls_metadata": {k: v for k, v in meta.items() if v}, "dns_metadata": dns["meta"] if dns else None, "latency": None,
        }, {}, None))
    for query, d in dns_events.items():
        if query in used or not d["client"]:
            continue
        events.append(PcapEvent({
            "source": d["client"], "destination": d["resolver"] or d["client"], "protocol": "DNS", "timestamp": d["ts"],
            "tls_metadata": None, "dns_metadata": d["meta"], "latency": None,
        }, {}, None))
    events.sort(key=lambda e: e.event["timestamp"])
    return PcapAnalysis(events, stats, ["Zeek import: no certificate or timing metadata (x509.log is not joined)."])
