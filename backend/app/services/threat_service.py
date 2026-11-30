"""Threat infrastructure correlation: relationships between domains, IP addresses, certificates and redirects.

Every node and edge is derived from evidence that was actually collected (DNS answers, TLS certificates, redirect
hops) or supplied by the lab. Nothing is looked up on the internet, enriched or invented. Simulated evidence is
flagged so it can never be mistaken for real telemetry.
"""
from __future__ import annotations

import ipaddress
from collections import defaultdict
from urllib.parse import urlsplit

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import BrowserEvent, Detection, Domain, NetworkEvent
from app.models.constants import RISK_LEVELS

MAX_NODES = 400
MAX_SAN_PER_CERT = 10
_RANK = {level: i for i, level in enumerate(RISK_LEVELS)}


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


def _host(origin: str) -> str:
    return urlsplit(origin).hostname or origin


def _domain_rows(db: Session, domains: list[Domain]) -> list[dict]:
    ids = [d.id for d in domains]
    counts = dict(db.execute(
        select(BrowserEvent.domain_id, func.count()).where(BrowserEvent.domain_id.in_(ids)).group_by(BrowserEvent.domain_id)
    ).all()) if ids else {}
    worst: dict[int, tuple[int, str]] = {}
    if ids:
        rows = db.execute(
            select(BrowserEvent.domain_id, Detection.risk_level, Detection.risk_score)
            .join(Detection, Detection.browser_event_id == BrowserEvent.id)
            .where(BrowserEvent.domain_id.in_(ids))
        ).all()
        for domain_id, level, score in rows:
            if domain_id not in worst or score > worst[domain_id][0]:
                worst[domain_id] = (score, level)
    return [{
        "id": d.id, "domain_name": d.domain_name, "first_seen": d.first_seen, "last_seen": d.last_seen,
        "reputation_status": d.reputation_status, "browser_events": counts.get(d.id, 0),
        "max_risk_score": worst[d.id][0] if d.id in worst else None,
        "max_risk_level": worst[d.id][1] if d.id in worst else None,
    } for d in domains]


def list_domains(db: Session, reputation: str | None, limit: int, offset: int) -> tuple[list[dict], int]:
    query = select(Domain)
    if reputation:
        query = query.where(Domain.reputation_status == reputation)
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    domains = db.scalars(query.order_by(Domain.last_seen.desc(), Domain.id.desc()).limit(limit).offset(offset)).all()
    return _domain_rows(db, list(domains)), total


def domain_row(db: Session, domain: Domain) -> dict:
    return _domain_rows(db, [domain])[0]


def build_relationships(db: Session, simulated: bool | None, event_limit: int) -> dict:
    browser_query = select(BrowserEvent).order_by(BrowserEvent.timestamp.desc()).limit(event_limit)
    network_query = select(NetworkEvent).order_by(NetworkEvent.timestamp.desc()).limit(event_limit)
    if simulated is not None:
        browser_query = browser_query.where(BrowserEvent.is_simulated.is_(simulated))
        network_query = network_query.where(NetworkEvent.is_simulated.is_(simulated))
    browsers, networks = db.scalars(browser_query).all(), db.scalars(network_query).all()

    nodes: dict[str, dict] = {}
    edges: dict[tuple, dict] = {}
    domain_events: dict[str, set[tuple]] = defaultdict(set)  # host -> {("browser", id) | ("network", id)}

    def node(node_id: str, kind: str, label: str, is_sim: bool) -> None:
        existing = nodes.get(node_id)
        if existing is None:
            nodes[node_id] = {"id": node_id, "type": kind, "label": label, "simulated": is_sim, "events": 0,
                              "risk_level": None, "risk_score": None}
        elif not is_sim:
            existing["simulated"] = False  # a node is "simulated" only if ALL its evidence is

    def edge(a: str, b: str, kind: str, is_sim: bool) -> None:
        key = (a, b, kind)
        if key in edges:
            edges[key]["weight"] += 1
            edges[key]["simulated"] = edges[key]["simulated"] and is_sim
        else:
            edges[key] = {"source": a, "target": b, "kind": kind, "weight": 1, "simulated": is_sim}

    def host_node(host: str, is_sim: bool) -> str:
        host = host.lower()
        node_id = f"{'ip' if _is_ip(host) else 'domain'}:{host}"
        node(node_id, "ip" if _is_ip(host) else "domain", host, is_sim)
        return node_id

    for e in browsers:
        hops = [_host(h["origin"]) for h in (e.redirect_metadata or {}).get("hops", []) if h.get("origin")]
        chain = [*hops, _host(e.page_origin)]
        previous = None
        for host in chain:
            current = host_node(host, e.is_simulated)
            if previous and previous != current:
                edge(previous, current, "redirects_to", e.is_simulated)
            previous = current
        domain_events[_host(e.page_origin).lower()].add(("browser", e.id))

    for e in networks:
        dest = host_node(e.destination, e.is_simulated)
        domain_events[e.destination.lower()].add(("network", e.id))
        dns, tls = e.dns_metadata or {}, e.tls_metadata or {}
        query = host_node(dns["query"], e.is_simulated) if dns.get("query") else dest
        for answer in (dns.get("answers") or [])[:10]:
            target = host_node(answer, e.is_simulated)
            edge(query, target, "resolves_to" if _is_ip(answer) else "cname", e.is_simulated)
        if tls.get("cert_sha256"):
            cert_id = f"cert:{tls['cert_sha256'][:16]}"
            node(cert_id, "certificate", (tls.get("cert_subject") or tls["cert_sha256"][:16])[:60], e.is_simulated)
            edge(dest, cert_id, "presents_cert", e.is_simulated)
            for name in (tls.get("cert_san") or [])[:MAX_SAN_PER_CERT]:
                edge(cert_id, host_node(name.lstrip("*."), e.is_simulated), "cert_covers", e.is_simulated)

    # attach the worst rule-based risk to every host that has detections
    browser_ids = [i for kind, i in (x for s in domain_events.values() for x in s) if kind == "browser"]
    network_ids = [i for kind, i in (x for s in domain_events.values() for x in s) if kind == "network"]
    event_to_host = {(k, i): h for h, s in domain_events.items() for k, i in s}
    for kind, column, ids in (("browser", Detection.browser_event_id, browser_ids), ("network", Detection.network_event_id, network_ids)):
        if not ids:
            continue
        for event_id, level, score in db.execute(select(column, Detection.risk_level, Detection.risk_score).where(column.in_(ids))):
            host = event_to_host.get((kind, event_id))
            target = nodes.get(f"domain:{host}") or nodes.get(f"ip:{host}")
            if target is not None and (target["risk_score"] is None or score > target["risk_score"]):
                target["risk_level"], target["risk_score"] = level, score
    for host, events in domain_events.items():
        target = nodes.get(f"domain:{host}") or nodes.get(f"ip:{host}")
        if target is not None:
            target["events"] = len(events)

    truncated = len(nodes) > MAX_NODES
    if truncated:  # keep the most relevant nodes: highest risk, then most events
        keep = sorted(nodes.values(), key=lambda n: (-(n["risk_score"] or -1), -n["events"]))[:MAX_NODES]
        keep_ids = {n["id"] for n in keep}
        nodes = {i: nodes[i] for i in keep_ids}
        edges = {k: v for k, v in edges.items() if k[0] in keep_ids and k[1] in keep_ids}

    # infrastructure shared by several domains: one IP or certificate behind multiple names
    members: dict[str, set[str]] = defaultdict(set)
    for (a, b, kind), _ in edges.items():
        if kind == "resolves_to":
            members[b].add(a)
        elif kind == "cert_covers":
            members[a].add(b)
        elif kind == "presents_cert":
            members[b].add(a)
    shared = [{"node": k, "type": nodes[k]["type"], "label": nodes[k]["label"], "domains": sorted(nodes[d]["label"] for d in v if d in nodes)}
              for k, v in members.items() if k in nodes and len(v) >= 2]
    shared.sort(key=lambda s: -len(s["domains"]))
    return {
        "nodes": sorted(nodes.values(), key=lambda n: n["id"]),
        "edges": list(edges.values()),
        "shared_infrastructure": shared,
        "truncated": truncated,
        "evidence": {"browser_events": len(browsers), "network_events": len(networks)},
        "note": "Built only from stored evidence (DNS answers, certificates, redirect hops). Shared infrastructure is a lead for investigation, not proof of common ownership.",
    }
