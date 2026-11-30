"""One realistic workflow through EVERY module: accounts and roles -> browser telemetry (extension payload) -> PCAP analysis
-> correlation -> ML training and advisory scores -> lab simulation -> live push -> alerts -> investigation -> threat graph
-> reports -> dashboard numbers. Each step asserts consistency with the previous ones."""
import json
from pathlib import Path

from app.core.config import PROJECT_ROOT
from tests.integration.test_detection_pipeline import ATTACK_HOST

FIXTURE = PROJECT_ROOT / "extension" / "tests" / "fixtures" / "browser_event_payload.json"
OCTET = "application/octet-stream"
PCAP_TIME = "2025-06-01T12:00:05+00:00"


def test_full_workflow(client, make_headers, lab_pcaps, tmp_path, monkeypatch):
    from app.core.config import get_settings
    monkeypatch.setattr(get_settings(), "reports_dir", str(tmp_path / "reports"))

    admin = make_headers("admin")

    # 1. accounts and roles: self-registration is read-only; only an admin can promote
    carol = client.post("/api/auth/register", json={"username": "carol", "email": "carol@example.com", "password": "a-long-password-1"}).json()
    token = client.post("/api/auth/login", json={"username": "carol", "password": "a-long-password-1"}).json()["access_token"]
    carol_headers = {"Authorization": f"Bearer {token}"}
    assert carol["role"] == "viewer"
    assert client.post("/api/events/browser", json=json.loads(FIXTURE.read_text()), headers=carol_headers).status_code == 403
    assert client.patch(f"/api/auth/users/{carol['id']}", json={"role": "analyst"}, headers=admin).status_code == 200

    # 2. the browser extension reports a page (the exact payload its tests assert it builds)
    browser = client.post("/api/events/browser", json=json.loads(FIXTURE.read_text()), headers=carol_headers).json()
    assert browser["detection_status"] == "completed" and browser["detection"]["model_prediction"] is None  # no model yet
    assert browser["detection"]["explanation"]["ml"] == {"status": "no_active_model"}
    assert browser["is_simulated"] is False and browser["redirect_count"] == 2

    # 3. offline PCAP analysis of the same infrastructure; REAL (not simulated) data, so it may correlate with real browser events
    upload = client.post("/api/network/pcap", headers=carol_headers, data={"simulated": "false"},
                         files={"file": ("x.pcap", (lab_pcaps / "impersonation_fresh_cert.pcap").read_bytes(), OCTET)}).json()
    assert upload["ingested"] == 1 and upload["simulated"] is False
    network_id = upload["results"][0]["event_id"]
    correlated = client.post("/api/events/browser", headers=carol_headers, json={
        "page_origin": f"https://{ATTACK_HOST}/signin", "timestamp": PCAP_TIME,
        "redirect_chain": [{"origin": "https://redir.example.net", "kind": "http"}, {"origin": "https://stage.third.example", "kind": "javascript"},
                           {"origin": "https://track.other.example", "kind": "http"}]}).json()
    explanation = correlated["detection"]["explanation"]
    assert explanation["correlated_events"]["network"] == [network_id] and explanation["coverage"] > 0.7
    assert correlated["detection"]["risk_score"] > upload["results"][0]["risk_score"]

    # 4. an admin trains the models; later detections carry an advisory ML probability kept apart from the rule score
    trained = client.post("/api/ml/train", json={"seed": 5, "samples_per_family": 50}, headers=admin)
    assert trained.status_code == 200 and trained.json()["activated"] is True
    predicted = client.post("/api/ml/predict", json={"event_type": "browser", "event_id": correlated["id"]}, headers=carol_headers).json()
    assert predicted["rule_score"] == correlated["detection"]["risk_score"] and 0 <= predicted["ml"]["rf_probability"] <= 1

    # 5. a live dashboard session receives the lab simulation as it happens
    admin_token = admin["Authorization"].split(" ", 1)[1]
    with client.websocket_connect("/ws/live") as ws:
        ws.send_json({"type": "auth", "token": admin_token})
        assert ws.receive_json()["type"] == "ready"
        lab = client.post("/api/lab/run", json={"scenario_id": "combined_indicators"}, headers=carol_headers).json()
        pushed = [ws.receive_json() for _ in range(len(lab["results"]))]
    assert all(m["type"] == "detection" and m["data"]["is_simulated"] is True for m in pushed)
    assert lab["simulated"] is True and lab["final"]["risk_level"] in ("high", "critical") and lab["final"]["alert_id"]
    assert lab["final"]["model_prediction"] is not None  # the active model scored it

    # 6. alerts -> acknowledge -> investigation -> notes (stored as text, never interpreted)
    alert = client.get(f"/api/alerts/{lab['final']['alert_id']}", headers=carol_headers).json()
    assert alert["title"].startswith("[SIMULATED]") and alert["is_simulated"] is True
    assert client.patch(f"/api/alerts/{alert['id']}", json={"status": "acknowledged"}, headers=carol_headers).json()["status"] == "acknowledged"
    investigation = client.post("/api/investigations", json={"alert_id": alert["id"], "analyst_notes": "<b>checked</b>"}, headers=carol_headers).json()
    done = client.patch(f"/api/investigations/{investigation['id']}", json={"investigation_status": "closed"}, headers=carol_headers).json()
    assert done["investigation_status"] == "closed" and done["analyst_notes"] == "<b>checked</b>"

    # 7. the infrastructure graph links the browser redirects and the network evidence (real and simulated, labelled)
    graph = client.get("/api/threats/relationships", headers=carol_headers).json()
    kinds = {e["kind"] for e in graph["edges"]}
    assert {"redirects_to", "resolves_to", "presents_cert"} <= kinds
    host_node = next(n for n in graph["nodes"] if n["id"] == f"domain:{ATTACK_HOST}")
    assert host_node["simulated"] is False  # real evidence exists for this host as well as simulated
    real_only = client.get("/api/threats/relationships?simulated=false", headers=carol_headers).json()
    assert real_only["nodes"] and all(n["simulated"] is False for n in real_only["nodes"])

    # 8. reports label real and simulated records separately and can exclude the lab entirely
    csv_id = client.post("/api/reports/generate", json={"report_type": "detections_csv"}, headers=carol_headers).json()["id"]
    rows = client.get(f"/api/reports/{csv_id}/download", headers=carol_headers).text.splitlines()[1:]
    assert any(",real," in r for r in rows) and any(",SIMULATED," in r for r in rows)
    real_id = client.post("/api/reports/generate", json={"report_type": "detections_csv", "include_simulated": False}, headers=carol_headers).json()["id"]
    real_rows = client.get(f"/api/reports/{real_id}/download", headers=carol_headers).text.splitlines()[1:]
    assert real_rows and all(",real," in r and "SIMULATED" not in r for r in real_rows)
    pdf = client.post("/api/reports/generate", json={"report_type": "summary_pdf"}, headers=carol_headers).json()["id"]
    assert client.get(f"/api/reports/{pdf}/download", headers=carol_headers).content.startswith(b"%PDF")

    # 9. dashboard numbers are exactly what the lists contain (no hard-coded or invented values)
    overview = client.get("/api/dashboard/overview", headers=carol_headers).json()
    events = client.get("/api/events?limit=200", headers=carol_headers).json()
    detections = client.get("/api/detection/results?limit=200", headers=carol_headers).json()
    assert overview["browser_events"] + overview["network_events"] == events["total"]
    assert overview["simulated_events"] == client.get("/api/events?simulated=true&limit=200", headers=carol_headers).json()["total"]
    assert overview["detections"] == detections["total"] == sum(overview["detections_by_risk_level"].values())
    open_alerts = client.get("/api/alerts?status=open", headers=carol_headers).json()["total"]
    assert overview["open_alerts"] == open_alerts == sum(overview["alerts_by_severity"].values())
    assert detections["items"][0]["subject"] and all("is_simulated" in d for d in detections["items"])
    stats = client.get("/api/dashboard/statistics?days=90", headers=carol_headers).json()
    assert sum(d["network_events"] for d in stats["events_per_day"]) <= overview["network_events"]  # the PCAP event is dated 2025

    # 10. access control still holds everywhere after all of the above
    viewer = make_headers("viewer")
    for method, path, body in (("post", "/api/lab/run", {"scenario_id": "combined_indicators"}), ("post", "/api/reports/generate", {"report_type": "summary_pdf"}),
                               ("post", "/api/ml/train", {}), ("post", "/api/investigations", {"alert_id": 1}), ("get", "/api/system/settings", None)):
        response = getattr(client, method)(path, headers=viewer, **({"json": body} if body is not None else {}))
        assert response.status_code == 403, path
    assert client.patch(f"/api/auth/users/{carol['id']}", json={"is_active": False}, headers=admin).status_code == 200
    assert client.get("/api/dashboard/overview", headers=carol_headers).status_code == 401  # deactivation takes effect at once
