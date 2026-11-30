from datetime import datetime, timedelta, timezone

from app.models import Alert, Detection

ATTACK_HOST = "login.rnicrosoft-secure.example"


def now():
    return datetime.now(timezone.utc)


def attack_network(**extra):
    return {
        "source": "10.0.0.5", "destination": ATTACK_HOST, "protocol": "TLS", "latency": 700, "is_simulated": True,
        "tls_metadata": {
            "version": "TLS1.0", "sni": ATTACK_HOST, "cert_self_signed": True,
            "cert_not_before": (now() - timedelta(hours=8)).isoformat(),
            "cert_not_after": (now() + timedelta(days=80)).isoformat(),
        },
        "dns_metadata": {"query": ATTACK_HOST, "answers": ["203.0.113.50"], "ttl": 30},
    } | extra


def attack_browser(**extra):
    return {
        "page_origin": f"https://{ATTACK_HOST}/signin?session=NOT_STORED", "is_simulated": True,
        "redirect_chain": [
            {"origin": "https://redir.example.net/r", "status_code": 302, "kind": "http"},
            {"origin": "https://stage.third.example/x", "status_code": 302, "kind": "http"},
            {"origin": f"https://{ATTACK_HOST}/signin", "status_code": 200, "kind": "meta"},
        ],
    } | extra


class TestIngestionRunsDetection:
    def test_benign_official_page_is_low_with_no_alert(self, client, make_headers):
        headers = make_headers("analyst")
        body = client.post("/api/events/browser", json={"page_origin": "https://login.microsoftonline.com/common"}, headers=headers).json()
        assert body["detection_status"] == "completed"
        assert body["detection"]["risk_level"] == "low" and body["alert_id"] is None
        assert body["detection"]["model_prediction"] is None

    def test_attack_like_browser_event_alone_has_limited_confidence(self, client, make_headers):
        body = client.post("/api/events/browser", json=attack_browser(), headers=make_headers("analyst")).json()
        detection = body["detection"]
        assert detection["risk_level"] in ("moderate", "high", "critical")
        assert detection["confidence"] < 0.6
        assert any("rnicrosoft" in r for i in detection["explanation"]["indicators"] for r in i["reasons"])

    def test_analyze_false_skips_detection(self, client, make_headers):
        body = client.post("/api/events/browser?analyze=false", json=attack_browser(), headers=make_headers("analyst")).json()
        assert body["detection_status"] == "skipped" and body["detection"] is None

    def test_detection_failure_does_not_lose_the_event(self, client, make_headers, monkeypatch):
        def boom(*args, **kwargs):
            raise RuntimeError("engine exploded")

        monkeypatch.setattr("app.services.detection_service.analyze_event", boom)
        headers = make_headers("analyst")
        response = client.post("/api/events/browser", json=attack_browser(), headers=headers)
        assert response.status_code == 201 and response.json()["detection_status"] == "failed"
        assert client.get(f"/api/events/browser/{response.json()['id']}", headers=headers).status_code == 200


class TestCorrelation:
    def test_network_then_browser_event_are_correlated_and_raise_the_score(self, client, make_headers):
        headers = make_headers("analyst")
        net = client.post("/api/events/network", json=attack_network(), headers=headers).json()
        net_only = net["detection"]
        browser = client.post("/api/events/browser", json=attack_browser(), headers=headers).json()
        combined = browser["detection"]

        assert combined["explanation"]["correlated_events"]["network"] == [net["id"]]
        assert combined["explanation"]["coverage"] == 1.0
        assert combined["risk_score"] > net_only["risk_score"]
        assert combined["risk_level"] in ("high", "critical")
        assert combined["confidence"] > net_only["confidence"]

    def test_simulated_and_real_events_are_never_correlated(self, client, make_headers):
        headers = make_headers("analyst")
        client.post("/api/events/network", json=attack_network(), headers=headers)
        real_browser = client.post("/api/events/browser", json=attack_browser(is_simulated=False), headers=headers).json()
        assert real_browser["detection"]["explanation"]["correlated_events"]["network"] == []

    def test_events_outside_the_time_window_are_not_correlated(self, client, make_headers):
        headers = make_headers("analyst")
        old = (now() - timedelta(hours=3)).isoformat()
        client.post("/api/events/network", json=attack_network(timestamp=old), headers=headers)
        browser = client.post("/api/events/browser", json=attack_browser(), headers=headers).json()
        assert browser["detection"]["explanation"]["correlated_events"]["network"] == []

    def test_network_analysis_finds_matching_browser_event_and_marks_event_analyzed(self, client, make_headers):
        headers = make_headers("analyst")
        browser = client.post("/api/events/browser?analyze=false", json=attack_browser(), headers=headers).json()
        net = client.post("/api/events/network", json=attack_network(), headers=headers).json()
        assert net["detection"]["explanation"]["correlated_events"]["browser"] == [browser["id"]]
        assert client.get(f"/api/events/network/{net['id']}", headers=headers).json()["event_status"] == "analyzed"

    def test_latency_baseline_from_earlier_events(self, client, make_headers):
        headers = make_headers("analyst")
        for minutes in (60, 50, 40):
            client.post("/api/events/network?analyze=false", headers=headers, json={
                "source": "10.0.0.5", "destination": "app.example.org", "protocol": "TCP", "latency": 50,
                "timestamp": (now() - timedelta(minutes=minutes)).isoformat()})
        slow = client.post("/api/events/network", headers=headers, json={
            "source": "10.0.0.5", "destination": "app.example.org", "protocol": "TCP", "latency": 400}).json()
        explanation = slow["detection"]["explanation"]
        assert explanation["baseline_latency_ms"] == 50
        connection = next(i for i in explanation["indicators"] if i["indicator"] == "connection_behavior")
        assert connection["points"] > 0 and "usual" in connection["reasons"][0]


class TestAlerts:
    def test_high_risk_creates_labelled_alert_and_dedupes(self, client, make_headers, db_session):
        headers = make_headers("analyst")
        client.post("/api/events/network", json=attack_network(), headers=headers)
        first = client.post("/api/events/browser", json=attack_browser(), headers=headers).json()
        assert first["alert_id"] is not None
        alert = client.get(f"/api/alerts/{first['alert_id']}", headers=headers).json()
        assert alert["title"].startswith("[SIMULATED]") and alert["severity"] == first["detection"]["risk_level"]

        again = client.post("/api/detection/analyze", json={"event_type": "browser", "event_id": first["id"]}, headers=headers).json()
        assert again["alert_id"] == first["alert_id"] and again["alert_deduplicated"] is True
        assert db_session.query(Alert).count() == 1
        assert db_session.query(Detection).count() == 3  # two ingestions + one re-analysis

    def test_alert_not_created_below_configured_level(self, client, make_headers, db_session):
        headers = make_headers("analyst")
        body = client.post("/api/events/network", headers=headers, json={
            "source": "10.0.0.5", "destination": "app.example.org", "protocol": "TCP", "latency": 300}).json()
        assert body["detection"]["risk_level"] == "low" and body["alert_id"] is None
        assert db_session.query(Alert).count() == 0


class TestAnalyzeAndConfigEndpoints:
    def test_permissions_and_validation(self, client, make_headers):
        viewer, analyst = make_headers("viewer"), make_headers("analyst")
        body = {"event_type": "browser", "event_id": 1}
        assert client.post("/api/detection/analyze", json=body, headers=viewer).status_code == 403
        assert client.post("/api/detection/analyze", json=body).status_code == 401
        assert client.post("/api/detection/analyze", json=body, headers=analyst).status_code == 404
        assert client.post("/api/detection/analyze", json={"event_type": "other", "event_id": 1}, headers=analyst).status_code == 422
        assert client.post("/api/detection/analyze", json={"event_type": "browser", "event_id": 0}, headers=analyst).status_code == 422

    def test_detection_detail_exposes_explanation(self, client, make_headers):
        headers = make_headers("analyst")
        created = client.post("/api/events/browser", json=attack_browser(), headers=headers).json()
        detail = client.get(f"/api/detection/{created['detection']['id']}", headers=headers).json()
        explanation = detail["explanation"]
        assert explanation["score_type"] == "rule_based_suspicion_score"
        assert explanation["recommended_actions"] and explanation["notes"]
        assert [i["indicator"] for i in explanation["indicators"]][0] == "domain_similarity"

    def test_config_endpoint_readable_by_any_user(self, client, make_headers):
        config = client.get("/api/detection/config", headers=make_headers("viewer")).json()
        assert sum(config["weights"].values()) == 100
        assert config["level_thresholds"] == {"moderate": 25, "high": 50, "critical": 75}
        assert client.get("/api/detection/config").status_code == 401
