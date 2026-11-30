from app.models import Alert, Detection

BROWSER = {
    "page_origin": "https://login.example.com/oauth2/authorize?code=SHOULD_NOT_BE_STORED",
    "redirect_chain": [
        {"origin": "https://hop1.example.net/r?token=ABC", "status_code": 302, "kind": "http"},
        {"origin": "https://login.example.com/start", "status_code": 200},
    ],
}
NETWORK = {
    "source": "10.0.0.5",
    "destination": "login.example.com",
    "protocol": "TLS",
    "latency": 42.0,
    "tls_metadata": {"version": "TLS1.3", "sni": "login.example.com", "ja3": "b" * 32},
    "dns_metadata": {"query": "login.example.com", "answers": ["203.0.113.7"], "ttl": 60},
    "is_simulated": True,
}


class TestBrowserIngestion:
    def test_stores_origin_only_and_hop_domains(self, client, make_headers):
        headers = make_headers("analyst")
        response = client.post("/api/events/browser", json=BROWSER, headers=headers)
        assert response.status_code == 201
        body = response.json()
        assert body["page_origin"] == "https://login.example.com"
        assert body["redirect_count"] == 2
        assert "SHOULD_NOT_BE_STORED" not in response.text and "ABC" not in response.text

        fetched = client.get(f"/api/events/browser/{body['id']}", headers=headers).json()
        assert fetched["redirect_metadata"]["hops"][0]["origin"] == "https://hop1.example.net"

    def test_sensitive_fields_rejected(self, client, make_headers):
        headers = make_headers("analyst")
        for field in ("cookie", "password", "authorization", "form_data"):
            response = client.post("/api/events/browser", json={"page_origin": "https://example.com", field: "x"}, headers=headers)
            assert response.status_code == 422, field

    def test_viewer_cannot_ingest_and_anonymous_neither(self, client, make_headers):
        assert client.post("/api/events/browser", json=BROWSER, headers=make_headers("viewer")).status_code == 403
        assert client.post("/api/events/browser", json=BROWSER).status_code == 401


class TestNetworkIngestion:
    def test_ingest_and_fetch(self, client, make_headers):
        headers = make_headers("analyst")
        created = client.post("/api/events/network", json=NETWORK, headers=headers)
        assert created.status_code == 201
        body = created.json()
        assert body["is_simulated"] is True and body["event_status"] == "observed"
        assert client.get(f"/api/events/network/{body['id']}", headers=headers).json()["tls_metadata"]["ja3"] == "b" * 32

    def test_invalid_metadata_rejected(self, client, make_headers):
        headers = make_headers("analyst")
        for bad in ({"protocol": "FTP"}, {"latency": -5}, {"tls_metadata": {"ja3": "zz"}}):
            assert client.post("/api/events/network", json=NETWORK | bad, headers=headers).status_code == 422

    def test_missing_event_404(self, client, make_headers):
        assert client.get("/api/events/network/999", headers=make_headers("viewer")).status_code == 404


class TestEventListing:
    def test_merged_listing_filters_and_pagination(self, client, make_headers):
        headers = make_headers("analyst")
        client.post("/api/events/browser", json=BROWSER, headers=headers)
        client.post("/api/events/network", json=NETWORK, headers=headers)

        everything = client.get("/api/events", headers=headers).json()
        assert everything["total"] == 2 and {e["event_type"] for e in everything["items"]} == {"browser", "network"}

        simulated = client.get("/api/events?simulated=true", headers=headers).json()
        assert [e["event_type"] for e in simulated["items"]] == ["network"]
        real = client.get("/api/events?simulated=false", headers=headers).json()
        assert [e["event_type"] for e in real["items"]] == ["browser"]

        page = client.get("/api/events?limit=1&offset=1", headers=headers).json()
        assert page["total"] == 2 and len(page["items"]) == 1

    def test_bad_query_parameters_rejected(self, client, make_headers):
        headers = make_headers("viewer")
        assert client.get("/api/events?limit=0", headers=headers).status_code == 422
        assert client.get("/api/events?limit=1000", headers=headers).status_code == 422
        assert client.get("/api/events?event_type=other", headers=headers).status_code == 422

    def test_sql_injection_attempt_is_harmless(self, client, make_headers):
        headers = make_headers("viewer")
        assert client.get("/api/events?event_type=browser'; DROP TABLE users;--", headers=headers).status_code == 422
        assert client.get("/api/auth/me", headers=headers).status_code == 200


class TestDashboardAlertsInvestigations:
    def _seed(self, client, make_headers, db_session):
        analyst = make_headers("analyst")
        event_id = client.post("/api/events/browser?analyze=false", json=BROWSER, headers=analyst).json()["id"]
        detection = Detection(browser_event_id=event_id, risk_score=80, risk_level="critical", explanation=["demo evidence"])
        db_session.add(detection)
        db_session.commit()
        alert = Alert(detection_id=detection.id, title="Test alert", severity="critical")
        db_session.add(alert)
        db_session.commit()
        return analyst, detection, alert

    def test_overview_reflects_database(self, client, make_headers, db_session):
        analyst, _, _ = self._seed(client, make_headers, db_session)
        client.post("/api/events/network?analyze=false", json=NETWORK, headers=analyst)
        data = client.get("/api/dashboard/overview", headers=analyst).json()
        assert data["browser_events"] == 1 and data["network_events"] == 1
        assert data["simulated_events"] == 1
        assert data["detections"] == 1 and data["open_alerts"] == 1
        assert data["alerts_by_severity"]["critical"] == 1
        assert data["detections_by_risk_level"] == {"low": 0, "moderate": 0, "high": 0, "critical": 1}

    def test_empty_database_gives_zeros_not_fake_data(self, client, make_headers):
        data = client.get("/api/dashboard/overview", headers=make_headers("viewer")).json()
        assert data["browser_events"] == data["network_events"] == data["detections"] == data["open_alerts"] == 0
        assert data["last_event_at"] is None

    def test_statistics(self, client, make_headers, db_session):
        analyst, _, _ = self._seed(client, make_headers, db_session)
        stats = client.get("/api/dashboard/statistics?days=3", headers=analyst).json()
        assert len(stats["events_per_day"]) == 3
        assert sum(d["browser_events"] for d in stats["events_per_day"]) == 1
        assert stats["top_domains"][0] == {"domain_name": "login.example.com", "events": 1}
        assert client.get("/api/dashboard/statistics?days=0", headers=analyst).status_code == 422

    def test_detection_endpoints(self, client, make_headers, db_session):
        analyst, detection, _ = self._seed(client, make_headers, db_session)
        one = client.get(f"/api/detection/{detection.id}", headers=analyst).json()
        assert one["risk_level"] == "critical" and one["event_type"] == "browser"
        assert one["model_prediction"] is None  # rule score and ML probability are separate
        assert client.get("/api/detection/results?risk_level=low", headers=analyst).json()["total"] == 0
        assert client.get("/api/detection/results?risk_level=critical", headers=analyst).json()["total"] == 1
        assert client.get("/api/detection/999", headers=analyst).status_code == 404

    def test_alert_workflow_and_permissions(self, client, make_headers, db_session):
        analyst, _, alert = self._seed(client, make_headers, db_session)
        viewer = make_headers("viewer")
        assert client.patch(f"/api/alerts/{alert.id}", json={"status": "resolved"}, headers=viewer).status_code == 403
        assert client.patch(f"/api/alerts/{alert.id}", json={"status": "bogus"}, headers=analyst).status_code == 422
        updated = client.patch(f"/api/alerts/{alert.id}", json={"status": "false_positive"}, headers=analyst)
        assert updated.status_code == 200 and updated.json()["status"] == "false_positive"
        assert client.get("/api/alerts?status=open", headers=viewer).json()["total"] == 0
        assert client.get("/api/alerts?status=false_positive", headers=viewer).json()["total"] == 1
        assert client.get(f"/api/alerts/{alert.id}", headers=viewer).json()["title"] == "Test alert"
        assert client.get("/api/alerts/999", headers=viewer).status_code == 404

    def test_investigation_lifecycle(self, client, make_headers, db_session):
        analyst, _, alert = self._seed(client, make_headers, db_session)
        created = client.post("/api/investigations", json={"alert_id": alert.id, "analyst_notes": "<script>x</script>"}, headers=analyst)
        assert created.status_code == 201
        assert created.json()["analyst_notes"] == "<script>x</script>"  # stored verbatim; the dashboard must escape on output
        inv_id = created.json()["id"]
        updated = client.patch(f"/api/investigations/{inv_id}", json={"investigation_status": "closed"}, headers=analyst)
        assert updated.json()["investigation_status"] == "closed"
        assert client.get("/api/investigations", headers=analyst).json()["total"] == 1
        assert client.post("/api/investigations", json={"alert_id": 999}, headers=analyst).status_code == 404
