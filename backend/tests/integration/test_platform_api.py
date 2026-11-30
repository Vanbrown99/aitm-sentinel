from app.models import Alert, BrowserEvent, Detection, Domain, ModelPerformance, Report
from tests.integration.test_detection_pipeline import ATTACK_HOST, attack_browser, attack_network


def run(client, headers, scenario_id):
    response = client.post("/api/lab/run", json={"scenario_id": scenario_id}, headers=headers)
    assert response.status_code == 200, response.text
    return response.json()


class TestLab:
    def test_lists_the_scenarios_required_by_the_specification(self, client, make_headers):
        scenarios = client.get("/api/lab/scenarios", headers=make_headers("viewer")).json()
        ids = {s["id"] for s in scenarios}
        assert {"legitimate_authentication", "domain_impersonation", "abnormal_redirects", "reverse_proxy_indicators",
                "unusual_tls_metadata", "abnormal_latency", "combined_indicators"} <= ids
        assert {"benign_vpn_latency", "benign_cdn_short_ttl"} <= ids
        assert {s["category"] for s in scenarios} == {"benign", "attack-like"}

    def test_permissions_and_errors(self, client, make_headers):
        viewer, analyst = make_headers("viewer"), make_headers("analyst")
        assert client.post("/api/lab/run", json={"scenario_id": "combined_indicators"}, headers=viewer).status_code == 403
        assert client.post("/api/lab/run", json={"scenario_id": "nope"}, headers=analyst).status_code == 404
        assert client.post("/api/lab/run", json={"scenario_id": "x", "extra": 1}, headers=analyst).status_code == 422
        assert client.get("/api/lab/scenarios").status_code == 401

    def test_everything_created_is_labelled_simulated(self, client, make_headers, db_session):
        body = run(client, make_headers("analyst"), "combined_indicators")
        assert body["simulated"] is True and "SIMULATED" in body["note"]
        assert db_session.query(BrowserEvent).filter(BrowserEvent.is_simulated.is_(False)).count() == 0
        from app.models import NetworkEvent
        assert db_session.query(NetworkEvent).filter(NetworkEvent.is_simulated.is_(False)).count() == 0
        for alert in db_session.query(Alert):
            assert alert.title.startswith("[SIMULATED]") and alert.is_simulated is True

    def test_benign_scenarios_stay_below_alert_level_and_attack_like_ones_rise(self, client, make_headers):
        headers = make_headers("analyst")
        final = {s["id"]: run(client, headers, s["id"])["final"] for s in client.get("/api/lab/scenarios", headers=headers).json()}
        benign = {k: v for k, v in final.items() if k in ("legitimate_authentication", "benign_vpn_latency", "benign_cdn_short_ttl")}
        assert all(v["risk_level"] == "low" and v["alert_id"] is None for v in benign.values()), benign
        assert final["combined_indicators"]["risk_level"] in ("high", "critical") and final["combined_indicators"]["alert_id"]
        attack_scores = {k: v["risk_score"] for k, v in final.items() if k not in benign}
        assert min(attack_scores.values()) > max(v["risk_score"] for v in benign.values()), (attack_scores, benign)

    def test_lab_data_does_not_invent_shared_infrastructure(self, client, make_headers):
        """Found in the browser check: all scenarios once shared one DNS answer, so the graph showed unrelated hosts as 'shared'."""
        headers = make_headers("analyst")
        for s in client.get("/api/lab/scenarios", headers=headers).json():
            run(client, headers, s["id"])
        graph = client.get("/api/threats/relationships", headers=headers).json()
        assert graph["shared_infrastructure"] == []
        ips = {}
        for edge in graph["edges"]:
            if edge["kind"] == "resolves_to":
                ips.setdefault(edge["target"], set()).add(edge["source"])
        assert all(len(domains) == 1 for domains in ips.values())

    def test_baseline_events_are_stored_but_not_analysed(self, client, make_headers):
        body = run(client, make_headers("analyst"), "abnormal_latency")
        assert [r["analyzed"] for r in body["results"]] == [False] * 4 + [True]
        assert body["final"]["risk_score"] > 0  # the ratio against the stored baseline fired

    def test_disabled_lab(self, client, make_headers, monkeypatch):
        from app.core.config import get_settings
        monkeypatch.setattr(get_settings(), "lab_enabled", False)
        assert client.get("/api/lab/scenarios", headers=make_headers("viewer")).status_code == 403


class TestThreats:
    def seed(self, client, headers):
        for host, ip in (("login.rnicrosoft-secure.example", "198.51.100.20"), ("account.rnicrosoft-verify.example", "198.51.100.20")):
            client.post("/api/events/network", headers=headers, json=attack_network(destination=host, **{
                "dns_metadata": {"query": host, "answers": [ip], "ttl": 30},
                "tls_metadata": {"version": "TLS1.2", "sni": host, "cert_sha256": "ab" * 32, "cert_subject": "CN=shared.example",
                                 "cert_san": [host, "*.shared.example"]}}))
        client.post("/api/events/browser", headers=headers, json=attack_browser())

    def test_relationship_graph_is_built_from_stored_evidence(self, client, make_headers):
        headers = make_headers("analyst")
        self.seed(client, headers)
        graph = client.get("/api/threats/relationships", headers=headers).json()
        ids = {n["id"] for n in graph["nodes"]}
        assert {"domain:login.rnicrosoft-secure.example", "ip:198.51.100.20", f"cert:{'ab' * 8}", "domain:redir.example.net"} <= ids
        kinds = {(e["source"], e["target"], e["kind"]) for e in graph["edges"]}
        assert ("domain:login.rnicrosoft-secure.example", "ip:198.51.100.20", "resolves_to") in kinds
        assert ("domain:login.rnicrosoft-secure.example", f"cert:{'ab' * 8}", "presents_cert") in kinds
        assert ("domain:redir.example.net", "domain:stage.third.example", "redirects_to") in kinds
        assert graph["evidence"] == {"browser_events": 1, "network_events": 2} and "proof" in graph["note"]
        assert all(n["simulated"] for n in graph["nodes"]) and all(e["simulated"] for e in graph["edges"])

    def test_shared_infrastructure_and_risk_are_reported(self, client, make_headers):
        headers = make_headers("analyst")
        self.seed(client, headers)
        graph = client.get("/api/threats/relationships", headers=headers).json()
        shared = {s["node"]: s["domains"] for s in graph["shared_infrastructure"]}
        assert shared["ip:198.51.100.20"] == ["account.rnicrosoft-verify.example", "login.rnicrosoft-secure.example"]
        node = next(n for n in graph["nodes"] if n["id"] == "domain:login.rnicrosoft-secure.example")
        detections = client.get("/api/detection/results?limit=200", headers=headers).json()["items"]
        worst = max(d["risk_score"] for d in detections if "login.rnicrosoft-secure.example" in d["subject"])
        assert node["risk_score"] == worst and node["risk_level"] is not None and node["events"] >= 1

    def test_simulated_filter_and_empty_graph(self, client, make_headers):
        headers = make_headers("analyst")
        empty = client.get("/api/threats/relationships", headers=headers).json()
        assert empty["nodes"] == [] and empty["edges"] == []
        self.seed(client, headers)
        assert client.get("/api/threats/relationships?simulated=false", headers=headers).json()["nodes"] == []
        assert client.get("/api/threats/relationships?simulated=true", headers=headers).json()["nodes"]
        assert client.get("/api/threats/relationships?event_limit=1", headers=headers).status_code == 422

    def test_domain_list_and_reputation_triage(self, client, make_headers, db_session):
        analyst, viewer = make_headers("analyst"), make_headers("viewer")
        before = client.post("/api/events/browser", headers=analyst, json=attack_browser()).json()
        page = client.get("/api/threats", headers=viewer).json()
        row = next(d for d in page["items"] if d["domain_name"] == ATTACK_HOST)
        assert row["browser_events"] == 1 and row["reputation_status"] == "unknown" and row["max_risk_level"] is not None
        assert client.patch(f"/api/threats/{row['id']}", json={"reputation_status": "malicious"}, headers=viewer).status_code == 403
        updated = client.patch(f"/api/threats/{row['id']}", json={"reputation_status": "malicious"}, headers=analyst).json()
        assert updated["reputation_status"] == "malicious" and updated["browser_events"] == 1
        assert client.patch(f"/api/threats/{row['id']}", json={"reputation_status": "bogus"}, headers=analyst).status_code == 422
        assert client.patch("/api/threats/9999", json={"reputation_status": "trusted"}, headers=analyst).status_code == 404
        only = client.get("/api/threats?reputation=malicious", headers=viewer).json()
        assert [d["domain_name"] for d in only["items"]] == [ATTACK_HOST]
        # a triage label must not change scoring
        again = client.post("/api/events/browser", headers=analyst, json=attack_browser()).json()
        assert again["detection"]["risk_score"] == before["detection"]["risk_score"]


class TestReports:
    def seeded(self, client, headers):
        client.post("/api/events/network", json=attack_network(), headers=headers)
        client.post("/api/events/browser", json=attack_browser(), headers=headers)

    def test_generate_list_and_download_each_format(self, client, make_headers, tmp_path, monkeypatch):
        from app.core.config import get_settings
        monkeypatch.setattr(get_settings(), "reports_dir", str(tmp_path / "reports"))
        analyst, viewer = make_headers("analyst"), make_headers("viewer")
        self.seeded(client, analyst)
        files = {}
        for kind in ("summary_pdf", "detections_csv", "evidence_json"):
            created = client.post("/api/reports/generate", json={"report_type": kind, "days": 7}, headers=analyst)
            assert created.status_code == 201, created.text
            download = client.get(f"/api/reports/{created.json()['id']}/download", headers=viewer)
            assert download.status_code == 200
            files[kind] = download
        assert files["summary_pdf"].content.startswith(b"%PDF") and files["summary_pdf"].headers["content-type"] == "application/pdf"
        csv_text = files["detections_csv"].text
        assert csv_text.splitlines()[0].startswith("detection_id,created_at") and "SIMULATED" in csv_text
        import json
        document = json.loads(files["evidence_json"].text)
        assert "SYNTHETIC" in document["disclaimer"] and len(document["detections"]) == 2
        assert document["detections"][0]["data_source"] == "SIMULATED"
        assert document["detections"][0]["event_evidence"]
        listing = client.get("/api/reports", headers=viewer).json()
        assert listing["total"] == 3 and "file_path" not in listing["items"][0]

    def test_include_simulated_false_excludes_lab_records(self, client, make_headers, tmp_path, monkeypatch):
        from app.core.config import get_settings
        monkeypatch.setattr(get_settings(), "reports_dir", str(tmp_path / "reports"))
        analyst = make_headers("analyst")
        self.seeded(client, analyst)
        report = client.post("/api/reports/generate", json={"report_type": "detections_csv", "include_simulated": False}, headers=analyst).json()
        rows = client.get(f"/api/reports/{report['id']}/download", headers=analyst).text.strip().splitlines()
        assert len(rows) == 1  # header only: every stored detection is simulated

    def test_permissions_and_validation(self, client, make_headers, tmp_path, monkeypatch):
        from app.core.config import get_settings
        monkeypatch.setattr(get_settings(), "reports_dir", str(tmp_path / "reports"))
        viewer, analyst = make_headers("viewer"), make_headers("analyst")
        body = {"report_type": "summary_pdf"}
        assert client.post("/api/reports/generate", json=body, headers=viewer).status_code == 403
        assert client.post("/api/reports/generate", json=body).status_code == 401
        assert client.post("/api/reports/generate", json={"report_type": "exe"}, headers=analyst).status_code == 422
        assert client.post("/api/reports/generate", json={"report_type": "summary_pdf", "days": 1000}, headers=analyst).status_code == 422
        assert client.get("/api/reports/999/download", headers=viewer).status_code == 404

    def test_tampered_report_rows_cannot_read_arbitrary_files(self, client, make_headers, db_session, tmp_path, monkeypatch):
        from app.core.config import get_settings
        reports_dir = tmp_path / "reports"
        reports_dir.mkdir()
        (tmp_path / "secret.txt").write_text("top secret")
        monkeypatch.setattr(get_settings(), "reports_dir", str(reports_dir))
        viewer = make_headers("viewer")
        for name in ("../secret.txt", "..\\secret.txt", str(tmp_path / "secret.txt")):
            row = Report(report_type="evidence_json", file_path=name)
            db_session.add(row)
            db_session.commit()
            response = client.get(f"/api/reports/{row.id}/download", headers=viewer)
            assert response.status_code == 404 and "top secret" not in response.text, name

    def test_markup_and_formulas_in_text_cannot_break_or_poison_reports(self, client, make_headers, db_session, tmp_path, monkeypatch):
        from app.core.config import get_settings
        from app.models import NetworkEvent
        monkeypatch.setattr(get_settings(), "reports_dir", str(tmp_path / "reports"))
        analyst = make_headers("analyst")
        event = NetworkEvent(source="10.0.0.1", destination="x.example", protocol="TLS", is_simulated=False)
        db_session.add(event)
        db_session.commit()
        db_session.add(Detection(network_event_id=event.id, risk_score=80, risk_level="critical", explanation={
            "summary": "=HYPERLINK(\"http://evil\") <b>unclosed & <script>alert(1)</script>",
            "indicators": [{"indicator": "x", "points": 5, "reasons": ["<i>broken"]}]}))
        db_session.commit()
        for kind in ("summary_pdf", "detections_csv"):
            response = client.post("/api/reports/generate", json={"report_type": kind}, headers=analyst)
            assert response.status_code == 201, response.text
        csv_report = client.get("/api/reports", headers=analyst).json()["items"][0]
        text = client.get(f"/api/reports/{csv_report['id']}/download", headers=analyst).text
        assert "'=HYPERLINK" in text

    def test_csv_guard_unit(self):
        from app.services.report_service import _csv_safe
        assert [_csv_safe(v) for v in ("=1+1", "+cmd", "-2", "@x", "ok", None)] == ["'=1+1", "'+cmd", "'-2", "'@x", "ok", ""]


class TestSystemSettings:
    def test_admin_only_and_never_exposes_secrets(self, client, make_headers):
        assert client.get("/api/system/settings", headers=make_headers("analyst")).status_code == 403
        admin = make_headers("admin")
        response = client.get("/api/system/settings", headers=admin)
        assert response.status_code == 200
        data = response.json()
        from app.core.config import get_settings
        assert get_settings().secret_key not in response.text
        assert "secret_key" not in data and "database_url" not in data and "sqlite://" not in response.text
        assert data["database_dialect"] == "sqlite" and sum(data["detection"]["weights"].values()) == 100
