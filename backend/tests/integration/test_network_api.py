import glob
import tempfile

from app.core.config import get_settings
from app.models import Alert, NetworkEvent

OCTET = "application/octet-stream"


def upload(client, folder, name, headers, **form):
    data = (folder / f"{name}.pcap").read_bytes()
    return client.post("/api/network/pcap", files={"file": (f"{name}.pcap", data, OCTET)}, data=form, headers=headers)


def result(body):
    assert body["ingested"] == 1, body
    return body["results"][0]


class TestAccess:
    def test_requires_analyst(self, client, make_headers, lab_pcaps):
        data = (lab_pcaps / "legitimate_auth_tls12.pcap").read_bytes()
        files = {"file": ("x.pcap", data, OCTET)}
        assert client.post("/api/network/pcap", files=files).status_code == 401
        assert client.post("/api/network/pcap", files=files, headers=make_headers("viewer")).status_code == 403
        assert client.get("/api/network/overview").status_code == 401


class TestUpload:
    def test_legitimate_capture_scores_low_without_alert(self, client, make_headers, lab_pcaps, db_session):
        body = upload(client, lab_pcaps, "legitimate_auth_tls12", make_headers("analyst")).json()
        row = result(body)
        assert (row["risk_level"], row["risk_score"], row["alert_id"]) == ("low", 0, None)
        assert body["simulated"] is True and body["stats"]["tls_flows"] == 1
        assert db_session.query(Alert).count() == 0

    def test_combined_indicators_capture_raises_a_labelled_alert(self, client, make_headers, lab_pcaps, db_session):
        row = result(upload(client, lab_pcaps, "combined_indicators", make_headers("analyst")).json())
        assert row["risk_level"] in ("high", "critical") and row["alert_id"] is not None
        assert row["latency_source"] == "response_delay" and row["latency_ms"] == 800.0
        assert db_session.query(Alert).one().title.startswith("[SIMULATED]")

    def test_scenarios_rank_sensibly_by_rule_score(self, client, make_headers, lab_pcaps):
        headers = make_headers("analyst")
        scores = {n: result(upload(client, lab_pcaps, n, headers).json())["risk_score"] for n in (
            "legitimate_auth_tls12", "benign_vpn_slow_link", "benign_cdn_short_ttl", "impersonation_fresh_cert",
            "reverse_proxy_delay", "unusual_tls_metadata", "combined_indicators")}
        benign = max(scores[n] for n in ("legitimate_auth_tls12", "benign_vpn_slow_link", "benign_cdn_short_ttl"))
        attack_like = min(scores[n] for n in ("impersonation_fresh_cert", "reverse_proxy_delay", "unusual_tls_metadata", "combined_indicators"))
        assert benign < 25 <= attack_like
        assert scores["combined_indicators"] == max(scores.values())

    def test_stored_event_contains_metadata_only(self, client, make_headers, lab_pcaps, db_session):
        upload(client, lab_pcaps, "unusual_tls_metadata", make_headers("analyst"))
        event = db_session.query(NetworkEvent).one()
        stored = str(event.tls_metadata) + str(event.dns_metadata)
        assert "PLACEHOLDER" not in stored
        assert event.tls_metadata["cert_self_signed"] is True and event.is_simulated is True and event.protocol == "TLS"

    def test_real_flag_and_analyze_false(self, client, make_headers, lab_pcaps, db_session):
        body = upload(client, lab_pcaps, "combined_indicators", make_headers("analyst"), simulated="false", analyze="false").json()
        assert body["simulated"] is False and result(body)["risk_level"] is None
        assert db_session.query(NetworkEvent).one().is_simulated is False and db_session.query(Alert).count() == 0

    def test_latency_source_form_field(self, client, make_headers, lab_pcaps):
        row = result(upload(client, lab_pcaps, "reverse_proxy_delay", make_headers("analyst"), latency_source="tcp_rtt").json())
        assert row["latency_ms"] == 45.0 and row["latency_source"] == "tcp_rtt"
        assert upload(client, lab_pcaps, "reverse_proxy_delay", make_headers("admin"), latency_source="bogus").status_code == 422


class TestRejections:
    def test_wrong_file_type(self, client, make_headers):
        response = client.post("/api/network/pcap", files={"file": ("x.pcap", b"GET / HTTP/1.1\r\n\r\n" * 10, OCTET)}, headers=make_headers("analyst"))
        assert response.status_code == 415

    def test_empty_file(self, client, make_headers):
        assert client.post("/api/network/pcap", files={"file": ("x.pcap", b"", OCTET)}, headers=make_headers("analyst")).status_code == 422

    def test_valid_magic_but_corrupt_body(self, client, make_headers):
        junk = b"\xd4\xc3\xb2\xa1" + b"\x00" * 20 + b"\xff" * 200
        response = client.post("/api/network/pcap", files={"file": ("x.pcap", junk, OCTET)}, headers=make_headers("analyst"))
        assert response.status_code in (200, 422)
        if response.status_code == 200:
            assert response.json()["ingested"] == 0

    def test_size_limit(self, client, make_headers, lab_pcaps, monkeypatch):
        monkeypatch.setattr(get_settings(), "max_pcap_mb", 0)
        assert upload(client, lab_pcaps, "legitimate_auth_tls12", make_headers("analyst")).status_code == 413

    def test_uploads_are_deleted_even_on_failure(self, client, make_headers, lab_pcaps):
        before = set(glob.glob(f"{tempfile.gettempdir()}/aitm-upload-*"))
        headers = make_headers("analyst")
        upload(client, lab_pcaps, "legitimate_auth_tls12", headers)
        client.post("/api/network/pcap", files={"file": ("x.pcap", b"nonsense", OCTET)}, headers=headers)
        assert set(glob.glob(f"{tempfile.gettempdir()}/aitm-upload-*")) == before


class TestCorrelationAndOverview:
    def test_browser_event_for_the_same_host_is_correlated_with_the_capture(self, client, make_headers, lab_pcaps):
        headers = make_headers("analyst")
        net = result(upload(client, lab_pcaps, "impersonation_fresh_cert", headers).json())
        browser = client.post("/api/events/browser", headers=headers, json={
            "page_origin": "https://login.rnicrosoft-secure.example/signin", "is_simulated": True,
            "timestamp": "2025-06-01T12:00:05+00:00",
            "redirect_chain": [{"origin": "https://redir.example.net", "kind": "http"}, {"origin": "https://stage.third.example", "kind": "javascript"},
                               {"origin": "https://track.other.example", "kind": "http"}]}).json()
        explanation = browser["detection"]["explanation"]
        assert explanation["correlated_events"]["network"] == [net["event_id"]]
        assert explanation["coverage"] > 0.7
        assert browser["detection"]["risk_score"] > net["risk_score"]

    def test_overview_aggregates_stored_events(self, client, make_headers, lab_pcaps):
        headers = make_headers("analyst")
        for name in ("legitimate_auth_tls12", "legitimate_tls13", "unusual_tls_metadata"):
            upload(client, lab_pcaps, name, headers)
        data = client.get("/api/network/overview", headers=headers).json()
        assert data["events_considered"] == 3 and data["by_protocol"] == {"TLS": 3}
        assert data["tls_versions"] == {"TLS1.2": 1, "TLS1.3": 1, "TLS1.0": 1}
        assert data["self_signed_certificates"] == 1 and data["simulated_events"] == 3
        assert data["latency"]["samples"] == 3 and data["latency"]["mean_ms"] is not None
        assert {d["destination"] for d in data["top_destinations"]} == {"sso.idp.example", "www.shop.example", "portal.docs-share.example"}

    def test_empty_overview(self, client, make_headers):
        data = client.get("/api/network/overview", headers=make_headers("viewer")).json()
        assert data["events_considered"] == 0 and data["latency"] == {"samples": 0, "mean_ms": None, "p95_ms": None}

    def test_ml_scores_attached_when_a_model_is_active(self, client, make_headers, lab_pcaps, active_model):
        row = result(upload(client, lab_pcaps, "combined_indicators", make_headers("analyst")).json())
        assert row["model_prediction"] is not None and 0 <= row["model_prediction"] <= 1
