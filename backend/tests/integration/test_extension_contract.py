import json
from pathlib import Path

FIXTURE = Path(__file__).resolve().parents[3] / "extension" / "tests" / "fixtures" / "browser_event_payload.json"


def test_payload_built_by_the_extension_is_accepted_and_analysed(client, make_headers):
    """extension/tests/api_settings.test.js asserts the extension builds exactly this payload."""
    payload = json.loads(FIXTURE.read_text())
    response = client.post("/api/events/browser", json=payload, headers=make_headers("analyst"))
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["detection_status"] == "completed"
    assert body["page_origin"] == "https://login.rnicrosoft-secure.example"
    assert body["redirect_count"] == 2 and body["user_reported"] is False and body["is_simulated"] is False
    assert body["detection"]["risk_level"] in ("moderate", "high", "critical")


def test_user_reported_flag_is_stored(client, make_headers):
    payload = json.loads(FIXTURE.read_text()) | {"user_reported": True}
    body = client.post("/api/events/browser", json=payload, headers=make_headers("analyst")).json()
    assert body["user_reported"] is True
    assert any("reported" in n for n in body["detection"]["explanation"]["notes"])


def test_extension_cannot_smuggle_extra_fields(client, make_headers):
    payload = json.loads(FIXTURE.read_text()) | {"cookies": "SID=1"}
    assert client.post("/api/events/browser", json=payload, headers=make_headers("analyst")).status_code == 422
