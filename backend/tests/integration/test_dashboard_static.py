import re
from pathlib import Path

from app.core.config import PROJECT_ROOT

FRONTEND = PROJECT_ROOT / "frontend"


def test_root_redirects_to_the_dashboard(client):
    response = client.get("/", follow_redirects=False)
    assert response.status_code in (302, 307) and response.headers["location"] == "/app/"


def test_dashboard_is_served_with_a_strict_csp_and_no_cache(client):
    response = client.get("/app/")
    assert response.status_code == 200 and "AiTM Sentinel" in response.text
    csp = response.headers["content-security-policy"]
    assert "script-src 'self' https://cdn.jsdelivr.net" in csp
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp
    assert "style-src 'self'" in csp and "object-src 'none'" in csp and "frame-ancestors 'none'" in csp
    assert response.headers["cache-control"] == "no-cache"
    assert response.headers["x-frame-options"] == "DENY" and response.headers["x-content-type-options"] == "nosniff"


def test_static_assets_are_served_and_api_csp_is_unchanged(client):
    assert client.get("/app/js/main.js").status_code == 200
    assert "javascript" in client.get("/app/js/main.js").headers["content-type"]
    assert client.get("/app/css/app.css").status_code == 200
    assert client.get("/api/health").headers["content-security-policy"] == "default-src 'none'; frame-ancestors 'none'"


def test_static_hosting_cannot_escape_the_frontend_folder(client):
    for path in ("/app/../backend/app/core/config.py", "/app/%2e%2e/.env", "/app/..%2f..%2f.env", "/app/js/../../.env"):
        response = client.get(path)
        assert response.status_code in (400, 404) and "SECRET_KEY" not in response.text


def test_index_pins_chartjs_with_the_integrity_hash_the_csp_expects():
    html = (FRONTEND / "index.html").read_text(encoding="utf-8")
    tag = re.search(r"<script[^>]*chart\.js@[^>]*>", html).group(0)
    assert "chart.js@4.6.2" in tag and 'integrity="sha384-' in tag and 'crossorigin="anonymous"' in tag
    assert not re.search(r"<script(?![^>]*\bsrc=)", html)


def test_docs_and_websocket_paths_are_not_shadowed_by_the_static_mount(client):
    assert client.get("/docs").status_code == 200
    assert client.get("/openapi.json").status_code == 200
    paths = client.get("/openapi.json").json()["paths"]
    for path in ("/api/threats", "/api/threats/relationships", "/api/lab/run", "/api/lab/scenarios", "/api/reports/generate", "/api/reports", "/api/system/settings", "/api/network/pcap"):
        assert path in paths
