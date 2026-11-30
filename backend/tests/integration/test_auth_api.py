import pytest

from app.core.limiter import limiter

PASSWORD = "correct-horse-battery"
NEW_USER = {"username": "alice", "email": "alice@example.com", "password": PASSWORD}


class TestRegistration:
    def test_register_creates_viewer(self, client):
        response = client.post("/api/auth/register", json=NEW_USER)
        assert response.status_code == 201
        body = response.json()
        assert body["role"] == "viewer"
        assert "password" not in body and "password_hash" not in body

    def test_cannot_self_assign_role(self, client):
        response = client.post("/api/auth/register", json=NEW_USER | {"role": "admin"})
        assert response.status_code == 422

    def test_duplicate_rejected(self, client):
        client.post("/api/auth/register", json=NEW_USER)
        assert client.post("/api/auth/register", json=NEW_USER).status_code == 409

    def test_weak_password_rejected(self, client):
        assert client.post("/api/auth/register", json=NEW_USER | {"password": "short"}).status_code == 422


class TestLogin:
    def test_login_and_me(self, client):
        client.post("/api/auth/register", json=NEW_USER)
        token = client.post("/api/auth/login", json={"username": "alice", "password": PASSWORD}).json()["access_token"]
        me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert me.status_code == 200 and me.json()["username"] == "alice"

    def test_wrong_password_and_unknown_user_look_identical(self, client):
        client.post("/api/auth/register", json=NEW_USER)
        wrong = client.post("/api/auth/login", json={"username": "alice", "password": "wrong-password"})
        unknown = client.post("/api/auth/login", json={"username": "nobody", "password": "wrong-password"})
        assert wrong.status_code == unknown.status_code == 401
        assert wrong.json() == unknown.json()

    def test_protected_routes_require_token(self, client):
        assert client.get("/api/auth/me").status_code == 401
        assert client.get("/api/auth/me", headers={"Authorization": "Bearer garbage"}).status_code == 401
        assert client.get("/api/dashboard/overview").status_code == 401

    def test_deactivated_user_token_stops_working(self, client, make_headers):
        admin = make_headers("admin")
        victim = client.post("/api/auth/register", json=NEW_USER).json()
        token = client.post("/api/auth/login", json={"username": "alice", "password": PASSWORD}).json()["access_token"]
        client.patch(f"/api/auth/users/{victim['id']}", json={"is_active": False}, headers=admin)
        assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401


class TestAuthorization:
    def test_only_admin_lists_users(self, client, make_headers):
        assert client.get("/api/auth/users", headers=make_headers("viewer")).status_code == 403
        assert client.get("/api/auth/users", headers=make_headers("admin")).status_code == 200

    def test_admin_changes_role_and_takes_effect_immediately(self, client, make_headers):
        admin = make_headers("admin")
        user = client.post("/api/auth/register", json=NEW_USER).json()
        token = client.post("/api/auth/login", json={"username": "alice", "password": PASSWORD}).json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        event = {"page_origin": "https://example.com"}

        assert client.post("/api/events/browser", json=event, headers=headers).status_code == 403
        client.patch(f"/api/auth/users/{user['id']}", json={"role": "analyst"}, headers=admin)
        assert client.post("/api/events/browser", json=event, headers=headers).status_code == 201

    def test_admin_cannot_demote_self(self, client, make_headers):
        admin = make_headers("admin")
        me = client.get("/api/auth/me", headers=admin).json()
        assert client.patch(f"/api/auth/users/{me['id']}", json={"role": "viewer"}, headers=admin).status_code == 400

    def test_update_unknown_user_404(self, client, make_headers):
        assert client.patch("/api/auth/users/999", json={"role": "viewer"}, headers=make_headers("admin")).status_code == 404


class TestRateLimit:
    def test_login_is_rate_limited(self, client):
        limiter.enabled = True
        limiter.reset()
        try:
            codes = [
                client.post("/api/auth/login", json={"username": "x", "password": "y"}).status_code for _ in range(12)
            ]
        finally:
            limiter.enabled = False
            limiter.reset()
        assert codes[:10] == [401] * 10
        assert 429 in codes[10:]


class TestHardening:
    def test_security_headers_present(self, client):
        response = client.get("/api/health")
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["x-frame-options"] == "DENY"
        assert "default-src 'none'" in response.headers["content-security-policy"]
        assert response.headers["cache-control"] == "no-store"

    def test_cors_only_for_configured_origins(self, client):
        allowed = client.options("/api/health", headers={"Origin": "http://localhost:8000", "Access-Control-Request-Method": "GET"})
        denied = client.options("/api/health", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "GET"})
        assert allowed.headers.get("access-control-allow-origin") == "http://localhost:8000"
        assert "access-control-allow-origin" not in denied.headers

    def test_unhandled_error_hides_details(self, client):
        from app.main import app

        @app.get("/api/_boom")
        def boom():
            raise RuntimeError("secret internal detail")

        quiet = type(client)(app, raise_server_exceptions=False)
        response = quiet.get("/api/_boom")
        assert response.status_code == 500
        assert response.json() == {"detail": "Internal server error"}

    def test_openapi_documents_endpoints(self, client):
        paths = client.get("/openapi.json").json()["paths"]
        for path in ("/api/auth/login", "/api/events/browser", "/api/events/network", "/api/alerts", "/api/dashboard/overview"):
            assert path in paths
