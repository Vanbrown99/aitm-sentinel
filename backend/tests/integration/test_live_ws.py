import time
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from starlette.websockets import WebSocketDisconnect

from app.core.config import get_settings
from app.core.security import create_access_token
from app.models import User
from tests.integration.test_detection_pipeline import attack_browser, attack_network


def login_token(client, make_headers, role="viewer"):
    return make_headers(role)["Authorization"].split(" ", 1)[1]


def connect(client, token, **kwargs):
    ws = client.websocket_connect("/ws/live", **kwargs)
    return ws


def authed(ws, token):
    ws.send_json({"type": "auth", "token": token})
    return ws.receive_json()


class TestWebSocketAuth:
    def test_valid_token_gets_ready(self, client, make_headers):
        token = login_token(client, make_headers)
        with connect(client, token) as ws:
            assert authed(ws, token) == {"type": "ready", "user": "viewer_user"}

    @pytest.mark.parametrize("message", [{"type": "hello"}, {"type": "auth"}, {"type": "auth", "token": 123}, {"type": "auth", "token": "garbage"},
                                          {"type": "auth", "token": "x" * 5000}])
    def test_bad_first_message_closes_the_connection(self, client, message):
        with connect(client, None) as ws:
            ws.send_json(message)
            with pytest.raises(WebSocketDisconnect) as info:
                ws.receive_json()
            assert info.value.code == 1008

    def test_token_for_deactivated_user_is_refused(self, client, make_headers, db_session):
        token = login_token(client, make_headers)
        user = db_session.query(User).one()
        user.is_active = False
        db_session.commit()
        with connect(client, None) as ws:
            ws.send_json({"type": "auth", "token": token})
            with pytest.raises(WebSocketDisconnect):
                ws.receive_json()

    def test_expired_token_is_refused(self, client, make_headers, db_session):
        make_headers("viewer")
        now = datetime.now(timezone.utc)
        expired = jwt.encode({"sub": "1", "iss": "aitm-sentinel", "exp": now - timedelta(minutes=1)}, get_settings().secret_key, algorithm="HS256")
        with connect(client, None) as ws:
            ws.send_json({"type": "auth", "token": expired})
            with pytest.raises(WebSocketDisconnect):
                ws.receive_json()

    def test_foreign_origin_is_rejected_but_own_and_configured_origins_work(self, client, make_headers):
        token = login_token(client, make_headers)
        with pytest.raises(WebSocketDisconnect):
            with connect(client, token, headers={"origin": "https://evil.example"}) as ws:
                ws.send_json({"type": "auth", "token": token})
                ws.receive_json()
        with connect(client, token, headers={"origin": "http://localhost:8000"}) as ws:
            assert authed(ws, token)["type"] == "ready"
        with connect(client, token, headers={"origin": "http://testserver"}) as ws:  # same host as the request
            assert authed(ws, token)["type"] == "ready"

    def test_connection_closes_when_the_token_expires(self, client, make_headers, db_session):
        make_headers("viewer")
        short = jwt.encode({"sub": "1", "iss": "aitm-sentinel", "exp": datetime.now(timezone.utc) + timedelta(seconds=1.2)},
                           get_settings().secret_key, algorithm="HS256")
        with connect(client, None) as ws:
            assert authed(ws, short)["type"] == "ready"
            started = time.time()
            with pytest.raises(WebSocketDisconnect) as info:
                ws.receive_json()
            assert info.value.code == 4401 and time.time() - started < 5


class TestLiveMessages:
    def test_detection_and_alert_messages_are_pushed(self, client, make_headers):
        analyst = make_headers("analyst")
        token = analyst["Authorization"].split(" ", 1)[1]
        with connect(client, token) as ws:
            assert authed(ws, token)["type"] == "ready"
            client.post("/api/events/network", json=attack_network(), headers=analyst)
            first = ws.receive_json()
            assert first["type"] == "detection" and first["data"]["event_type"] == "network"
            assert first["data"]["alert_new"] is True  # the network evidence alone already crosses the alert threshold
            created = client.post("/api/events/browser", json=attack_browser(), headers=analyst).json()
            msg = ws.receive_json()
            assert msg["type"] == "detection" and msg["data"]["subject"].startswith("https://login.rnicrosoft")
            assert msg["data"]["is_simulated"] is True and msg["data"]["alert_id"] == created["alert_id"] == first["data"]["alert_id"]
            assert msg["data"]["alert_new"] is False and msg["at"]  # same open alert is reused, not duplicated

    def test_alert_update_message_content(self, client, make_headers):
        analyst = make_headers("analyst")
        token = analyst["Authorization"].split(" ", 1)[1]
        client.post("/api/events/network", json=attack_network(), headers=analyst)
        alert_id = client.post("/api/events/browser", json=attack_browser(), headers=analyst).json()["alert_id"]
        with connect(client, token) as ws:
            authed(ws, token)
            client.patch(f"/api/alerts/{alert_id}", json={"status": "acknowledged"}, headers=analyst)
            msg = ws.receive_json()
            assert msg["type"] == "alert_updated" and msg["data"]["status"] == "acknowledged" and msg["data"]["id"] == alert_id

    def test_messages_carry_no_event_payload_details(self, client, make_headers):
        analyst = make_headers("analyst")
        token = analyst["Authorization"].split(" ", 1)[1]
        with connect(client, token) as ws:
            authed(ws, token)
            client.post("/api/events/browser", json=attack_browser(), headers=analyst)
            data = ws.receive_json()["data"]
            assert set(data) == {"id", "event_type", "event_id", "subject", "is_simulated", "risk_score", "risk_level",
                                 "model_prediction", "alert_id", "alert_new"}

    def test_publishing_without_listeners_is_harmless(self, client, make_headers):
        analyst = make_headers("analyst")
        assert client.post("/api/events/browser", json=attack_browser(), headers=analyst).status_code == 201

    def test_hub_drops_oldest_for_slow_clients_and_flags_resync(self):
        import asyncio

        from app.services.realtime import QUEUE_SIZE, Hub

        async def scenario():
            hub = Hub()
            hub.attach(asyncio.get_running_loop())
            client = hub.register()
            for i in range(QUEUE_SIZE + 5):
                hub._fan_out({"n": i})
            return client

        client = asyncio.run(scenario())
        assert client.queue.qsize() == QUEUE_SIZE and client.dropped == 5
        assert client.queue.get_nowait() == {"n": 5}  # the five oldest were discarded

    def test_hub_refuses_more_than_the_client_limit(self):
        from app.services.realtime import MAX_CLIENTS, Hub

        hub = Hub()
        assert all(hub.register() for _ in range(MAX_CLIENTS)) and hub.register() is None
