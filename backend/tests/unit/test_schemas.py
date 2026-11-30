import pytest
from pydantic import ValidationError

from app.schemas.common import RegisterRequest
from app.schemas.events import BrowserEventIn, NetworkEventIn


class TestBrowserEventIn:
    def test_normalises_origin_and_hops(self):
        event = BrowserEventIn(
            page_origin="https://Login.Example.com/a?x=1",
            redirect_chain=[{"origin": "http://hop.example.com/path?token=abc", "status_code": 302}],
        )
        assert event.page_origin == "https://login.example.com"
        assert event.redirect_chain[0].origin == "http://hop.example.com"

    @pytest.mark.parametrize("forbidden", ["cookie", "password", "session_token", "form_data", "url"])
    def test_sensitive_or_unknown_fields_rejected(self, forbidden):
        with pytest.raises(ValidationError):
            BrowserEventIn(page_origin="https://example.com", **{forbidden: "secret"})

    def test_too_many_hops_rejected(self):
        hops = [{"origin": "https://example.com"}] * 21
        with pytest.raises(ValidationError):
            BrowserEventIn(page_origin="https://example.com", redirect_chain=hops)


class TestNetworkEventIn:
    def test_valid_event(self):
        event = NetworkEventIn(
            source="10.0.0.5", destination="Example.COM", protocol="TLS", latency=35.5,
            tls_metadata={"version": "TLS1.3", "sni": "Example.com", "ja3": "a" * 32},
            dns_metadata={"query": "example.com", "answers": ["93.184.216.34"], "ttl": 300},
        )
        assert event.destination == "example.com"
        assert event.tls_metadata.sni == "example.com"

    @pytest.mark.parametrize(
        "override",
        [{"protocol": "FTP"}, {"latency": -1}, {"latency": 10**9}, {"destination": "bad host!"}, {"payload": "x"},
         {"tls_metadata": {"ja3": "not-hex"}}, {"tls_metadata": {"private_key": "x"}}],
    )
    def test_invalid_events_rejected(self, override):
        data = {"source": "10.0.0.5", "destination": "example.com", "protocol": "TLS"} | override
        with pytest.raises(ValidationError):
            NetworkEventIn(**data)


class TestRegisterRequest:
    def test_valid(self):
        assert RegisterRequest(username="alice", email="Alice@Example.com", password="long-enough-pass").email == "alice@example.com"

    @pytest.mark.parametrize("override", [{"password": "short"}, {"username": "a b"}, {"email": "nope"}, {"role": "admin"}])
    def test_invalid(self, override):
        data = {"username": "alice", "email": "a@example.com", "password": "long-enough-pass"} | override
        with pytest.raises(ValidationError):
            RegisterRequest(**data)

    def test_password_equal_to_username_rejected(self):
        with pytest.raises(ValidationError):
            RegisterRequest(username="longusername1", email="a@example.com", password="LongUsername1")
