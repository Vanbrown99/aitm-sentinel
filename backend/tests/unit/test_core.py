from datetime import datetime, timedelta, timezone

import jwt
import pytest
from pydantic import ValidationError

from app.core.config import Settings
from app.core.security import ALGORITHM, create_access_token, decode_access_token, hash_password, verify_password
from app.core.validators import normalize_host, normalize_origin, validate_timestamp
from app.core.config import get_settings


class TestPasswords:
    def test_hash_is_argon2_and_verifies(self):
        hashed = hash_password("a-long-test-password")
        assert hashed.startswith("$argon2")
        assert verify_password("a-long-test-password", hashed)

    def test_wrong_password_rejected(self):
        assert not verify_password("wrong-password-here", hash_password("a-long-test-password"))

    def test_unknown_user_never_verifies(self):
        assert not verify_password("anything", None)

    def test_garbage_hash_rejected(self):
        assert not verify_password("anything", "not-a-hash")


class TestTokens:
    def test_roundtrip(self):
        token, lifetime = create_access_token(42)
        assert decode_access_token(token)["sub"] == "42"
        assert lifetime > 0

    def test_tampered_token_rejected(self):
        token, _ = create_access_token(1)
        with pytest.raises(jwt.PyJWTError):
            decode_access_token(token[:-2] + ("AA" if not token.endswith("AA") else "BB"))

    def test_expired_token_rejected(self):
        now = datetime.now(timezone.utc)
        payload = {"sub": "1", "iss": "aitm-sentinel", "iat": now - timedelta(hours=2), "exp": now - timedelta(hours=1)}
        token = jwt.encode(payload, get_settings().secret_key, algorithm=ALGORITHM)
        with pytest.raises(jwt.ExpiredSignatureError):
            decode_access_token(token)

    def test_token_signed_with_other_key_rejected(self):
        token = jwt.encode({"sub": "1", "iss": "aitm-sentinel", "exp": datetime.now(timezone.utc) + timedelta(hours=1)},
                           "another-secret-key-that-is-long-enough-123", algorithm=ALGORITHM)
        with pytest.raises(jwt.InvalidSignatureError):
            decode_access_token(token)

    def test_alg_none_rejected(self):
        token = jwt.encode({"sub": "1", "iss": "aitm-sentinel", "exp": datetime.now(timezone.utc) + timedelta(hours=1)},
                           key=None, algorithm="none")
        with pytest.raises(jwt.PyJWTError):
            decode_access_token(token)


class TestSettings:
    @pytest.mark.parametrize("bad", ["CHANGE_ME", "short"])
    def test_weak_secret_rejected(self, bad):
        with pytest.raises(ValidationError):
            Settings(secret_key=bad)

    def test_relative_sqlite_path_is_anchored_to_backend(self):
        settings = Settings(secret_key="x" * 40, database_url="sqlite:///./local.db")
        assert settings.database_url.endswith("/backend/local.db")


class TestValidators:
    def test_origin_strips_path_query_and_fragment(self):
        assert normalize_origin("https://Login.Example.com/oauth?token=SECRET#frag") == "https://login.example.com"

    def test_default_port_dropped_custom_kept(self):
        assert normalize_origin("https://example.com:443/x") == "https://example.com"
        assert normalize_origin("http://example.com:8080/x") == "http://example.com:8080"

    def test_credentials_in_url_rejected(self):
        with pytest.raises(ValueError):
            normalize_origin("https://user:pass@example.com/")

    @pytest.mark.parametrize("bad", ["ftp://example.com", "javascript:alert(1)", "https://", "not a url", "https://exa mple.com"])
    def test_bad_origins_rejected(self, bad):
        with pytest.raises(ValueError):
            normalize_origin(bad)

    def test_unicode_host_becomes_punycode(self):
        assert normalize_host("bücher.example") == "xn--bcher-kva.example"

    def test_ip_addresses_accepted(self):
        assert normalize_host("192.168.1.10") == "192.168.1.10"
        assert normalize_origin("https://[::1]:8443/") == "https://[::1]:8443"

    def test_future_timestamp_rejected_and_naive_treated_as_utc(self):
        with pytest.raises(ValueError):
            validate_timestamp(datetime.now(timezone.utc) + timedelta(hours=1))
        assert validate_timestamp(datetime(2024, 1, 1)).tzinfo is not None
