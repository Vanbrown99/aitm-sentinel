"""Input normalisation shared by the API schemas.

Privacy rule: the browser extension may only report ORIGINS (scheme + host + port).
Paths, query strings and fragments can contain tokens, so they are discarded here.
"""
import ipaddress
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

_LABEL = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
_HOSTNAME_RE = re.compile(rf"^{_LABEL}(\.{_LABEL})*$")
_DEFAULT_PORTS = {"http": 80, "https": 443}


def normalize_host(host: str) -> str:
    """Lower-case, strip a trailing dot, convert Unicode to punycode and validate a hostname or IP."""
    host = host.strip().rstrip(".").lower()
    if not host:
        raise ValueError("host must not be empty")
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    host = host.encode("idna").decode("ascii")  # UnicodeError is a ValueError
    if len(host) > 253 or not _HOSTNAME_RE.match(host):
        raise ValueError("invalid hostname")
    return host


def normalize_origin(value: str) -> str:
    parts = urlsplit(value.strip())
    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORTS:
        raise ValueError("origin must use http or https")
    if parts.username or parts.password:
        raise ValueError("URLs containing credentials are rejected")
    if not parts.hostname:
        raise ValueError("origin has no host")
    host = normalize_host(parts.hostname)
    netloc = f"[{host}]" if ":" in host else host
    port = parts.port
    if port and port != _DEFAULT_PORTS[scheme]:
        netloc += f":{port}"
    return f"{scheme}://{netloc}"


def hostname_from_origin(origin: str) -> str:
    return urlsplit(origin).hostname or ""


def validate_timestamp(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    value = value.astimezone(timezone.utc)
    if value > datetime.now(timezone.utc) + timedelta(minutes=5):
        raise ValueError("timestamp is in the future")
    return value
