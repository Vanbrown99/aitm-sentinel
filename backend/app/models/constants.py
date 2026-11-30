"""Allowed values for constrained columns. Shared by models (CHECK constraints) and API schemas."""

ROLES = ("viewer", "analyst", "admin")
REPUTATION_STATUSES = ("unknown", "trusted", "suspicious", "malicious")
NETWORK_EVENT_STATUSES = ("observed", "analyzed", "ignored")
RISK_LEVELS = ("low", "moderate", "high", "critical")
ALERT_STATUSES = ("open", "acknowledged", "resolved", "false_positive")
INVESTIGATION_STATUSES = ("open", "in_progress", "closed")
PROTOCOLS = ("TCP", "UDP", "TLS", "DNS", "HTTP", "HTTPS", "QUIC", "ICMP")


def in_list(column: str, values: tuple[str, ...]) -> str:
    quoted = ", ".join(f"'{v}'" for v in values)
    return f"{column} IN ({quoted})"
