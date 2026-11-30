"""LIVE capture, with deliberate friction. Prefer offline PCAP analysis; use this only on networks and interfaces
you OWN or are explicitly AUTHORISED to monitor.

Safeguards (all enforced in code, all unit-tested):
  1. The caller must pass authorized=True (the CLI requires the explicit --i-am-authorized flag).
  2. The interface must be listed in NETWORK_CAPTURE_INTERFACES. Empty list = live capture disabled.
  3. The capture filter is FIXED to DNS and TLS-port traffic; callers cannot widen it.
  4. Hard limits: at most 300 seconds and 20,000 packets.
  5. Packets are analysed in memory and discarded. No raw capture file is written, and only handshake metadata
     (see app.network.pcap) is ever extracted. Nothing is decrypted.
Requires Npcap (Windows) and administrator rights. This module cannot be exercised without them.
"""
from __future__ import annotations

from collections.abc import Callable

from app.core.config import get_settings
from app.network.pcap import PcapAnalysis, analyze_packets

MAX_SECONDS = 300
MAX_PACKETS = 20_000
FIXED_FILTER = "tcp port 443 or udp port 53"


class CaptureNotAuthorizedError(Exception):
    pass


def allowed_interfaces() -> set[str]:
    return {name.strip() for name in get_settings().network_capture_interfaces.split(",") if name.strip()}


def validate_request(interface: str, authorized: bool, seconds: int, max_packets: int) -> None:
    if not authorized:
        raise CaptureNotAuthorizedError("Live capture requires explicit confirmation that you are authorised to monitor this network.")
    if interface not in allowed_interfaces():
        raise CaptureNotAuthorizedError("This interface is not listed in NETWORK_CAPTURE_INTERFACES (live capture is disabled by default).")
    if not 1 <= seconds <= MAX_SECONDS:
        raise ValueError(f"seconds must be between 1 and {MAX_SECONDS}")
    if not 1 <= max_packets <= MAX_PACKETS:
        raise ValueError(f"max_packets must be between 1 and {MAX_PACKETS}")


def capture_and_analyze(interface: str, *, authorized: bool, seconds: int = 60, max_packets: int = 5000,
                        sniff_fn: Callable | None = None) -> PcapAnalysis:
    validate_request(interface, authorized, seconds, max_packets)
    if sniff_fn is None:
        from scapy.sendrecv import sniff as sniff_fn  # imported late: needs a packet-capture driver
    packets = sniff_fn(iface=interface, filter=FIXED_FILTER, timeout=seconds, count=max_packets, store=True)
    try:
        return analyze_packets(packets)
    finally:
        del packets  # nothing from the capture is kept
