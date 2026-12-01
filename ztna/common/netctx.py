"""Network context: source address -> network category.

In laboratory simulation mode only, a request arriving from the loopback
interface may carry ``X-Lab-Source-IP`` to simulate a client on another
network (campus Wi-Fi, VPN, external). This is how the demo varies the
location signal on a single machine. The header is ignored when
ZT_LAB_SIMULATION is off or when the real peer is not loopback.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress

LAB_SOURCE_HEADER = "X-Lab-Source-IP"
_LOOPBACK = {"127.0.0.1", "::1", None, ""}


def source_ip(request, lab_simulation: bool) -> str:
    remote = request.remote_addr
    simulated = request.headers.get(LAB_SOURCE_HEADER)
    if lab_simulation and simulated and remote in _LOOPBACK:
        return simulated.strip()
    return remote or ""


def categorize(ip: str, network_map: list[tuple[str, str]]) -> str:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown"
    for cidr, category in network_map:
        try:
            if addr in ipaddress.ip_network(cidr):
                return category
        except ValueError:
            continue
    return "external"


def pseudonymise_ip(ip: str, key: bytes) -> str:
    """Keyed hash so logs can correlate a source without storing the address."""
    return hmac.new(key, ip.encode(), hashlib.sha256).hexdigest()[:16]
