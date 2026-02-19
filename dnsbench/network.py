from __future__ import annotations

import socket

def _can_route(address: str, family: socket.AddressFamily) -> bool:
    """Attempt a rapid UDP connection to determine if the host can route traffic for the given family."""
    sock = None
    try:
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.settimeout(0.5)
        # 53 is DNS, but UDP is connectionless so this just checks local routing tables
        sock.connect((address, 53))
        return True
    except OSError:
        return False
    finally:
        if sock is not None:
            sock.close()


def detect_ipv4_capability() -> bool:
    """Returns True if the system appears to have IPv4 connectivity."""
    # Test against Cloudflare
    return _can_route("1.1.1.1", socket.AF_INET)


def detect_ipv6_capability() -> bool:
    """Returns True if the system appears to have IPv6 connectivity."""
    # Test against Cloudflare IPv6
    return _can_route("2606:4700:4700::1111", socket.AF_INET6)
