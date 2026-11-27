"""Destination IP policy: which IP addresses may actually be connected to.

The scope check in policy.py works on *names* ("localhost"). But a name is
only a label: DNS decides which machine it really points to, and DNS can
change between one lookup and the next ("DNS rebinding"). So, separately,
the HTTP client checks every *IP address* a name resolves to against this
policy, right before connecting to that exact address.

Rules, all deterministic:
* Every resolved address must be allowed. One bad answer in a list of good
  ones rejects the whole lookup (rebinding attacks often mix answers).
* Addresses that are always dangerous (0.0.0.0, link-local such as the cloud
  metadata address 169.254.169.254, multicast, reserved) are refused even if
  an allowed network contains them.
* Everything else must fall inside an operator-configured network.
"""

import ipaddress

from src.security.targets import is_always_blocked

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class DestinationError(Exception):
    """A connection was refused before any socket was opened."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


class DestinationPolicy:
    def __init__(self, networks: list[str]):
        parsed = []
        for raw in networks:
            # strict=True rejects typos such as "127.0.0.1/8" (host bits set).
            network = ipaddress.ip_network(raw, strict=True)
            if network.prefixlen == 0:
                raise ValueError(f"Refusing catch-all destination network '{raw}'.")
            parsed.append(network)
        if not parsed:
            raise ValueError("At least one allowed destination network is required.")
        self._networks = tuple(parsed)

    @property
    def networks(self) -> tuple:
        return self._networks

    def check_ip(self, raw_ip: str) -> str:
        """Return the canonical IP string if allowed, else raise DestinationError."""
        try:
            ip: IPAddress = ipaddress.ip_address(raw_ip)
        except ValueError:
            raise DestinationError("invalid_address", f"'{raw_ip}' is not an IP address.") from None

        # "::ffff:127.0.0.1" is IPv4 wearing an IPv6 costume; judge the IPv4.
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped

        canonical = str(ip)
        if is_always_blocked(canonical):
            raise DestinationError(
                "destination_blocked", f"{canonical} is a blocked address and is never contacted."
            )
        if not any(ip in network for network in self._networks):
            raise DestinationError(
                "destination_not_allowed",
                f"{canonical} is outside the allowed destination networks.",
            )
        return canonical

    def validate_all(self, host: str, addresses: list[str]) -> list[str]:
        """Validate every address a host resolved to; return them de-duplicated."""
        if not addresses:
            raise DestinationError("dns_no_addresses", f"'{host}' resolved to no addresses.")
        validated: list[str] = []
        for address in addresses:
            canonical = self.check_ip(address)  # raises on the first bad one
            if canonical not in validated:
                validated.append(canonical)
        return validated
