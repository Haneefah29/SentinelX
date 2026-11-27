"""Destination IP policy (applied after DNS resolution)."""

import pytest

from src.api.services import build_services
from src.config import Settings
from src.security.destination import DestinationError, DestinationPolicy

LOOPBACK = DestinationPolicy(["127.0.0.0/8", "::1/128"])


@pytest.mark.parametrize(
    "ip, canonical",
    [
        ("127.0.0.1", "127.0.0.1"),
        ("127.5.6.7", "127.5.6.7"),
        ("::1", "::1"),
        ("::ffff:127.0.0.1", "127.0.0.1"),  # IPv4-mapped is judged as IPv4
    ],
)
def test_loopback_allowed(ip, canonical):
    assert LOOPBACK.check_ip(ip) == canonical


@pytest.mark.parametrize(
    "ip, code",
    [
        ("10.0.0.5", "destination_not_allowed"),
        ("192.168.1.1", "destination_not_allowed"),
        ("203.0.113.7", "destination_not_allowed"),
        ("8.8.8.8", "destination_not_allowed"),
        ("::ffff:8.8.8.8", "destination_not_allowed"),
        ("0.0.0.0", "destination_blocked"),
        ("169.254.169.254", "destination_blocked"),
        ("224.0.0.1", "destination_blocked"),
        ("fe80::1", "destination_blocked"),
        ("not-an-ip", "invalid_address"),
    ],
)
def test_disallowed_ips(ip, code):
    with pytest.raises(DestinationError) as exc_info:
        LOOPBACK.check_ip(ip)
    assert exc_info.value.code == code


def test_blocked_even_if_network_allows_it():
    risky = DestinationPolicy(["169.254.0.0/16"])
    with pytest.raises(DestinationError) as exc_info:
        risky.check_ip("169.254.169.254")
    assert exc_info.value.code == "destination_blocked"


def test_one_bad_answer_rejects_the_whole_lookup():
    with pytest.raises(DestinationError) as exc_info:
        LOOPBACK.validate_all("rebind.test", ["127.0.0.1", "203.0.113.7"])
    assert exc_info.value.code == "destination_not_allowed"


def test_empty_answer_rejected():
    with pytest.raises(DestinationError) as exc_info:
        LOOPBACK.validate_all("x", [])
    assert exc_info.value.code == "dns_no_addresses"


def test_duplicates_removed_in_order():
    assert LOOPBACK.validate_all("x", ["127.0.0.1", "::1", "127.0.0.1"]) == ["127.0.0.1", "::1"]


@pytest.mark.parametrize("bad", ["0.0.0.0/0", "::/0", "127.0.0.1/8", "banana", ""])
def test_unsafe_destination_config_refused_at_startup(tmp_path, bad):
    settings = Settings(audit_log_path=str(tmp_path / "a.jsonl"), allowed_destination_networks=bad)
    with pytest.raises(ValueError):
        build_services(settings)
