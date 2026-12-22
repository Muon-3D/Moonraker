"""KAN-9774 / KAN-9771 phase 1: the gate-forwarded client address.

`X-Muon-Client-Ip` is honoured only when the TCP peer is loopback (the muon-link
gate) and the value is a usable address; it is a classification hint for
muon_setup's caller kinds, never an authentication.
"""
from __future__ import annotations

import ipaddress
from types import SimpleNamespace

import pytest
from tornado.httputil import HTTPHeaders

from moonraker import muon_floor
from moonraker.components.muon_setup import caller
from moonraker.common import UserInfo


def req(peer: str, value=None, remote_ip="192.0.2.1"):
    headers = HTTPHeaders()
    if value is not None:
        headers[muon_floor.CLIENT_HEADER] = value
    ctx = SimpleNamespace(address=(peer, 54321))
    return SimpleNamespace(headers=headers, remote_ip=remote_ip,
                           connection=SimpleNamespace(context=ctx))


def gate_user():
    return UserInfo("gate", "", groups=[], source=muon_floor.GATEWAY_USER_SOURCE)


def kind_for(peer, value, remote="192.0.2.1"):
    r = req(peer, value)
    muon_floor.sanitize_client_header(r)
    client = muon_floor.forwarded_client_address(r.headers)
    return caller._kind(object(), gate_user(), ipaddress.ip_address(remote), client)


def test_gate_forwarded_hotspot_address_is_hotspot():
    assert kind_for("127.0.0.1", "10.42.0.37") == caller.HOTSPOT


def test_gate_forwarded_lan_address_is_lan():
    assert kind_for("127.0.0.1", "192.168.1.50") == caller.LAN


def test_header_from_a_non_loopback_peer_is_ignored():
    r = req("192.168.1.50", "10.42.0.37")
    muon_floor.sanitize_client_header(r)
    assert muon_floor.CLIENT_HEADER not in r.headers
    assert kind_for("192.168.1.50", "10.42.0.37") == caller.REMOTE


def test_missing_header_behind_the_gate_is_remote_not_hotspot():
    assert kind_for("127.0.0.1", None) == caller.REMOTE


@pytest.mark.parametrize("value", [
    "junk", "", "127.0.0.1", "::1", "0.0.0.0", "192.0.2.1", "192.0.2.2",
    "224.0.0.1", "10.42.0.37, 8.8.8.8", "8.8.8.8",
])
def test_unusable_or_non_private_values_never_become_hotspot_or_lan(value):
    assert kind_for("127.0.0.1", value) == caller.REMOTE


def test_a_global_client_is_remote():
    assert kind_for("127.0.0.1", "2606:4700::1111") == caller.REMOTE


def test_the_header_never_changes_an_address_that_is_not_the_gate():
    # Not the gateway user, not the sentinel: classified by its own address.
    r = req("127.0.0.1", "10.42.0.37")
    muon_floor.sanitize_client_header(r)
    client = muon_floor.forwarded_client_address(r.headers)
    assert caller._kind(object(), None, ipaddress.ip_address("8.8.8.8"), client) == caller.OTHER


def test_the_bluetooth_sentinel_is_never_reclassified():
    assert kind_for("127.0.0.1", "10.42.0.37", remote="192.0.2.2") == caller.BLUETOOTH


# --- (B) the printer's own on-link IPv6 prefixes classify as LAN -------------


def test_a_global_ipv6_client_on_the_printers_own_prefix_is_lan(monkeypatch):
    from moonraker import muon_onlink

    class Fake:
        def contains(self, ip):
            return ip in ipaddress.ip_network("2606:4700:1234:5678::/64")

    monkeypatch.setattr(muon_onlink, "shared", lambda: Fake())
    assert kind_for("127.0.0.1", "2606:4700:1234:5678::42") == caller.LAN
    assert kind_for("127.0.0.1", "2606:4700:9999::42") == caller.REMOTE


def test_onlink_classification_grants_no_trust_by_address():
    import configparser
    c = configparser.ConfigParser(interpolation=None)
    c.read("core/M1/moonraker.core.conf.template", encoding="utf-8")
    assert not c.getboolean("authorization", "trust_onlink_ipv6")


# --- (A) one central place: limits and keys see the real client --------------

SENTINEL = ipaddress.ip_address("192.0.2.1")


def _headers(peer, value):
    r = req(peer, value)
    muon_floor.sanitize_client_header(r)
    return r.headers


def test_effective_client_is_the_real_client_behind_the_gate():
    h = _headers("127.0.0.1", "192.168.1.50")
    assert muon_floor.effective_client(SENTINEL, h) == ipaddress.ip_address("192.168.1.50")


def test_effective_client_ignores_the_header_from_a_non_gate_peer():
    h = _headers("192.168.1.50", "10.0.0.9")
    assert muon_floor.effective_client(SENTINEL, h) == SENTINEL


def test_effective_client_only_replaces_the_sentinel():
    h = _headers("127.0.0.1", "192.168.1.50")
    other = ipaddress.ip_address("10.1.1.1")
    assert muon_floor.effective_client(other, h) == other
    assert muon_floor.effective_client(ipaddress.ip_address("192.0.2.2"), h) == ipaddress.ip_address("192.0.2.2")


def test_missing_header_keeps_the_shared_sentinel_bucket():
    assert muon_floor.effective_client(SENTINEL, _headers("127.0.0.1", None)) == SENTINEL


def test_trust_by_address_never_uses_the_forwarded_client():
    """role_for_address and the floor see the address Moonraker was given."""
    assert muon_floor.role_for_address(SENTINEL) == muon_floor.NETWORK_ROLE
    h = _headers("127.0.0.1", "192.168.1.50")
    assert muon_floor.effective_client(SENTINEL, h) != ipaddress.ip_address("127.0.0.1")
    assert not muon_floor.local_address(muon_floor.effective_client(SENTINEL, h))


def test_webrequest_get_client_address():
    from moonraker.common import WebRequest
    h = _headers("127.0.0.1", "10.42.0.37")
    wr = WebRequest("/x", {}, ip_addr=SENTINEL, http_headers=h)
    assert wr.get_client_address() == ipaddress.ip_address("10.42.0.37")
    assert wr.get_ip_address() == SENTINEL
    wr2 = WebRequest("/x", {}, ip_addr=ipaddress.ip_address("10.1.1.1"), http_headers=h)
    assert wr2.get_client_address() == ipaddress.ip_address("10.1.1.1")


# --- review fixes (L2, L3) -----------------------------------------------------


def test_header_is_dropped_unless_remote_ip_is_the_sentinel():
    r = req("127.0.0.1", "192.168.1.50", remote_ip="127.0.0.1")
    muon_floor.sanitize_client_header(r)
    assert muon_floor.CLIENT_HEADER not in r.headers


@pytest.mark.parametrize("value,expected", [
    ("10.1.2.3", caller.LAN), ("172.16.9.9", caller.LAN),
    ("192.168.0.7", caller.LAN), ("169.254.1.1", caller.LAN),
    ("fe80::1", caller.LAN),
    ("100.64.0.5", caller.REMOTE),        # CGNAT
    ("198.51.100.7", caller.REMOTE),      # TEST-NET-2
    ("2001:1::1", caller.REMOTE),         # 2001::/23 special-purpose
    ("fd00::5", caller.REMOTE),           # ULA outside the printer's prefixes
])
def test_lan_is_the_contract_list_only(value, expected):
    assert kind_for("127.0.0.1", value) == expected
