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


def req(peer: str, value=None):
    headers = HTTPHeaders()
    if value is not None:
        headers[muon_floor.CLIENT_HEADER] = value
    ctx = SimpleNamespace(address=(peer, 54321))
    return SimpleNamespace(headers=headers, connection=SimpleNamespace(context=ctx))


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
    assert kind_for("::1", "fd00::5") == caller.LAN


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
