"""KAN-9774 B1 regression: a gate-minted token authenticates THROUGH the real
authenticate_request with a LAN client behind the gate.

The gate's one-shot token is bound to the sentinel 192.0.2.1 (muon_gateway), the
request arrives with X-Real-IP 192.0.2.1 and the real client in X-Muon-Client-Ip
from a loopback peer. The token must be accepted (no IP mismatch) and the caller
classified by the client address.
"""
from __future__ import annotations

import ipaddress
from types import SimpleNamespace
from typing import Any, Dict

import pytest

from moonraker import muon_floor
from moonraker.components.muon_setup import caller

from test_muon_access_floor import _printer, _run

SENTINEL = ipaddress.ip_address("192.0.2.1")


class _GateRequest:
    """What authenticate_request reads, as the gate delivers it."""

    def __init__(self, token: str, client: str, peer: str = "127.0.0.1",
                 remote_ip: str = "192.0.2.1") -> None:
        self.method = "GET"
        self.remote_ip = remote_ip
        self.headers: Dict[str, str] = {muon_floor.CLIENT_HEADER: client}
        self.query_arguments: Dict[str, Any] = {}
        self.arguments: Dict[str, Any] = {"token": [token.encode()]}
        self.connection = SimpleNamespace(
            context=SimpleNamespace(address=(peer, 40000)))


def _mint(auth) -> str:
    user = muon_floor_user()
    token = auth.get_oneshot_token(SENTINEL, user)
    # The stub event loop returns no timer handle; give the entry one.
    ip, who, _hdl = auth.oneshot_tokens[token]
    auth.oneshot_tokens[token] = (ip, who, SimpleNamespace(cancel=lambda: None))
    return token


def muon_floor_user():
    from moonraker.components.muon_gateway import GatewayUser
    return GatewayUser(username="muon-link:ab12", password="",
                       source="muon_gateway")


@pytest.mark.parametrize("client,kind", [
    ("192.168.1.50", caller.LAN), ("10.42.0.37", caller.HOTSPOT),
])
def test_a_gate_token_authenticates_and_classifies_by_client(client, kind):
    auth, _server = _printer()
    request = _GateRequest(_mint(auth), client)
    user = _run(auth.authenticate_request(request))  # type: ignore[arg-type]
    assert user is not None and user.source == muon_floor.GATEWAY_USER_SOURCE
    headers = request.headers
    assert muon_floor.forwarded_client_address(headers) == ipaddress.ip_address(client)
    assert caller._kind(
        object(), user, SENTINEL,
        muon_floor.forwarded_client_address(headers)) == kind


def test_the_same_token_from_a_non_gate_peer_gets_no_client_address():
    auth, _server = _printer()
    request = _GateRequest(_mint(auth), "10.42.0.37", peer="192.168.1.9")
    user = _run(auth.authenticate_request(request))  # type: ignore[arg-type]
    assert muon_floor.CLIENT_HEADER not in request.headers
    assert user is not None
    assert caller._kind(object(), user, SENTINEL, None) == caller.REMOTE
