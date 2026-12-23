"""KAN-9774 / KAN-12797: a set connection password gates signed-out guests
through muon-link.

muon-link admits a stranger on an Open printer and mints a ``muon_gateway``
token per request, so the password used to stop nobody there. While it is set,
such a guest reaches discovery and the emergency stop only. The token request
lines below are muon-link's own shapes (credential.rs, ``session_request``).

Stubbed in the shape of test_muon_panel_login.py.
"""
from __future__ import annotations

import ipaddress
import json
from types import SimpleNamespace
from typing import Any, Dict, Optional

import pytest
from tornado.web import HTTPError

from moonraker import muon_access_policy, muon_floor
from moonraker.common import BaseRemoteConnection, RequestType
from moonraker.components import application, muon_gateway
from moonraker.components import authorization as auth_mod
from moonraker.components.muon_gateway import GatewayUser
from moonraker.utils.exceptions import ServerError

from test_muon_panel_login import (
    LAN, LOOPBACK, SENTINEL, TestPanelCredentialBoundary, _authorization, _run)

BLUETOOTH = "192.0.2.2"
CLIENT = "0123456789abcdef"

_socket = TestPanelCredentialBoundary._socket


def _line(level: Optional[str], role: str, **extra: Any) -> bytes:
    request: Dict[str, Any] = {"client": CLIENT}
    if level is not None:
        request.update(level=level, role=role, principal=f"device:{CLIENT}",
                       **extra)
    return json.dumps(request).encode()


# (address, token request) for each way muon-link admits a stranger.
GUESTS = {
    "lan-gate": (SENTINEL, _line("signed_out_guest", "operator", home=True)),
    "webtransport": (SENTINEL, _line("signed_out_guest", "operator")),
    "iroh-direct": (SENTINEL, _line("signed_out_guest", "operator", home=True)),
    "bluetooth": (BLUETOOTH, _line("signed_out_guest", "operator")),
    "nearby-estop": (SENTINEL, _line("signed_out_guest", "viewer")),
    "no-principal": (SENTINEL, _line(None, "")),
}
# muon-link admits no stranger over the relay: only these arrive there.
ENROLLED = {
    "paired": (SENTINEL, _line("admin", "operator")),
    "grant": (SENTINEL, _line("signed_in_guest", "operator")),
    "member": (SENTINEL, _line("member", "viewer")),
    "bluetooth-paired": (BLUETOOTH, _line("admin", "operator")),
}

# (path, verb) a signed-out guest keeps, and some of what it loses.
KEPT = [
    ("/server/info", "GET"), ("/access/info", "GET"),
    ("/server/muon/identity", "GET"), ("/printer/emergency_stop", "POST"),
    ("/websocket", "GET"), ("/server/jsonrpc", "POST"),
]
LOST = [
    ("/server/files/upload", "POST"), ("/server/files/list", "GET"),
    ("/server/files/gcodes/a.gcode", "GET"),
    ("/server/files/gcodes/.thumbs/a.png", "GET"),
    ("/server/files/gcodes/a.gcode", "DELETE"),
    ("/printer/gcode/script", "POST"), ("/printer/print/start", "POST"),
    ("/printer/emergency_stop", "GET"), ("/printer/objects/query", "GET"),
    ("/machine/reboot", "POST"), ("/machine/system_info", "GET"),
    ("/server/database/item", "GET"), ("/access/login", "POST"),
    ("/access/oneshot_token", "GET"), ("/access/api_key", "GET"),
    ("/server/muon/identity/name", "POST"), ("/klippysocket", "GET"),
    ("/server/info/", "GET"),
]


@pytest.fixture(autouse=True)
def _setup_is_complete():
    muon_floor.set_setup_complete_source(lambda: True)
    yield
    muon_floor.set_setup_complete_source(None)


def _user(line: bytes) -> GatewayUser:
    return GatewayUser(
        f"muon-link:{CLIENT}", "", source="muon_gateway",
        **muon_gateway.parse_principal(line))


def _printer(password: bool = True):
    auth = _authorization()
    handle = SimpleNamespace(cancel=lambda: None)
    auth.server.loop.delay_callback = lambda *_a: handle  # type: ignore
    if password:
        _run(auth.set_panel_login("correct horse"))
    return auth


def _send(
    auth: Any, shape: Any, path: str, verb: str, auth_required: bool = True
) -> Any:
    """One request as muon-link makes it: a fresh one-shot token on it."""
    address, line = shape
    user = _user(line)
    token = auth.get_oneshot_token(ipaddress.ip_address(address), user)
    request = SimpleNamespace(
        method=verb, path=path, remote_ip=address, headers={},
        query_arguments={}, arguments={"token": [token.encode()]})
    got = _run(auth.authenticate_request(request, auth_required))
    assert got is user
    return got


def _refused(auth: Any, shape: Any, path: str, verb: str, required: bool) -> None:
    with pytest.raises(HTTPError) as err:
        _send(auth, shape, path, verb, required)
    assert err.value.status_code == 401


@pytest.mark.parametrize("path,verb", KEPT)
@pytest.mark.parametrize("guest", GUESTS)
def test_a_guest_keeps_discovery_and_the_stop(guest, path, verb):
    _send(_printer(), GUESTS[guest], path, verb)


@pytest.mark.parametrize("required", [True, False])
@pytest.mark.parametrize("path,verb", LOST)
@pytest.mark.parametrize("guest", GUESTS)
def test_a_guest_loses_everything_else(guest, path, verb, required):
    _refused(_printer(), GUESTS[guest], path, verb, required)


@pytest.mark.parametrize("path,verb", KEPT + LOST)
@pytest.mark.parametrize("guest", GUESTS)
def test_without_a_password_a_guest_is_as_before(guest, path, verb):
    _send(_printer(password=False), GUESTS[guest], path, verb)


@pytest.mark.parametrize("path,verb", KEPT + LOST)
@pytest.mark.parametrize("who", ENROLLED)
def test_paired_and_granted_clients_are_unchanged(who, path, verb):
    _send(_printer(), ENROLLED[who], path, verb)


def test_a_route_prefix_is_removed_first():
    auth = _printer()
    app = SimpleNamespace(parse_endpoint=lambda p: p[len("/moon"):])
    lookup = auth.server.lookup_component
    auth.server.lookup_component = lambda name, default=None: (  # type: ignore
        app if name == "application" else lookup(name, default))
    _send(auth, GUESTS["lan-gate"], "/moon/server/info", "GET")
    _refused(auth, GUESTS["lan-gate"], "/moon/machine/reboot", "POST", True)


@pytest.mark.parametrize("guest", GUESTS)
def test_a_check_that_fails_refuses_the_guest_but_not_the_stop(guest):
    auth = _printer(password=False)

    def broken() -> bool:
        raise RuntimeError("database")

    auth.panel_login_set = broken
    _refused(auth, GUESTS[guest], "/printer/gcode/script", "POST", True)
    _send(auth, GUESTS[guest], "/printer/emergency_stop", "POST")


def test_the_bluetooth_setup_phone_is_left_to_the_setup_rule():
    auth = _printer()
    muon_floor.set_setup_complete_source(lambda: False)
    shape = (BLUETOOTH, _line(None, ""))
    _send(auth, shape, "/server/muon/setup", "GET")
    muon_floor.set_setup_complete_source(lambda: True)
    _refused(auth, shape, "/server/muon/setup", "GET", True)


def test_the_panel_and_the_signed_in_owner_are_unaffected():
    auth = _printer()
    request = SimpleNamespace(
        method="POST", path="/machine/reboot", remote_ip=LOOPBACK, headers={},
        query_arguments={}, arguments={})
    assert _run(auth.authenticate_request(request)).username == \
        auth_mod.TRUSTED_USER
    owner = auth.users[muon_floor.PANEL_LOGIN_USER]
    assert auth.panel_password_allows(owner, ipaddress.ip_address(LAN))
    auth.check_password_guest(
        owner, ipaddress.ip_address(LAN), "/printer/gcode/script")


@pytest.mark.parametrize("password", [True, False])
def test_the_api_key_is_as_before(password):
    auth = _printer(password)
    auth.enable_api_key = True
    ip = ipaddress.ip_address(LAN)
    if password:
        with pytest.raises(ServerError):
            auth.validate_api_key("k", ip)
    else:
        assert auth.validate_api_key("k", ip).username == auth_mod.API_USER
    assert auth.validate_api_key(
        "k", ipaddress.ip_address(LOOPBACK)).username == auth_mod.API_USER


# -- JSON-RPC: over the websocket, and over POST /server/jsonrpc --------------

CALLS_KEPT = [
    "/server/info", "/access/info", "/server/muon/identity", "emergency_stop"]
CALLS_LOST = [
    "/printer/print/start", "gcode/script", "objects/subscribe",
    "/server/files/upload", "/machine/reboot", "/access/login",
    "/server/connection/identify"]


def _rpc(auth: Any, sc: Any, endpoint: str) -> None:
    sc.server = auth.server
    api = SimpleNamespace(endpoint=endpoint, auth_required=True)
    BaseRemoteConnection.screen_rpc_request(sc, api, RequestType.GET, {})


def _http_rpc(auth: Any, address: str, user: Any, endpoint: str) -> None:
    handler = application.RPCHandler.__new__(application.RPCHandler)
    handler.server = auth.server
    handler.request = SimpleNamespace(remote_ip=address)
    handler._current_user = user
    api = SimpleNamespace(endpoint=endpoint, auth_required=True)
    handler.screen_rpc_request(api, RequestType.GET, {})


@pytest.mark.parametrize("guest", GUESTS)
def test_a_socket_opened_before_the_password_is_closed(guest):
    auth = _printer(password=False)
    address, line = GUESTS[guest]
    sc = _socket(address, _user(line))
    auth.server.wsm.clients = {sc.uid: sc}
    _rpc(auth, sc, "gcode/script")
    _run(auth.set_panel_login("correct horse"))
    assert sc.closed
    # Still refused call by call, should the close not land.
    sc._user_info = _user(line)
    with pytest.raises(ServerError):
        _rpc(auth, sc, "gcode/script")


@pytest.mark.parametrize("guest", GUESTS)
def test_a_guest_socket_may_stop_the_printer_and_hears_nothing(guest):
    auth = _printer()
    address, line = GUESTS[guest]
    sc = _socket(address, _user(line))
    heard: list = []
    sc.queue_message = heard.append
    auth.server.wsm.add_client(sc)
    assert not sc.closed
    for endpoint in CALLS_KEPT:
        _rpc(auth, sc, endpoint)
        _http_rpc(auth, address, _user(line), endpoint)
    for endpoint in CALLS_LOST:
        with pytest.raises(ServerError):
            _rpc(auth, sc, endpoint)
        with pytest.raises(ServerError):
            _http_rpc(auth, address, _user(line), endpoint)
    auth.server.wsm.notify_clients("gcode_response", ["ok"])
    assert heard == []


@pytest.mark.parametrize("who", ENROLLED)
def test_an_enrolled_socket_is_unchanged(who):
    auth = _printer(password=False)
    address, line = ENROLLED[who]
    sc = _socket(address, _user(line))
    heard: list = []
    sc.queue_message = heard.append
    auth.server.wsm.clients = {sc.uid: sc}
    _run(auth.set_panel_login("correct horse"))
    assert not sc.closed
    for endpoint in CALLS_KEPT + CALLS_LOST:
        _rpc(auth, sc, endpoint)
        if endpoint != "objects/subscribe":  # never over HTTP, for anyone
            _http_rpc(auth, address, _user(line), endpoint)
    auth.server.wsm.notify_clients("gcode_response", ["ok"])
    assert len(heard) == 1


@pytest.mark.parametrize("guest", GUESTS)
def test_the_access_table_still_allows_the_guest_the_stop(guest):
    address, line = GUESTS[guest]
    muon_access_policy.set_state(muon_access_policy.AccessState(
        entry=muon_access_policy.ENTRY_OPEN))
    try:
        muon_access_policy.check_access(
            "emergency_stop", RequestType.POST, {}, None,
            ipaddress.ip_address(address), _user(line))
    finally:
        muon_access_policy.set_state(None)


# KAN-12440: the claim of a no-access stop token narrows it to the stop
NEARBY_STOP = {
    name: (address, _line("signed_out_guest", "viewer", nearby_estop=True))
    for name, address in (("network", SENTINEL), ("bluetooth", BLUETOOTH))
}


@pytest.mark.parametrize("password", [True, False])
@pytest.mark.parametrize("shape", list(NEARBY_STOP))
def test_a_stop_token_is_accepted_for_the_stop_alone(
    shape: str, password: bool
) -> None:
    auth = _printer(password)
    for path, verb in (("/printer/emergency_stop", "POST"),
                       ("/websocket", "GET"), ("/server/jsonrpc", "POST")):
        _send(auth, NEARBY_STOP[shape], path, verb)
    for path, verb in LOST + [("/server/info", "GET"),
                              ("/access/info", "GET")]:
        with pytest.raises(HTTPError) as err:
            _send(auth, NEARBY_STOP[shape], path, verb, False)
        assert err.value.status_code == 403, path
