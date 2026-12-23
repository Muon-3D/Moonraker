"""Confirm a print start at the printer's own screen:
server.muon.panel.confirm_start (components/muon_panel_start.py).

Every call goes through APIDefinition.request, so the floor, the level table
and the handler's own check all run, as they do for a real client.
"""
from __future__ import annotations

import asyncio
import ipaddress
from typing import Any, Dict, List, Optional, Tuple

import pytest
from tornado.httputil import HTTPHeaders
from tornado.web import HTTPError

from moonraker import muon_access_policy as policy
from moonraker import muon_floor
from moonraker.common import APIDefinition, RequestType
from moonraker.components import klippy_connection, muon_panel_start
from moonraker.utils.exceptions import ServerError
from moonraker.utils.real_ip import validate_real_ip_header

from muon_access_fakes import HTTP, LAN, LOOPBACK, SENTINEL, caller

Who = Tuple[Any, Any, Any]


@pytest.fixture(autouse=True)
def _reset():
    cache = dict(APIDefinition._cache)
    guard = policy._files
    APIDefinition._cache.clear()
    policy.set_files(None)
    # Open, with the LAN at home: Control and a browser at home pass the
    # level table, so the refusal they meet is this endpoint's own.
    policy.set_state(policy.AccessState(
        entry=policy.ENTRY_OPEN, owner=policy.OWNER_ACCOUNT,
        home=policy.HomeNetwork.from_interface_addresses(
            [(ipaddress.ip_address("192.168.1.10"), 24)])))
    try:
        yield
    finally:
        APIDefinition._cache.clear()
        APIDefinition._cache.update(cache)
        policy.set_files(guard)
        policy.set_state(None)
        muon_floor.set_protection_level(muon_floor.LEVEL_OPEN)


class Klippy:
    """klippy_connection: records what is forwarded, answers like Klipper."""

    def __init__(self) -> None:
        self.sent: List[Tuple[str, Dict[str, Any]]] = []
        self.answer: Any = {"released": True, "hold_id": 1}
        self.error: Optional[ServerError] = None

    async def request(self, web_request: Any) -> Any:
        self.sent.append((web_request.get_endpoint(),
                          dict(web_request.get_args())))
        if self.error is not None:
            raise self.error
        return self.answer


class Server:
    error = ServerError

    def __init__(self) -> None:
        self.klippy = Klippy()
        self.components: Dict[str, Any] = {
            "klippy_connection": self.klippy, "klippy_apis": object()}
        self.endpoints: Dict[str, APIDefinition] = {}

    def lookup_component(self, name: str, default: Any = None) -> Any:
        return self.components.get(name, default)

    def register_endpoint(self, path: str, verbs: Any, handler: Any,
                          *args: Any, **kwargs: Any) -> None:
        self.endpoints[path] = APIDefinition.create(path, verbs, handler)


def call(server: Server, who: Who, **args: Any) -> Any:
    api = server.endpoints[muon_panel_start.ENDPOINT]
    transport, ip, user = who
    return asyncio.run(api.request(dict(args), RequestType.POST, transport,
                                   ip, user))


def refused(server: Server, who: Who, **args: Any) -> ServerError:
    with pytest.raises(ServerError) as err:
        call(server, who, **args)
    return err.value


def make() -> Server:
    server = Server()
    muon_panel_start.PanelStart(server)  # type: ignore[arg-type]
    return server


SCREEN: Who = (HTTP, LOOPBACK, None)


class TestWhoMayConfirm:
    def test_the_allow_list_is_the_printers_own_screen_only(self):
        """The one place that decides. Changing who may confirm is a change
        here, and this test says what it is today."""
        may = muon_panel_start.may_confirm_start
        assert may(HTTP, ipaddress.ip_address("127.0.0.1"))
        assert may(HTTP, ipaddress.ip_address("::1"))
        assert may(HTTP, ipaddress.ip_address("::ffff:127.0.0.1"))
        for ip in ("192.168.1.50", "10.42.0.12", "192.0.2.1", "192.0.2.2",
                   "fe80::1", "8.8.8.8"):
            assert not may(HTTP, ipaddress.ip_address(ip)), ip
        assert not may(HTTP, None)
        assert not may(None, None)

    def test_the_printers_screen_is_forwarded(self):
        server = make()
        assert call(server, SCREEN) == {"released": True, "hold_id": 1}
        assert server.klippy.sent == [("machine/start_confirm", {})]

    def test_ipv6_loopback(self):
        server = make()
        call(server, (HTTP, ipaddress.ip_address("::1"), None))
        assert len(server.klippy.sent) == 1

    def test_a_lan_address_is_refused(self):
        server = make()
        err = refused(server, caller({"kind": "home"}))
        assert err.status_code == 403
        assert err.body == {  # type: ignore[attr-defined]
            "reason": "not_here",
            "message": "Press Start on the printer's screen."}
        assert server.klippy.sent == []

    def test_a_lan_password_user_is_refused(self):
        server = make()
        err = refused(server, caller({"kind": "password"}))
        assert err.status_code == 403
        assert server.klippy.sent == []

    @pytest.mark.parametrize("level", ["admin", "member"])
    def test_the_gateway_placeholder_is_refused(self, level: str):
        server = make()
        err = refused(server, caller({
            "kind": "gateway", "principal": "p", "level": level,
            "role": "operator", "home": False}))
        assert err.status_code == 403
        assert server.klippy.sent == []

    def test_the_gateway_placeholder_without_a_token_is_refused(self):
        server = make()
        for ip in (SENTINEL, ipaddress.ip_address("192.0.2.2")):
            assert refused(server, (HTTP, ip, None)).status_code == 403
        assert server.klippy.sent == []

    def test_no_address_is_refused(self):
        server = make()
        policy.set_state(None)
        assert refused(server, (HTTP, None, None)).status_code == 403
        assert server.klippy.sent == []

    def test_a_header_from_a_local_peer_naming_another_address_is_refused(self):
        """Tornado (xheaders) takes the address from X-Real-IP. Moonraker
        listens on loopback only and nginx replaces the header, so a local
        peer that is not nginx is the only one that can send one: whatever it
        names other than loopback, the request carries that address and is
        refused."""
        server = make()
        for named in ("192.168.1.50", "192.0.2.1"):
            ip = ipaddress.ip_address(named)
            assert refused(server, (HTTP, ip, None)).status_code == 403

    @pytest.mark.parametrize("values", [
        ("127.0.0.1", "127.0.0.1"), ("127.0.0.1", "192.168.1.50"),
        ("not-an-ip",), ("127.0.0.1, 192.168.1.50",)])
    def test_an_ambiguous_or_malformed_header_is_refused_before(self, values):
        headers = HTTPHeaders()
        for v in values:
            headers.add("X-Real-IP", v)
        with pytest.raises(HTTPError) as err:
            validate_real_ip_header(headers)
        assert err.value.status_code == 403


class TestTheForward:
    def test_a_hold_id_is_passed_on(self):
        server = make()
        call(server, SCREEN, hold_id=3)
        assert server.klippy.sent == [("machine/start_confirm",
                                       {"hold_id": 3})]

    def test_klippers_refusal_is_the_answer(self):
        server = make()
        server.klippy.answer = {"released": False, "reason": "not ready",
                                "missing": ["plate_absent"], "hold_id": 2}
        assert call(server, SCREEN) == server.klippy.answer

    def test_an_older_klipper_without_the_webhook(self):
        server = make()
        server.klippy.error = ServerError(
            "webhooks: No registered callback for path "
            "'machine/start_confirm'", 400)
        err = refused(server, SCREEN)
        assert err.status_code == 501
        assert err.body["reason"] == "not_available"  # type: ignore

    def test_klipper_not_connected_is_passed_on(self):
        server = make()
        server.klippy.error = ServerError("Klippy Host not connected", 503)
        assert refused(server, SCREEN).status_code == 503

    def test_a_hold_id_must_be_a_number(self):
        server = make()
        assert refused(server, SCREEN, hold_id="x").status_code == 400
        assert server.klippy.sent == []


class TestTheWebhookIsReachedThroughThisEndpoint:
    def test_only_through_this_endpoint(self):
        registered: List[str] = []

        class Apis:
            async def list_endpoints(self, default: Any = None) -> Any:
                return {"endpoints": ["info", "pause_resume/cancel",
                                      "machine/start_confirm",
                                      "list_endpoints"]}

        class Srv:
            def register_endpoint(self, ep: str, *args: Any,
                                  **kwargs: Any) -> None:
                registered.append(ep)

        conn = type("Conn", (), {"klippy_apis": Apis(), "server": Srv(),
                                  "request": None})()
        asyncio.run(klippy_connection.KlippyConnection._request_endpoints(
            conn))  # type: ignore[arg-type]
        assert registered == ["info", "pause_resume/cancel"]
        assert "machine/start_confirm" in \
            klippy_connection.PRIVATE_KLIPPY_ENDPOINTS

    def test_the_level_table_treats_it_as_a_print_action(self):
        actions = policy.classify(
            muon_panel_start.ENDPOINT, RequestType.POST, {})
        assert [a.name for a in actions] == ["print"]
