"""KAN-9774 B1: the gate's request, over REAL sockets, through the REAL handlers.

A tornado HTTPServer with ``xheaders=True`` (as Moonraker's MoonrakerApp builds
it) serves handlers built on the real ``AuthorizedRequestHandler`` and the real
``Authorization`` component. A client on loopback sends exactly what the
muon-link gate sends: ``X-Real-IP: 192.0.2.1``, ``X-Muon-Client-Ip: <client>``,
and ``?token=`` minted for the sentinel as muon_gateway mints it. It must
authenticate as the gateway user and be classified by the client address, over
HTTP and over a WebSocket upgrade, with logins open and with logins forced.

Not covered here (CI/bench): the Rust gate itself and the rendered nginx.
"""
from __future__ import annotations

import ipaddress
import json
from types import SimpleNamespace

import pytest
import tornado.web
import tornado.websocket
from tornado.httpclient import HTTPClientError, HTTPRequest
from tornado.testing import AsyncHTTPTestCase

from moonraker import muon_floor
from moonraker.components.application import AuthorizedRequestHandler
from moonraker.components.muon_gateway import GatewayUser
from moonraker.components.muon_setup import caller

from test_muon_access_floor import _printer

SENTINEL = ipaddress.ip_address("192.0.2.1")


def _who(handler) -> str:
    client = muon_floor.forwarded_client_address(handler.request.headers)
    user = handler.current_user
    return json.dumps({
        "user": getattr(user, "username", None),
        "source": getattr(user, "source", None),
        "client": None if client is None else str(client),
        "kind": caller._kind(object(), user, SENTINEL, client),
    })


class WhoHandler(AuthorizedRequestHandler):
    def initialize(self) -> None:
        super().initialize()

    async def get(self) -> None:
        self.write(_who(self))


class WhoSocket(tornado.websocket.WebSocketHandler):
    """Same prepare order as moonraker's WebSocket.prepare, then the real
    authenticate_request."""

    async def prepare(self) -> None:
        muon_floor.sanitize_client_header(self.request)
        auth = self.settings["server"].lookup_component("authorization")
        self.current_user = await auth.authenticate_request(self.request, True)

    def open(self, *args, **kwargs) -> None:
        self.write_message(_who(self))

    def check_origin(self, origin: str) -> bool:
        return True


class _ServerShim:
    def __init__(self, auth, inner) -> None:
        self.auth, self.inner = auth, inner

    def lookup_component(self, name, default=None):
        return self.auth if name == "authorization" else default

    def __getattr__(self, name):
        return getattr(self.inner, name)


class GateChain(AsyncHTTPTestCase):
    force_logins = False

    def get_httpserver_options(self):
        return {"xheaders": True}

    def get_app(self):
        self.auth, server = _printer()
        if self.force_logins:
            self.auth.force_logins = True
            self.auth.users["alice"] = SimpleNamespace(username="alice")
        shim = _ServerShim(self.auth, server)
        return tornado.web.Application(
            [(r"/who", WhoHandler), (r"/websocket", WhoSocket)], server=shim)

    def _token(self) -> str:
        user = GatewayUser(username="muon-link:ab12", password="",
                           source="muon_gateway")
        token = self.auth.get_oneshot_token(SENTINEL, user)
        ip, who, _ = self.auth.oneshot_tokens[token]
        self.auth.oneshot_tokens[token] = (
            ip, who, SimpleNamespace(cancel=lambda: None))
        return token

    def _headers(self, client: str) -> dict:
        return {"X-Real-IP": "192.0.2.1", "X-Muon-Client-Ip": client}

    def test_http_lan(self):
        r = self.fetch(f"/who?token={self._token()}",
                       headers=self._headers("192.168.1.50"))
        assert r.code == 200, r.body
        body = json.loads(r.body)
        assert body["source"] == "muon_gateway"
        assert (body["client"], body["kind"]) == ("192.168.1.50", caller.LAN)

    def test_http_hotspot(self):
        r = self.fetch(f"/who?token={self._token()}",
                       headers=self._headers("10.42.0.37"))
        assert json.loads(r.body)["kind"] == caller.HOTSPOT

    def test_http_without_the_client_header_is_remote(self):
        r = self.fetch(f"/who?token={self._token()}",
                       headers={"X-Real-IP": "192.0.2.1"})
        assert json.loads(r.body)["kind"] == caller.REMOTE

    def test_a_used_token_fails(self):
        token = self._token()
        self.fetch(f"/who?token={token}", headers=self._headers("192.168.1.50"))
        r = self.fetch(f"/who?token={token}", headers=self._headers("192.168.1.50"))
        assert r.code == 401

    def test_websocket_lan_and_hotspot(self):
        for client, kind in (("192.168.1.50", caller.LAN),
                             ("10.42.0.37", caller.HOTSPOT)):
            url = f"ws://127.0.0.1:{self.get_http_port()}/websocket?token={self._token()}"
            conn = self.io_loop.run_sync(lambda: tornado.websocket.websocket_connect(
                HTTPRequest(url, headers=self._headers(client))))
            msg = self.io_loop.run_sync(conn.read_message)
            body = json.loads(msg)
            assert body["source"] == "muon_gateway"
            assert (body["client"], body["kind"]) == (client, kind)
            conn.close()


class GateChainForcedLogins(GateChain):
    """The 'locked' shape on the Moonraker side: logins are forced and a user
    exists, so an address alone authenticates nobody; the gate's token still
    does, because the one-shot check runs before the force_logins gate."""

    force_logins = True

    def test_an_address_alone_is_refused_but_the_gate_token_is_not(self):
        r = self.fetch("/who", headers={"X-Real-IP": "192.168.1.50"})
        assert r.code == 401
        r = self.fetch(f"/who?token={self._token()}",
                       headers=self._headers("192.168.1.50"))
        assert r.code == 200
