"""KAN-12440: with a connection password set, a signed-out caller on the
printer's own networks can still send the emergency stop, unless the owner has
switched that off.

A real HTTP server, request handler and Authorization; the connections come
from this machine, as the printer's proxy's do, so X-Real-IP names the caller.
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import os
import time
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

import pytest
import tornado.web
from tornado.httpclient import AsyncHTTPClient
from tornado.httpserver import HTTPServer
from tornado.testing import bind_unused_port
from tornado.web import HTTPError

from moonraker.common import APIDefinition, RequestType, WebRequest
from moonraker.components import application
from moonraker.components import authorization as auth_mod
from moonraker.components.aux_api_proxy import AuxAutoProxy
from moonraker.utils.exceptions import ServerError

from test_muon_panel_login import _authorization, _run

LAN = "192.168.1.50"
OUTSIDE = "8.8.8.8"
GATEWAY = "192.0.2.1"
STOP = "/printer/emergency_stop"


def _printer(switch: Any, password: bool = True) -> Any:
    auth = _authorization()
    auth.cors_domains = [r".*://.*\.local", r".*://control\.muon3d\.com"]
    auth.nearby_estop_path = str(switch)
    handle = SimpleNamespace(cancel=lambda: None)
    auth.server.loop.delay_callback = lambda *_a: handle  # type: ignore
    if password:
        _run(auth.set_panel_login("correct horse"))
    return auth


def _send(
    auth: Any, path: str, verb: str, ip: str,
    headers: Optional[Dict[str, str]] = None, extra: Any = None
) -> Any:
    reached = []

    async def callback(web_request: Any) -> str:
        reached.append(web_request.get_endpoint())
        return "ok"

    server = SimpleNamespace(
        lookup_component=lambda n, d=None: auth if n == "authorization" else d,
        is_verbose_enabled=lambda: False, error=ServerError)

    async def run() -> Any:
        APIDefinition._cache.clear()
        definitions = [
            APIDefinition.create(
                "emergency_stop", ["GET", "POST"], callback, is_remote=True),
            APIDefinition.create(
                "gcode/script", ["GET", "POST"], callback, is_remote=True),
        ]
        if extra is not None:
            endpoint, proxy = extra
            definitions.append(APIDefinition.create(
                endpoint, ["GET"], proxy._identity_handler))
        app = tornado.web.Application(
            [(d.http_path, application.DynamicRequestHandler,
              {"api_definition": d}) for d in definitions],
            server=server)
        sock, port = bind_unused_port()
        http = HTTPServer(app, xheaders=True)
        http.add_sockets([sock])
        client = AsyncHTTPClient(force_instance=True)
        try:
            response = await client.fetch(
                f"http://127.0.0.1:{port}{path}", method=verb,
                body=b"" if verb == "POST" else None,
                headers={"X-Real-IP": ip, **(headers or {})},
                raise_error=False)
        finally:
            client.close()
            http.stop()
            APIDefinition._cache.clear()
        return response.code, response.body, reached

    return asyncio.run(run())


def _switch(tmp_path: Any, content: Optional[bytes]) -> Any:
    path = tmp_path / "nearby_estop"
    if content is not None:
        path.write_bytes(content)
    return path


@pytest.mark.parametrize("content", [
    None, b"", b"on\n", b"of", b"off?", b"OFF", b"\0", b"no"])
def test_passes_unless_the_switch_says_off(tmp_path: Any, content: Any) -> None:
    auth = _printer(_switch(tmp_path, content))
    code, body, reached = _send(auth, STOP, "POST", LAN)
    assert (code, reached) == (200, ["emergency_stop"])
    assert json.loads(body) == {"result": "ok"}


def test_passes_when_the_switch_cannot_be_read(tmp_path: Any) -> None:
    auth = _printer(tmp_path)  # a directory
    assert _send(auth, STOP, "POST", LAN)[0] == 200


@pytest.mark.parametrize("content", [b"off\n", b"off", b" off \n"])
def test_refused_when_the_switch_is_off(tmp_path: Any, content: bytes) -> None:
    auth = _printer(_switch(tmp_path, content))
    code, _, reached = _send(auth, STOP, "POST", LAN)
    assert (code, reached) == (401, [])


def test_the_switch_is_read_at_each_stop(tmp_path: Any) -> None:
    path = _switch(tmp_path, b"off\n")
    auth = _printer(path)
    assert _send(auth, STOP, "POST", LAN)[0] == 401
    path.write_bytes(b"on\n")
    assert _send(auth, STOP, "POST", LAN)[0] == 200


@pytest.mark.parametrize("ip", [OUTSIDE, GATEWAY, "192.0.2.2", "2001:db8::1"])
def test_callers_from_elsewhere_are_refused(tmp_path: Any, ip: str) -> None:
    auth = _printer(_switch(tmp_path, None))
    assert _send(auth, STOP, "POST", ip)[::2] == (401, [])


def test_a_forwarded_for_header_does_not_override_the_proxy(
    tmp_path: Any
) -> None:
    auth = _printer(_switch(tmp_path, None))
    headers = {"X-Forwarded-For": LAN}
    assert _send(auth, STOP, "POST", OUTSIDE, headers)[0] == 401


@pytest.mark.parametrize("peer,claimed,allowed", [
    (OUTSIDE, LAN, False),       # an outside peer's headers count for nothing
    (OUTSIDE, "127.0.0.1", False),
    (LAN, OUTSIDE, True),        # its own address is what counts
    ("127.0.0.1", LAN, True),    # the printer's proxy is believed
    ("127.0.0.1", OUTSIDE, False),
])
def test_only_a_proxy_on_the_printer_names_the_caller(
    tmp_path: Any, peer: str, claimed: str, allowed: bool
) -> None:
    auth = _printer(_switch(tmp_path, None))
    request = SimpleNamespace(
        method="POST", path=STOP, remote_ip=claimed,
        headers={"X-Real-IP": claimed, "X-Forwarded-For": claimed},
        query_arguments={}, arguments={},
        connection=SimpleNamespace(
            context=SimpleNamespace(_orig_remote_ip=peer)))
    assert _run(auth._nearby_request_allowed(request)) is allowed
    if not allowed and ipaddress.ip_address(claimed).is_global:
        with pytest.raises(HTTPError):
            _run(auth.authenticate_request(request))


@pytest.mark.parametrize("origin,code", [
    ("http://example.com", 401),
    ("null", 401),
    ("http://m1.local.example.com", 401),
    ("http://m1.local", 200),
    ("https://control.muon3d.com", 200),
    ("http://192.168.1.10", 200),
    ("http://printer.local", 200),  # the page was served by this name
])
def test_a_foreign_website_stays_refused(
    tmp_path: Any, origin: str, code: int
) -> None:
    auth = _printer(_switch(tmp_path, None))
    headers = {"Origin": origin, "Host": "printer.local"}
    assert _send(auth, STOP, "POST", LAN, headers)[0] == code


@pytest.mark.parametrize("path,verb", [
    (STOP, "GET"),
    ("/printer/gcode/script?script=M112", "POST"),
    ("/printer/gcode/script?script=M112", "GET"),
])
def test_nothing_else_opens(tmp_path: Any, path: str, verb: str) -> None:
    auth = _printer(_switch(tmp_path, None))
    assert _send(auth, path, verb, LAN)[::2] == (401, [])


def test_a_lapsed_sign_in_does_not_stand_in_the_way(tmp_path: Any) -> None:
    auth = _printer(_switch(tmp_path, None))
    headers = {"Authorization": "Bearer not.a.token"}
    assert _send(auth, STOP, "POST", LAN, headers)[0] == 200


IDENTITY = "/server/muon/identity"
IDENTITY_FIELDS = {
    "name", "source", "derived_name", "suffix", "display", "endpoint_id",
    "fingerprint",
}


def _read_identity(
    auth: Any, ip: str, headers: Optional[Dict[str, str]] = None,
    path: str = IDENTITY, verb: str = "GET"
) -> Any:
    """The real identity handler over a stand-in Aux API and database."""
    async def get(_: str) -> Dict[str, Any]:
        return {"name": "brave otter", "suffix": "1a2b", "ssid": "muon-1a2b",
                "endpoint_id": "e" * 8, "fingerprint": "f" * 8}

    async def get_item(*_: Any) -> None:
        return None

    proxy = AuxAutoProxy.__new__(AuxAutoProxy)
    proxy.server = SimpleNamespace(  # type: ignore
        lookup_component=lambda n, d=None: d, error=ServerError)
    proxy.database = SimpleNamespace(get_item=get_item)  # type: ignore
    proxy._get_or_unavailable = get  # type: ignore
    return _send(auth, path, verb, ip, headers, (IDENTITY, proxy))


def test_nearby_callers_read_which_printer_it_is(tmp_path: Any) -> None:
    # the stop switch has no say here
    auth = _printer(_switch(tmp_path, b"off\n"))
    code, body, _ = _read_identity(auth, LAN)
    assert code == 200
    assert set(json.loads(body)["result"]) == IDENTITY_FIELDS


def test_the_signed_in_and_the_printer_itself_read_it_all(tmp_path: Any) -> None:
    auth = _printer(_switch(tmp_path, None))
    code, body, _ = _read_identity(auth, "127.0.0.1")
    assert code == 200
    assert set(json.loads(body)["result"]) > IDENTITY_FIELDS | {
        "ssid", "setup"}
    auth = _printer(_switch(tmp_path, None), password=False)
    code, body, _ = _read_identity(auth, LAN)
    assert "entry" in json.loads(body)["result"]


@pytest.mark.parametrize("ip,headers", [
    (OUTSIDE, None),
    (GATEWAY, None),
    (LAN, {"Origin": "http://example.com"}),
])
def test_identity_stays_closed_to_others(
    tmp_path: Any, ip: str, headers: Any
) -> None:
    auth = _printer(_switch(tmp_path, None))
    assert _read_identity(auth, ip, headers)[0] == 401


@pytest.mark.parametrize("path,verb", [
    (IDENTITY, "POST"),
    ("/server/muon/identity/name", "POST"),
    ("/server/muon/link", "GET"),
    ("/server/muon/setup", "GET"),
])
def test_other_muon_requests_are_unchanged(
    tmp_path: Any, path: str, verb: str
) -> None:
    auth = _printer(_switch(tmp_path, None))
    request = SimpleNamespace(
        method=verb, path=path, remote_ip=LAN, headers={},
        query_arguments={}, arguments={},
        connection=SimpleNamespace(
            context=SimpleNamespace(_orig_remote_ip="127.0.0.1")))
    with pytest.raises(HTTPError) as err:
        _run(auth.authenticate_request(request))
    assert err.value.status_code == 401


def _login(auth: Any, ip: str, password: str) -> Any:
    request = WebRequest(
        "/access/login", {"username": "admin", "password": password},
        RequestType.POST, ip_addr=ipaddress.ip_address(ip))
    return auth._handle_login(request)


def test_sign_ins_are_hashed_off_the_loop_one_at_a_time(
    tmp_path: Any, monkeypatch: Any
) -> None:
    auth = _printer(_switch(tmp_path, None))
    auth.login_timeout = 90
    running, most = 0, 0
    real = hashlib.pbkdf2_hmac

    def slow(*args: Any) -> bytes:
        nonlocal running, most
        running += 1
        most = max(most, running)
        time.sleep(.2)
        running -= 1
        return real(*args)

    monkeypatch.setattr(auth_mod.hashlib, "pbkdf2_hmac", slow)

    async def run() -> float:
        auth._credential_lock = asyncio.Lock()
        auth._hash_lock = asyncio.Semaphore(1)
        job = asyncio.gather(*[
            _login(auth, f"192.168.1.{n}", "wrong") for n in (1, 2, 3)
        ], return_exceptions=True)
        held, last = 0., time.monotonic()
        while not job.done():
            await asyncio.sleep(.01)
            held, last = max(held, time.monotonic() - last), time.monotonic()
        return held

    assert asyncio.run(run()) < .1
    assert most == 1


def _attempts(auth: Any) -> Any:
    auth.login_timeout = 90

    def attempt(ip: str, password: str = "wrong") -> int:
        async def run() -> Any:
            auth._credential_lock = asyncio.Lock()
            auth._hash_lock = asyncio.Semaphore(1)
            return await _login(auth, ip, password)
        try:
            asyncio.run(run())
        except ServerError as e:
            return e.status_code
        return 200
    return attempt


def test_failed_sign_ins_are_limited_per_address(
    tmp_path: Any, monkeypatch: Any
) -> None:
    auth = _printer(_switch(tmp_path, None))
    attempt = _attempts(auth)
    clock = [1000.]
    monkeypatch.setattr(auth_mod.time, "monotonic", lambda: clock[0])

    limit = auth_mod.LOGIN_FAILURE_LIMIT
    assert 429 not in [attempt(LAN) for _ in range(limit)]
    assert attempt(LAN) == 429
    assert attempt(LAN, "correct horse") == 429
    # a stranger's failures do not shut the owner out from elsewhere
    assert attempt("192.168.1.51", "correct horse") == 200
    # the stop and the identity are not sign-ins
    assert _send(auth, STOP, "POST", LAN)[0] == 200
    assert _read_identity(auth, LAN)[0] == 200
    clock[0] += auth_mod.LOGIN_FAILURE_TIME
    assert attempt(LAN, "correct horse") == 200


@pytest.mark.parametrize("shared", ["127.0.0.1", GATEWAY, "192.0.2.2"])
def test_a_shared_address_is_slowed_and_never_shut_out(
    tmp_path: Any, monkeypatch: Any, shared: str
) -> None:
    auth = _printer(_switch(tmp_path, None))
    attempt = _attempts(auth)
    waits = []

    async def wait(seconds: float) -> None:
        waits.append(seconds)

    monkeypatch.setattr(auth_mod.asyncio, "sleep", wait)
    limit = auth_mod.LOGIN_FAILURE_LIMIT
    codes = [attempt(shared) for _ in range(limit + 3)]
    assert 429 not in codes
    assert waits == [auth_mod.LOGIN_SLOW_DELAY] * 3
    assert attempt(shared, "correct horse") == 200
    assert len(auth._login_failures) == 0
    assert _send(auth, STOP, "POST", LAN)[0] == 200
    assert _read_identity(auth, LAN)[0] == 200


@pytest.mark.parametrize("host", [
    "10.42.0.1", "10.42.0.1:80", "127.0.0.1", "127.0.0.1:7125", "localhost",
    "localhost:7125", "muon-m1-1234.local", "Muon-M1-1234.local:80",
    "muon-m1-1234.local.", "printer.tail1234.ts.net", "192.168.1.20",
    "192.168.1.20:80", "[fe80::1]", "[fe80::1]:80", "[fd00::2]:7125",
    "[2001:db8::5]", "muon-m1-1234", "muon-m1-1234:80", "muon-m1-1234.lan",
    "muon-m1-1234.home.arpa",
])
def test_the_printer_is_asked_by_one_of_its_names(
    tmp_path: Any, monkeypatch: Any, host: str
) -> None:
    monkeypatch.setattr(
        auth_mod.socket, "gethostname", lambda: "Muon-M1-1234")
    auth = _printer(_switch(tmp_path, None))
    assert _send(auth, STOP, "POST", LAN, {"Host": host})[0] == 200
    assert _read_identity(auth, LAN, {"Host": host})[0] == 200


@pytest.mark.parametrize("host", [
    "example.com", "example.com:80", "printer.local.example.com",
    "ts.net.example.com", "muon-m1-1234.example.com", "localhost.example.com",
    "192.168.1.20.example.com", "other", "[::1",
])
def test_a_foreign_host_is_refused(
    tmp_path: Any, monkeypatch: Any, host: str
) -> None:
    monkeypatch.setattr(
        auth_mod.socket, "gethostname", lambda: "Muon-M1-1234")
    auth = _printer(_switch(tmp_path, None))
    for headers in ({"Host": host}, {"Host": host, "Origin": f"http://{host}"}):
        assert _send(auth, STOP, "POST", LAN, headers)[0] == 401
        assert _read_identity(auth, LAN, headers)[0] == 401


def test_unknown_user_names_are_counted_as_one(tmp_path: Any) -> None:
    auth = _printer(_switch(tmp_path, None))
    auth.login_timeout = 90

    async def run() -> List[int]:
        auth._credential_lock = asyncio.Lock()
        auth._hash_lock = asyncio.Semaphore(1)
        codes = []
        for i in range(auth_mod.LOGIN_FAILURE_LIMIT + 5):
            request = WebRequest(
                "/access/login",
                {"username": "nobody%d" % i + "x" * 1000, "password": "x"},
                RequestType.POST, ip_addr=ipaddress.ip_address(LAN))
            try:
                await auth._handle_login(request)
            except ServerError as e:
                codes.append(e.status_code)
        return codes

    codes = asyncio.run(run())
    assert codes[-5:] == [429] * 5 and 429 not in codes[:-5]
    assert list(auth._login_failures) == [(ipaddress.ip_address(LAN), "")]


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs here")
def test_a_fifo_at_the_switch_is_on_and_is_not_waited_for(tmp_path: Any) -> None:
    path = tmp_path / "nearby_estop"
    os.mkfifo(path)  # no writer: a plain open would never return
    auth = _printer(path)
    started = time.monotonic()
    assert auth._nearby_estop_on()
    assert time.monotonic() - started < 1.


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="links are followed")
def test_a_link_at_the_switch_is_on(tmp_path: Any) -> None:
    target = tmp_path / "target"
    target.write_bytes(b"off")
    path = tmp_path / "nearby_estop"
    path.symlink_to(target)
    assert _printer(path)._nearby_estop_on()


def test_only_a_file_that_says_off_is_off(tmp_path: Any) -> None:
    folder = tmp_path / "folder"
    folder.mkdir()
    assert _printer(folder)._nearby_estop_on()
    assert not _printer(_switch(tmp_path, b"off\n"))._nearby_estop_on()
