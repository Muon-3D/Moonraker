"""KAN-13500: over HTTP, Klipper's endpoints that change something take POST
only and those that only read take GET and POST.  The stop goes through by any
verb, and the other transports have no verb.  A web page of another origin may
not change anything over HTTP, the stop apart.

A real HTTP server and request handler; for the scripts, the real
KlippyConnection over a stub Klippy.
"""
from __future__ import annotations

import ast
import asyncio
import ipaddress
import json
import logging
import pathlib
from types import SimpleNamespace
from typing import Any, Dict, List, Optional
from unittest import mock
from urllib.parse import quote

import pytest
import tornado.web
from tornado.httpclient import AsyncHTTPClient
from tornado.httpserver import HTTPServer
from tornado.testing import bind_unused_port

from moonraker import muon_access_policy
from moonraker import muon_klipper_endpoints as endpoints
from moonraker.common import (
    APIDefinition,
    APITransport,
    JsonRPC,
    KlippyState,
    RequestType,
    TransportType,
)
from moonraker.utils.exceptions import ServerError
from moonraker.components import application, klippy_connection
from moonraker.components import authorization as auth_mod

from test_muon_panel_login import _authorization
from test_print_start_stop import (
    NOT_ONLY_M112,
    ONLY_M112,
    _failing_stops,
    _Printer,
)

# What Klipper registers: register_endpoint, register_mux_endpoint and
# add_mux_endpoint in Muon3D_Klipper at 43f502c78, plus two from branches not
# merged yet: m1_machine/confirm_start (6d827cec) and muon_lights_out/frame.
# A new one goes here and into the table.
KLIPPER_REGISTERS = [
    "list_endpoints", "info", "emergency_stop", "register_remote_method",
    "objects/list", "objects/query", "objects/subscribe",
    "gcode/help", "gcode/script", "gcode/restart", "gcode/firmware_restart",
    "gcode/subscribe_output",
    "pause_resume/cancel", "pause_resume/pause", "pause_resume/resume",
    "query_endstops/status", "bed_mesh/dump_mesh",
    "motion_report/dump_stepper", "motion_report/dump_trapq",
    "adxl345/dump_adxl345", "angle/dump_angle", "bmi160/dump_bmi160",
    "icm20948/dump_icm20948", "ldc1612/dump_ldc1612", "lis2dw/dump_lis2dw",
    "load_cell/dump_force", "load_cell_probe/dump_taps",
    "mpu9250/dump_mpu9250", "tmc/stallguard_dump",
    "m1_machine/confirm_start", "muon_lights_out/frame",
]
RESERVED = ["list_endpoints", "register_remote_method",
            "gcode/subscribe_output"]
OFFERED = [e for e in KLIPPER_REGISTERS if e not in RESERVED]
READS = [e for e in OFFERED if endpoints.KLIPPER_ENDPOINTS.get(e) == "read"]
CHANGES = [e for e in OFFERED if e not in READS and e != "emergency_stop"]
UNLISTED = "muon_new/thing"
OCTOPRINT = "/api/printer/command"
STOP = "/printer/emergency_stop"


def _script_path(script: str) -> str:
    return f"/printer/gcode/script?script={quote(script)}"


def _serve(
    server: Any, definitions: List[Any], requests: List[Any],
    extra_headers: Optional[Dict[str, str]] = None
) -> List[Any]:
    """Sends (verb, path, body) requests to the handler Moonraker uses."""
    async def run() -> List[Any]:
        APIDefinition._cache.clear()
        defs = [APIDefinition.create(*args, **kw) for args, kw in definitions]
        app = tornado.web.Application(
            [(d.http_path, application.DynamicRequestHandler,
              {"api_definition": d}) for d in defs]
            + [("/server/jsonrpc", application.RPCHandler)],
            server=server)
        sock, port = bind_unused_port()
        http = HTTPServer(app, xheaders=True)
        http.add_sockets([sock])
        client = AsyncHTTPClient(force_instance=True)
        responses = []
        try:
            for verb, path, body in requests:
                headers = {"Content-Type": "application/json"} if body else {}
                headers.update(extra_headers or {})
                if verb == "POST":
                    body = body or b""
                responses.append(await client.fetch(
                    f"http://127.0.0.1:{port}{path}", method=verb, body=body,
                    headers=headers, raise_error=False))
        finally:
            client.close()
            http.stop()
            APIDefinition._cache.clear()
        return responses

    return asyncio.run(run())


def _ask(endpoint: str, verb: str, query: str = "") -> Any:
    """One request to a Klipper endpoint; returns (response, reached)."""
    reached: List[str] = []

    async def callback(web_request: Any) -> str:
        reached.append(web_request.get_endpoint())
        return "ok"

    server = SimpleNamespace(
        lookup_component=lambda n, d=None: d,
        is_verbose_enabled=lambda: False)
    definition = ((endpoint, ["GET", "POST"], callback), {"is_remote": True})
    response, = _serve(
        server, [definition], [(verb, f"/printer/{endpoint}{query}", None)])
    return response, reached


def _printer(tmp_path: Any) -> _Printer:
    printer = _Printer(tmp_path)
    printer.server.is_verbose_enabled = lambda: False  # type: ignore
    return printer


def _to_printer(printer: _Printer, requests: List[Any]) -> List[Any]:
    definitions = [
        ((name, ["GET", "POST"], printer.klippy.request), {"is_remote": True})
        for name in ("emergency_stop", "gcode/script")
    ]
    return _serve(printer.server, definitions, requests)


@pytest.mark.parametrize("endpoint", KLIPPER_REGISTERS)
def test_every_klipper_endpoint_is_listed(endpoint: str) -> None:
    assert endpoints.KLIPPER_ENDPOINTS.get(endpoint) in ("read", "change")


def test_the_table_names_nothing_else() -> None:
    assert set(endpoints.KLIPPER_ENDPOINTS) == set(KLIPPER_REGISTERS)


def test_moonrakers_own_printer_routes_take_post_only() -> None:
    root = pathlib.Path(endpoints.__file__).parent
    found: Dict[str, str] = {}
    for source in root.rglob("*.py"):
        tree = ast.parse(source.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and getattr(node.func, "attr", "") == "register_endpoint"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and str(node.args[0].value).startswith("/printer/")
            ):
                found[node.args[0].value] = ast.unparse(node.args[1])
    assert "/printer/print/start" in found
    # One that only reads would be named here
    assert {k: v for k, v in found.items() if v != "RequestType.POST"} == {}


@pytest.mark.parametrize("verb", ["GET", "HEAD"])
@pytest.mark.parametrize("endpoint", CHANGES + [UNLISTED])
def test_a_command_is_not_taken_by_get(endpoint: str, verb: str) -> None:
    response, reached = _ask(endpoint, verb)
    assert (response.code, reached) == (405, [])
    if verb == "GET":
        error = json.loads(response.body)["error"]
        assert error["message"] == "Send this as POST"
    else:
        assert not response.body


@pytest.mark.parametrize("endpoint", CHANGES + [UNLISTED])
def test_a_command_is_taken_by_post(endpoint: str) -> None:
    response, reached = _ask(endpoint, "POST")
    assert (response.code, reached) == (200, [endpoint])


@pytest.mark.parametrize("verb", ["GET", "HEAD", "POST"])
@pytest.mark.parametrize("endpoint", READS)
def test_reading_is_as_before(endpoint: str, verb: str) -> None:
    response, reached = _ask(endpoint, verb)
    assert (response.code, reached) == (200, [endpoint])
    assert bool(response.body) is (verb != "HEAD")


@pytest.mark.parametrize("verb", ["GET", "HEAD", "POST"])
def test_the_stop_goes_through_by_any_verb(tmp_path: Any, verb: str) -> None:
    printer = _printer(tmp_path)
    response, = _to_printer(printer, [(verb, STOP, None)])
    assert (response.code, printer.sent) == (200, ["emergency_stop"])


@pytest.mark.parametrize("verb", ["GET", "HEAD", "POST"])
@pytest.mark.parametrize("script", ONLY_M112)
def test_the_stop_as_a_script_goes_through_by_any_verb(
    tmp_path: Any, script: str, verb: str
) -> None:
    printer = _printer(tmp_path)
    response, = _to_printer(printer, [(verb, _script_path(script), None)])
    assert (response.code, printer.sent) == (200, ["emergency_stop"])


@pytest.mark.parametrize("verb", ["GET", "HEAD"])
@pytest.mark.parametrize("script", NOT_ONLY_M112)
def test_any_other_script_is_not_taken_by_get(
    tmp_path: Any, script: str, verb: str
) -> None:
    printer = _printer(tmp_path)
    response, = _to_printer(printer, [(verb, _script_path(script), None)])
    assert (response.code, printer.sent) == (405, [])


@pytest.mark.parametrize("path", [STOP, _script_path("M112")])
@pytest.mark.parametrize("state", ["startup", "shutdown", "disconnected"])
def test_the_stop_by_get_is_as_by_post_when_klippy_is_not_ready(
    tmp_path: Any, state: str, path: str
) -> None:
    outcomes = []
    for verb in ("POST", "GET", "HEAD"):
        (tmp_path / verb).mkdir()
        printer = _printer(tmp_path / verb)
        if state == "disconnected":
            printer.klippy.writer = None
        else:
            printer.klippy._state = KlippyState.from_string(state)
        response, = _to_printer(printer, [(verb, path, None)])
        outcomes.append((response.code, printer.sent))
    assert outcomes[1:] == [outcomes[0], outcomes[0]]
    assert outcomes[0] == (
        (503, []) if state == "disconnected" else (200, ["emergency_stop"]))


@pytest.mark.parametrize("verb", ["GET", "HEAD"])
def test_the_octoprint_command_route_takes_post_only(verb: str) -> None:
    reached: List[str] = []

    async def callback(web_request: Any) -> str:
        reached.append(web_request.get_endpoint())
        return "ok"

    server = SimpleNamespace(
        lookup_component=lambda n, d=None: d,
        is_verbose_enabled=lambda: False)
    definition = (
        (OCTOPRINT, RequestType.POST, callback, TransportType.HTTP), {})
    response, = _serve(
        server, [definition], [(verb, f"{OCTOPRINT}?command=M112", None)])
    assert (response.code, reached) == (405, [])


def test_head_on_moonrakers_own_routes_is_as_before() -> None:
    reached: List[str] = []

    async def callback(web_request: Any) -> str:
        reached.append(web_request.get_endpoint())
        return "ok"

    server = SimpleNamespace(
        lookup_component=lambda n, d=None: d,
        is_verbose_enabled=lambda: False)
    definition = (("/server/info", RequestType.GET, callback), {})
    response, = _serve(server, [definition], [("HEAD", "/server/info", None)])
    assert (response.code, reached) == (405, [])


@pytest.mark.parametrize("script,sent", [
    ("G28", "G28"), ("M112", "emergency_stop")])
def test_json_rpc_has_no_verb(tmp_path: Any, script: str, sent: str) -> None:
    printer = _printer(tmp_path)

    async def run() -> Any:
        APIDefinition._cache.clear()
        definition = APIDefinition.create(
            "gcode/script", ["GET", "POST"], printer.klippy.request,
            is_remote=True)
        rpc = JsonRPC(printer.server)  # type: ignore[arg-type]
        for request_type, name in definition.rpc_items():
            rpc.register_method(name, request_type, definition)
        try:
            return await rpc.dispatch(json.dumps({
                "jsonrpc": "2.0", "id": 1, "method": "printer.gcode.script",
                "params": {"script": script}}), APITransport())
        finally:
            APIDefinition._cache.clear()

    assert json.loads(asyncio.run(run()))["result"] == "ok"
    assert printer.sent == [sent]


def test_an_unlisted_endpoint_is_logged_once(caplog: Any) -> None:
    endpoints._unlisted.discard(UNLISTED)
    with caplog.at_level(logging.INFO):
        endpoints.note_endpoint(UNLISTED)
        endpoints.note_endpoint(UNLISTED)
        endpoints.note_endpoint("objects/query")
    assert len([r for r in caplog.records if UNLISTED in r.message]) == 1
    assert not [r for r in caplog.records if "objects/query" in r.message]


# cors_domains as the M1's Moonraker config has them
M1_CORS = [
    "*://*.local", "*://control.muon3d.com", "https://slicer.muon3d.com",
    "*://localhost:100", "*://127.0.0.1:100", "*://localhost:5173",
]
EVIL = "https://evil.example"
IP_HOST = "192.168.1.50"


def _from_page(
    origin: Optional[str], host: str, path: str, verb: str = "POST",
    body: Optional[bytes] = None, trusted: str = "127.0.0.0/8",
    extra: Any = None, signed: bool = True
) -> Any:
    """One request with that Origin and Host; returns (response, reached).
    The real check_cors judges; who is signed in is given."""
    auth = _authorization()
    auth.cors_domains = [
        d.replace(".", "\\.").replace("*", ".*") for d in M1_CORS]
    auth.trusted_ranges = [ipaddress.ip_network(trusted)]

    async def signed_in(*_: Any) -> Any:
        return auth.users[auth_mod.API_USER] if signed else None

    auth.authenticate_request = signed_in  # type: ignore
    reached: List[str] = []

    async def callback(web_request: Any) -> str:
        reached.append(web_request.get_endpoint())
        return "ok"

    components = {"authorization": auth, **(extra or {})}
    server = SimpleNamespace(
        lookup_component=lambda n, d=None: components.get(n, d),
        is_verbose_enabled=lambda: False)
    klippy = components.get("klippy_connection")
    stop = callback if klippy is None else klippy.request
    definitions: List[Any] = [
        (("emergency_stop", ["GET", "POST"], stop), {"is_remote": True})
    ]
    definitions += [
        ((name, ["GET", "POST"], callback), {"is_remote": True})
        for name in ("gcode/script", "objects/query", "pause_resume/cancel")
    ]
    both = RequestType.POST | RequestType.DELETE
    definitions += [
        ((OCTOPRINT, RequestType.POST, callback, TransportType.HTTP), {}),
        (("/server/thing", both, callback), {}),
    ]
    headers = {"Host": host}
    if origin is not None:
        headers["Origin"] = origin
    if body is not None:
        headers["Content-Type"] = "application/json"
    response, = _serve(
        server, definitions, [(verb, path, body)], headers)
    return response, reached


@pytest.mark.parametrize("origin,host", [
    ("https://slicer.muon3d.com", IP_HOST),
    ("http://control.muon3d.com", IP_HOST),
    ("https://control.muon3d.com", IP_HOST),
    ("http://localhost:100", "127.0.0.1:7125"),
    ("http://127.0.0.1:100", "127.0.0.1:7125"),
    ("http://localhost:5173", IP_HOST),
    ("http://muon3d.local", IP_HOST),
    ("http://brave-otter.local", "brave-otter.local"),
    (f"http://{IP_HOST}", IP_HOST),
    ("http://10.42.0.1", "10.42.0.1"),
    ("https://abc.muonlan.net", "abc.muonlan.net"),
    (None, IP_HOST),
])
def test_our_own_pages_may_change_things(
    origin: Optional[str], host: str
) -> None:
    response, reached = _from_page(origin, host, _script_path("G28"))
    assert (response.code, reached) == (200, ["gcode/script"])


@pytest.mark.parametrize("path,verb", [
    (_script_path("G28"), "POST"),
    ("/printer/pause_resume/cancel", "POST"),
    (f"{OCTOPRINT}?command=G28", "POST"),
    ("/server/thing", "POST"),
    ("/server/thing", "DELETE"),
])
@pytest.mark.parametrize("origin", [
    "null", EVIL, "https://app.muon3d.com", f"http://{IP_HOST}:8080"])
def test_another_page_may_not_change_things(
    origin: str, path: str, verb: str
) -> None:
    response, reached = _from_page(origin, IP_HOST, path, verb)
    assert (response.code, reached) == (403, [])
    error = json.loads(response.body)["error"]
    assert error["message"] == application.FOREIGN_PAGE


def test_a_trusted_address_passes_as_on_the_websocket() -> None:
    # The printer's own address on another port: check_cors decides
    response, _ = _from_page(
        f"http://{IP_HOST}:8080", IP_HOST, _script_path("G28"),
        trusted="192.168.0.0/16")
    assert response.code == 200


def _rpc(method: str, **params: Any) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}


@pytest.mark.parametrize("path,body", [
    (STOP, None),
    (_script_path("M112"), None),
    ("/printer/gcode/script", b'{"script": "M112"}'),
    (f"{OCTOPRINT}?command=M112", None),
    (OCTOPRINT, b'{"commands": ["M112"]}'),
])
@pytest.mark.parametrize("origin", ["null", EVIL])
def test_the_stop_is_taken_from_any_page(
    origin: str, path: str, body: Optional[bytes]
) -> None:
    response, reached = _from_page(origin, IP_HOST, path, body=body)
    assert response.code == 200 and len(reached) == 1


@pytest.mark.parametrize("call,stop", [
    (_rpc("printer.emergency_stop"), True),
    (_rpc("printer.gcode.script", script="M112"), True),
    ([_rpc("printer.emergency_stop")], True),
    (_rpc("printer.gcode.script", script="G28"), False),
    ([_rpc("printer.emergency_stop"), _rpc("printer.restart")], False),
    ([], False),
])
def test_which_json_rpc_requests_are_the_stop(call: Any, stop: bool) -> None:
    assert endpoints.is_stop_rpc(json.dumps(call).encode()) is stop


def test_reading_is_open_to_any_page_as_before() -> None:
    response, reached = _from_page(EVIL, IP_HOST, "/printer/objects/query")
    assert (response.code, reached) == (200, ["objects/query"])


def _rpc_body(call: Any) -> bytes:
    return json.dumps(call).encode()


@pytest.mark.parametrize("path,body", [
    (_script_path("G28\nM112"), None),
    ("/printer/gcode/script", b'{"script": "M112\\nG28"}'),
    (f"{OCTOPRINT}", b'{"commands": ["G28", "M112"]}'),
    ("/server/jsonrpc",
     _rpc_body(_rpc("printer.gcode.script", script="G28\nM112"))),
    ("/server/jsonrpc", _rpc_body(
        [_rpc("printer.restart"), _rpc("printer.emergency_stop")])),
])
@pytest.mark.parametrize("failures,message,tried", [
    (0, klippy_connection.STOP_ONLY, 1),
    (1, klippy_connection.STOP_ONLY, 2),
    (2, klippy_connection.STOP_UNCONFIRMED, 2),
])
def test_a_refused_pages_script_still_sends_its_stop(
    tmp_path: Any, path: str, body: Optional[bytes], failures: int,
    message: str, tried: int
) -> None:
    printer = _printer(tmp_path)
    stops = _failing_stops(printer, failures)
    response, reached = _from_page(
        EVIL, IP_HOST, path, body=body,
        extra={"klippy_connection": printer.klippy})
    assert (response.code, reached) == (403, [])
    assert json.loads(response.body)["error"]["message"] == message
    assert len(stops) == tried
    assert set(printer.sent) <= {"emergency_stop"}


def test_a_caller_who_may_not_stop_does_not_stop_over_json_rpc(
    tmp_path: Any
) -> None:
    printer = _printer(tmp_path)
    body = _rpc_body(_rpc("printer.gcode.script", script="G28\nM112"))
    response, _ = _from_page(
        EVIL, IP_HOST, "/server/jsonrpc", body=body, signed=False,
        extra={"klippy_connection": printer.klippy})
    assert json.loads(response.body)["error"]["message"] == (
        application.FOREIGN_PAGE)
    assert printer.sent == []


def _refused_script(
    tmp_path: Any, verb: str, script: str, refuse: bool = False,
    signed: bool = True, password: bool = False, ip: str = IP_HOST
) -> Any:
    """The real handler, sign-in and stop; `refuse` is a console that this
    caller may not use (the stop they may).  Returns (response, sent)."""
    printer = _printer(tmp_path)
    auth = _authorization()
    auth.cors_domains = []
    auth.nearby_estop_path = str(tmp_path / "nearby_estop")
    handle = SimpleNamespace(cancel=lambda: None)
    auth.server.loop.delay_callback = lambda *_a: handle  # type: ignore
    if password:
        asyncio.run(auth.set_panel_login("correct horse"))

    if signed:
        async def signed_in(*_: Any) -> Any:
            return auth.users[auth_mod.API_USER]
        auth.authenticate_request = signed_in  # type: ignore
    printer.server.components.update(
        authorization=auth, klippy_connection=printer.klippy)

    async def console(web_request: Any) -> str:
        return await printer.klippy.request(web_request)

    definitions = [
        (("emergency_stop", ["GET", "POST"], printer.klippy.request),
         {"is_remote": True}),
        (("gcode/script", ["GET", "POST"], console), {"is_remote": True}),
    ]
    check = muon_access_policy.check_access

    def check_access(endpoint: str, *args: Any) -> None:
        if refuse and endpoint == "gcode/script":
            raise ServerError("Your role may not use the console", 403)
        check(endpoint, *args)

    body = None
    path = _script_path(script)
    if verb == "RPC":
        verb, path = "POST", "/server/jsonrpc"
        body = _rpc_body(_rpc("printer.gcode.script", script=script))
        rpc = JsonRPC(printer.server)  # type: ignore[arg-type]
        printer.server.components["jsonrpc"] = rpc
    with mock.patch.object(muon_access_policy, "check_access", check_access):
        if body is not None:
            APIDefinition._cache.clear()
            for args, kwargs in definitions:
                definition = APIDefinition.create(*args, **kwargs)
                for request_type, name in definition.rpc_items():
                    rpc.register_method(name, request_type, definition)
        response, = _serve(
            printer.server, definitions, [(verb, path, body)],
            {"X-Real-IP": ip})
    return response, printer.sent


def _message(response: Any) -> str:
    return json.loads(response.body)["error"]["message"]


def test_a_refused_get_still_stops(tmp_path: Any) -> None:
    response, sent = _refused_script(tmp_path, "GET", "G28\nM112")
    assert (response.code, sent) == (405, ["emergency_stop"])
    assert _message(response) == klippy_connection.STOP_ONLY


@pytest.mark.parametrize("verb,code", [("POST", 403), ("RPC", 200)])
def test_a_caller_refused_the_console_still_stops(
    tmp_path: Any, verb: str, code: int
) -> None:
    response, sent = _refused_script(
        tmp_path, verb, "G28\nM112", refuse=True)
    assert (response.code, sent) == (code, ["emergency_stop"])
    error = json.loads(response.body)["error"]
    assert error["message"] == klippy_connection.STOP_ONLY
    if verb == "RPC":
        assert error["code"] == 403


@pytest.mark.parametrize("verb", ["GET", "POST"])
def test_a_caller_who_may_not_stop_does_not(tmp_path: Any, verb: str) -> None:
    # not signed in, a password set, not from the printer's own networks
    response, sent = _refused_script(
        tmp_path, verb, "G28\nM112", signed=False, password=True,
        ip="8.8.8.8")
    assert (response.code, sent) == (401, [])


def test_a_nearby_caller_who_is_not_signed_in_still_stops(
    tmp_path: Any
) -> None:
    # the nearby emergency stop, by its own rule
    response, sent = _refused_script(
        tmp_path, "POST", "G28\nM112", signed=False, password=True)
    assert (response.code, sent) == (401, ["emergency_stop"])
    assert _message(response) == klippy_connection.STOP_ONLY


def test_the_stop_alone_is_sent_as_ever(tmp_path: Any) -> None:
    response, sent = _refused_script(tmp_path, "POST", "M112")
    assert (response.code, sent) == (200, ["emergency_stop"])
