"""KAN-13500: over HTTP, Klipper's endpoints that change something take POST
only and those that only read take GET and POST.  The stop goes through by any
verb, and the other transports have no verb.

A real HTTP server and request handler; for the scripts, the real
KlippyConnection over a stub Klippy.
"""
from __future__ import annotations

import ast
import asyncio
import json
import logging
import pathlib
from types import SimpleNamespace
from typing import Any, Dict, List
from urllib.parse import quote

import pytest
import tornado.web
from tornado.httpclient import AsyncHTTPClient
from tornado.httpserver import HTTPServer
from tornado.testing import bind_unused_port

from moonraker import muon_klipper_endpoints as endpoints
from moonraker.common import (
    APIDefinition,
    APITransport,
    JsonRPC,
    KlippyState,
    RequestType,
    TransportType,
)
from moonraker.components import application

from test_print_start_stop import NOT_ONLY_M112, ONLY_M112, _Printer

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
    server: Any, definitions: List[Any], requests: List[Any]
) -> List[Any]:
    """Sends (verb, path, body) requests to the handler Moonraker uses."""
    async def run() -> List[Any]:
        APIDefinition._cache.clear()
        defs = [APIDefinition.create(*args, **kw) for args, kw in definitions]
        app = tornado.web.Application(
            [(d.http_path, application.DynamicRequestHandler,
              {"api_definition": d}) for d in defs],
            server=server)
        sock, port = bind_unused_port()
        http = HTTPServer(app)
        http.add_sockets([sock])
        client = AsyncHTTPClient(force_instance=True)
        responses = []
        try:
            for verb, path, body in requests:
                headers = {"Content-Type": "application/json"} if body else {}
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
