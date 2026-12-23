"""Restarting the whole printer: components/muon_restart.py (KAN-13065).

The real KlippyConnection, KlippyAPI, JobQueue and Machine handler run here;
only Klipper itself and the Aux API are stand-ins. Klipper's answers have the
shape and the numbers of the M1's own configuration (core/M1/core.cfg).

    python -m pytest tests/test_muon_restart.py

Plain pytest, no event-loop plugin: each test drives its own loop.
"""
from __future__ import annotations

import asyncio
import copy
import ipaddress
import json
import pathlib
import urllib.parse
from typing import Any, Callable, Dict, List, Optional

import pytest

from moonraker import muon_floor
from moonraker.common import (
    APIDefinition, JobEvent, KlippyState, RequestType, WebRequest
)
from moonraker.components import job_queue, klippy_apis, machine
from moonraker.components import klippy_connection, muon_restart, octoprint_compat
from moonraker.components import websockets
from moonraker.components.muon_gateway import GatewayUser
from moonraker.eventloop import EventLoop
from moonraker.utils.exceptions import BodyError, ServerError

LOOPBACK = ipaddress.ip_address("127.0.0.1")
LAN = ipaddress.ip_address("192.168.1.50")
#: Not on the printer's network: a forwarded port, a VPN
OUTSIDE = ipaddress.ip_address("203.0.113.9")
GATEWAY = ipaddress.ip_address("192.0.2.1")
BLUETOOTH = ipaddress.ip_address("192.0.2.2")
HEATSINK = "temperature_fan toolhead_heatsink"

M1_SETTINGS: Dict[str, Any] = {
    "extruder": {"heatsink_sensor": HEATSINK, "sensor_type": "muon_hotend"},
    "heater_bed": {"max_temp": 120.},
    HEATSINK: {
        "control": "curve", "target_temp": 65., "min_speed": 0.,
        "points": [[37.9, 0.], [38., .3], [45., .85], [50., 1.]],
    },
    "temperature_fan cpu": {"control": "curve", "points": [[30., .3], [60., 1.]]},
}
AT_REST: Dict[str, Any] = {
    "print_stats": {"state": "standby"},
    "virtual_sdcard": {"is_active": False},
    "idle_timeout": {"state": "Ready"},
    "pause_resume": {"is_paused": False},
    "extruder": {"temperature": 24.5, "target": 0.},
    # The print plate is off: an ordinary reading on this printer
    "heater_bed": {"temperature": -25.1, "target": 0.},
    HEATSINK: {"temperature": 24.1, "target": 65., "speed": 0.},
}


@pytest.fixture(autouse=True)
def _set_up():
    # A printer whose first-run setup is done, as every one in use is
    muon_floor.set_setup_complete_source(lambda: True)
    yield
    muon_floor.set_setup_complete_source(None)


class Config:
    """What the components read of their configuration."""

    error = ServerError

    def __init__(self, server: "Server", **values: Any) -> None:
        self.server, self.values = server, values

    def get_server(self) -> "Server":
        return self.server

    def _get(self, option: str, default: Any = None, **_kw: Any) -> Any:
        return self.values.get(option, default)

    get = getboolean = getfloat = getpath = _get


class Aux:
    """aux_api_proxy, as far as a restart needs it. `answer` is what the Aux
    API does with the request."""

    def __init__(self) -> None:
        self.asked: List[str] = []
        self.answer: Optional[Callable[[], Any]] = None
        self.writing: Any = {"writing": False}

    async def get(self, path: str) -> Any:
        self.asked.append(path)
        if isinstance(self.writing, Exception):
            raise self.writing
        return self.writing

    async def post(self, path: str, body: Any = None, timeout: float = 15.) -> Any:
        self.asked.append(path)
        return self.answer() if self.answer is not None else {"restarting": True}


class Server:
    error = ServerError

    def __init__(self) -> None:
        self.loop = EventLoop()
        self.components: Dict[str, Any] = {}
        self.endpoints: Dict[str, Any] = {}
        self.handlers: Dict[str, List[Any]] = {}
        self.remote: Dict[str, Any] = {}

    def get_event_loop(self) -> EventLoop:
        return self.loop

    def lookup_component(self, name: str, *default: Any) -> Any:
        if default:
            return self.components.get(name, default[0])
        return self.components[name]

    def register_endpoint(self, path: str, _types: Any, handler: Any,
                          **_kw: Any) -> None:
        self.endpoints[path] = handler

    def register_event_handler(self, event: str, handler: Any) -> None:
        self.handlers.setdefault(event, []).append(handler)

    def register_notification(self, *_a: Any) -> None:
        pass

    def register_remote_method(self, name: str, handler: Any) -> None:
        self.remote[name] = handler

    def is_running(self) -> bool:
        return False

    def get_app_args(self) -> Dict[str, Any]:
        return {"software_version": "test"}

    def send_event(self, event: str, *args: Any) -> asyncio.Future:
        fut = self.loop.create_future()
        fut.set_result(None)
        return fut

    async def fire(self, event: str, *args: Any) -> None:
        for handler in self.handlers.get(event, []):
            ret = handler(*args)
            if asyncio.iscoroutine(ret):
                await ret


class Bench:
    """One Moonraker, from its start. A second Bench is the next boot."""

    def __init__(self, **queue_options: Any) -> None:
        self.server = server = Server()
        self.status = copy.deepcopy(AT_REST)
        self.settings = copy.deepcopy(M1_SETTINGS)
        self.state: Optional[str] = "ready"
        self.sent: List[str] = []
        self.on_question: Optional[Callable[[int], None]] = None
        self.questions = 0
        self.klippy = klippy_connection.KlippyConnection(Config(server))
        server.components["klippy_connection"] = self.klippy
        self.klippy.writer = object()  # connected
        self.klippy._state = KlippyState.READY
        self.klippy._write_request = self._klipper  # type: ignore
        self.apis = klippy_apis.KlippyAPI(Config(server))
        server.components["klippy_apis"] = self.apis
        self.queue = job_queue.JobQueue(Config(server, **queue_options))
        server.components["job_queue"] = self.queue
        server.components["job_state"] = type("J", (), {
            "get_last_job_event": lambda _self: JobEvent.STANDBY})()
        self.services: Dict[str, Any] = {
            "klipper": {"active_state": "active", "sub_state": "running"}}
        self.machine = machine.Machine.__new__(machine.Machine)
        self.machine.server = server
        self.machine.inside_container = False
        self.interfaces: Any = [{"ifname": "wlan0", "addr_info": [
            {"family": "inet", "local": "192.168.1.40", "prefixlen": 24}]}]
        self.machine.addr_cmd = type("C", (), {  # type: ignore
            "run_with_response": self._addresses})()
        self.machine.system_info = {"service_state": self.services}
        self.rebooted: List[str] = []
        self.machine.sys_provider = type("P", (), {
            "reboot": self._raw("reboot"), "shutdown": self._raw("shutdown")})()
        server.components["machine"] = self.machine
        self.aux = Aux()
        server.components["aux_api_proxy"] = self.aux
        self.restart = muon_restart.load_component(Config(server))
        server.components["muon_restart"] = self.restart

    async def _addresses(self, **_kw: Any) -> str:
        if self.interfaces is None:
            raise ServerError("no answer")
        return json.dumps(self.interfaces)

    def _raw(self, name: str) -> Callable[..., Any]:
        """The system provider's own way, which checks nothing."""
        async def do(*_a: Any) -> None:
            self.rebooted.append(name)
        return do

    async def _klipper(self, request: Any) -> None:
        """Klipper, at the other end of the socket."""
        method, params = request.rpc_method, request.params
        if self.state is None:
            return  # connected and silent
        if method == "info":
            request.set_result({"state": self.state})
        elif method == "objects/query":
            self.questions += 1
            if self.on_question is not None:
                self.on_question(self.questions)
            status = {
                **self.status,
                "heaters": {"available_heaters": ["heater_bed", "extruder"]},
                "configfile": {"settings": self.settings},
            }
            request.set_result({"eventtime": 1., "status": {
                name: status.get(name, {}) for name in params["objects"]}})
        else:
            self.sent.append(
                params["script"] if method == "gcode/script" else method)
            request.set_result("ok")

    async def hold(self, ip: Any = LOOPBACK, action: str = "POST") -> Any:
        return await self.server.endpoints[muon_restart.HOLD_ENDPOINT](
            WebRequest(muon_restart.HOLD_ENDPOINT, {},
                       RequestType[action], ip_addr=ip))

    async def refused(self) -> str:
        with pytest.raises(BodyError) as err:
            await self.hold()
        assert err.value.status_code == 409
        assert err.value.body["message"] == str(err.value)
        assert self.klippy.restart_hold is False, "a no must lift the hold"
        return err.value.body["reason"]


def run(test: Callable[..., Any], **queue_options: Any) -> None:
    async def main() -> None:
        bench = Bench(**queue_options)
        try:
            await test(bench)
        finally:
            bench.restart.lift("the test is over")

    asyncio.run(main())


# --- when it may restart -----------------------------------------------------


@pytest.mark.parametrize("idle", ["Ready", "Idle"])
@pytest.mark.parametrize("last", ["standby", "complete", "cancelled", "error"])
def test_a_printer_at_rest_and_cool_may_restart(idle, last):
    async def test(bench: Bench) -> None:
        bench.status["idle_timeout"]["state"] = idle
        bench.status["print_stats"]["state"] = last
        assert await bench.hold() == {
            "held": True, "seconds": muon_restart.HOLD_SECONDS,
            "klipper_stopped": False, "toolhead_silent": False}
        assert bench.klippy.restart_hold is True
        assert bench.sent == [], "looking sends no command"

    run(test)


REFUSED = {
    "a print runs": ("printing", "print_stats", {"state": "printing"}),
    "the file is being read": ("printing", "virtual_sdcard", {"is_active": True}),
    "a print is paused": ("paused", "print_stats", {"state": "paused"}),
    "pause says so alone": ("paused", "pause_resume", {"is_paused": True}),
    "a start waits for a part": (
        "print_waiting", "m1_machine", {"gate": {
            "action": "print", "state": "waiting", "confirm_id": None}}),
    "a start waits for a yes": (
        "print_waiting", "m1_machine", {"gate": {
            "action": "print", "state": "confirm", "confirm_id": "5b1f0c7e2a90"}}),
    "it moves": ("moving", "idle_timeout", {"state": "Printing"}),
    "the nozzle is set": ("heating", "extruder", {"temperature": 30., "target": 200.}),
    "the bed is set": ("heating", "heater_bed", {"temperature": 30., "target": 60.}),
    "the nozzle is hot": ("cooling", "extruder", {"temperature": 50., "target": 0.}),
    "the heat sink is warm": ("cooling", HEATSINK, {"temperature": 38.}),
    # What cannot be read, or is not known, is a no
    "no nozzle temperature": (
        "unknown", "extruder", {"temperature": None, "target": 0.}),
    "the nozzle was never read": (
        "unknown", "extruder", {"temperature": 0., "target": 0.}),
    "the nozzle is not a number": (
        "unknown", "extruder", {"temperature": float("nan"), "target": 0.}),
    "no heat sink": ("unknown", HEATSINK, {}),
    "no target": ("unknown", "heater_bed", {"temperature": 20.}),
    "no print state": ("unknown", "print_stats", {}),
    "a new print state": ("unknown", "print_stats", {"state": "dreaming"}),
    "no file state": ("unknown", "virtual_sdcard", {}),
    "no idle state": ("unknown", "idle_timeout", {}),
}


@pytest.mark.parametrize("name", REFUSED)
def test_it_does_not_restart_while(name):
    reason, obj, value = REFUSED[name]

    async def test(bench: Bench) -> None:
        bench.status[obj] = value
        assert await bench.refused() == reason

    run(test)


@pytest.mark.parametrize("name", REFUSED)
def test_asking_while_it_works_disturbs_nothing(name):
    """Restart pressed in the middle of a print, again and again: not one
    command is refused because of it."""
    _reason, obj, value = REFUSED[name]

    async def test(bench: Bench) -> None:
        bench.status[obj] = value

        def question(_number: int) -> None:
            assert bench.klippy.restart_hold is False

        bench.on_question = question
        for _ in range(3):
            await bench.refused()
        await bench.apis.run_gcode("G1 X1")
        assert bench.sent == ["G1 X1"]

    run(test)


@pytest.mark.parametrize("temperature", [0., 231.4, 24.])
@pytest.mark.parametrize("bed_power,silent", [
    ("toolhead_removed", False),  # taken off: it has had no power since
    ("ready", True), ("no_plate", True), (None, True),  # or a loose data line
])
def test_a_toolhead_that_does_not_answer(temperature, bed_power, silent):
    """Klipper goes on without the toolhead and keeps what it last read. Only
    a toolhead that was taken off is known to be cold and unpowered."""
    async def test(bench: Bench) -> None:
        conditions = {"toolhead": "disconnected", "bed_power": bed_power}
        bench.status["m1_machine"] = {"conditions": conditions}
        bench.status["extruder"]["temperature"] = temperature
        bench.status[HEATSINK]["temperature"] = temperature
        answer = await bench.hold()
        assert answer["toolhead_silent"] is silent
        assert answer["klipper_stopped"] is False
        await bench.hold(action="DELETE")
        bench.status["extruder"]["target"] = 200.
        assert await bench.refused() == "heating", "everything else still counts"
        bench.status["extruder"]["target"] = 0.
        # Back on, its temperatures count again, whatever the bed says.
        conditions["toolhead"] = "connected"
        if temperature != 24.:
            assert await bench.refused() in ("unknown", "cooling")

    run(test)


def test_a_resume_that_waits_is_a_paused_print():
    async def test(bench: Bench) -> None:
        bench.status["print_stats"]["state"] = "paused"
        bench.status["m1_machine"] = {"gate": {
            "action": "resume", "state": "confirm", "confirm_id": "5b1f0c7e2a90"}}
        assert await bench.refused() == "paused"

    run(test)


def test_just_under_both_limits_is_cool_enough():
    async def test(bench: Bench) -> None:
        bench.status["extruder"]["temperature"] = 49.99
        bench.status[HEATSINK]["temperature"] = 37.99
        await bench.hold()

    run(test)


def test_the_limits_come_from_the_printers_own_configuration():
    settings = copy.deepcopy(M1_SETTINGS)
    heaters = ["heater_bed", "extruder"]
    limits = muon_restart.cooling_limits
    assert limits(settings, heaters) == {"extruder": 50., HEATSINK: 38.}
    settings[HEATSINK]["points"] = [[45., .85], [30., 0.], [41., .1]]
    assert limits(settings, heaters)[HEATSINK] == 41.
    settings[HEATSINK] = {"control": "watermark", "target_temp": 44.}
    assert limits(settings, heaters)[HEATSINK] == 44.
    # A printer with an ordinary heater fan: its temperature, if lower
    settings["heater_fan hotend"] = {"heater": ["extruder"], "heater_temp": 45.}
    assert limits(settings, heaters)["extruder"] == 45.
    settings["heater_fan hotend"]["heater_temp"] = 80.
    assert limits(settings, heaters)["extruder"] == 50.


@pytest.mark.parametrize("broken", [
    {}, {"control": "curve"}, {"control": "curve", "points": [[30., 0.]]},
    {"control": "curve", "points": "x"}, {"control": "pid"}])
def test_a_fan_whose_start_is_not_known_is_a_no(broken):
    async def test(bench: Bench) -> None:
        bench.settings[HEATSINK] = broken
        assert await bench.refused() == "unknown"

    run(test)


# --- when Klipper itself has stopped -----------------------------------------


@pytest.mark.parametrize("state", ["shutdown", "error"])
def test_with_klipper_stopped_it_may_restart_whatever_was_last_read(state):
    async def test(bench: Bench) -> None:
        bench.state = state
        bench.status = {}
        assert (await bench.hold())["klipper_stopped"] is True
        assert bench.questions == 0

    run(test)


def test_klipper_starting_or_silent_is_a_no(monkeypatch):
    monkeypatch.setattr(muon_restart, "KLIPPER_TIMEOUT", .05)

    async def test(bench: Bench) -> None:
        bench.state = "startup"
        assert await bench.refused() == "starting"
        bench.state = "something new"
        assert await bench.refused() == "unknown"
        bench.state = None
        assert await bench.refused() == "unknown"

    run(test)


def test_without_a_connection_only_a_stopped_service_is_a_yes():
    async def test(bench: Bench) -> None:
        bench.klippy.writer = None
        bench.klippy._service_info = {"unit_name": "klipper.service"}
        name = bench.klippy.unit_name
        for state, may in (("inactive", True), ("failed", True),
                           ("active", False), ("activating", False)):
            bench.services[name] = {"active_state": state}
            if may:
                await bench.hold()
            else:
                assert await bench.refused() == "unknown", state
        bench.services.clear()
        assert await bench.refused() == "unknown"

    run(test)


# --- nothing starts between the look and the restart -------------------------

COMMANDS = {
    "a print": lambda b: b.apis.start_print("cube.gcode"),
    "resume": lambda b: b.apis.resume_print(),
    "heat": lambda b: b.apis.run_gcode("M104 S200"),
    "heat by name": lambda b: b.apis.run_gcode(
        "SET_HEATER_TEMPERATURE HEATER=extruder TARGET=200"),
    "heat that starts like off": lambda b: b.apis.run_gcode("M104 S0200"),
    "a move": lambda b: b.apis.run_gcode("G28"),
    "something that only looks like the stop": lambda b: b.apis.run_gcode(
        "M1120"),
    "a pause with more on its line": lambda b: b.apis.run_gcode("PAUSE G28"),
    "nothing at all": lambda b: b.apis.run_gcode("; a comment"),
    "a held start's yes": lambda b: b.klippy.request(
        WebRequest("m1_machine/confirm_start", {"id": "x"}, transport=b.apis)),
}


@pytest.mark.parametrize("name", COMMANDS)
def test_while_it_is_held_nothing_new_reaches_klipper_then_or_later(name):
    async def test(bench: Bench) -> None:
        await bench.hold()
        with pytest.raises(ServerError) as err:
            await COMMANDS[name](bench)
        assert err.value.status_code == 503
        await bench.hold(action="DELETE")
        await asyncio.sleep(.02)
        assert bench.sent == [], "a refused command is not kept for later"
        # And without the hold the same command goes through.
        await COMMANDS[name](bench)
        assert len(bench.sent) == 1

    run(test)


SAFER = [
    "PAUSE", "CANCEL_PRINT", "TURN_OFF_HEATERS", "M104 S0",
    "M140 S0", "M104 T0 S0.0", "M109 S0", "M190 S0", "M104 S0\nM140 S0 ; off",
    "SET_HEATER_TEMPERATURE HEATER=extruder TARGET=0",
    "set_heater_temperature heater=heater_bed",
]


def test_reads_and_whatever_makes_it_safer_always_go_through():
    async def test(bench: Bench) -> None:
        await bench.hold()
        await bench.apis.query_objects({"extruder": None})
        await bench.apis.get_klippy_info()
        for script in SAFER:
            await bench.apis.run_gcode(script)
        await bench.apis.emergency_stop()
        await bench.apis.pause_print()
        await bench.apis.cancel_print()
        assert bench.sent == SAFER + [
            "emergency_stop", "pause_resume/pause", "pause_resume/cancel"]
        assert bench.klippy.restart_hold is True

    run(test)


#: Every script with the emergency stop in it, wherever it stands.
STOPS = [
    "M112", " m112 ", "N10 M112", "N10M112", "M112 ; now", "M112 P0", "M112*37",
    "G28\nM112", "M112\nG28", "M104 S200\n\n  M112\nG1 X10", "PAUSE\nM112",
]


@pytest.mark.parametrize("script", STOPS)
def test_the_stop_goes_through_in_every_script_and_nothing_else_of_it(script):
    async def test(bench: Bench) -> None:
        await bench.hold()
        await bench.apis.run_gcode(script)
        assert bench.sent == ["M112"]
        assert bench.klippy.restart_hold is True
        await bench.hold(action="DELETE")
        await bench.apis.run_gcode(script)
        assert bench.sent[1:] == [script], "without a hold it is as it was"

    run(test)


@pytest.mark.parametrize("name", ["http", "octoprint", "rpc", "panel due"])
def test_the_stop_goes_through_on_every_way_in(name):
    """The endpoint and the G-code, from each kind of client Moonraker has."""
    async def test(bench: Bench) -> None:
        await bench.hold()
        if name == "http":  # /printer/emergency_stop and printer.emergency_stop
            await bench.klippy.request(
                WebRequest("emergency_stop", {}, transport=bench.apis))
            assert bench.sent == ["emergency_stop"]
        elif name == "rpc":  # /printer/gcode/script and printer.gcode.script
            await bench.klippy.request(WebRequest(
                "gcode/script", {"script": "G28\nM112"}, transport=bench.apis))
            assert bench.sent == ["M112"]
        elif name == "octoprint":  # /api/printer/command, one line at a time
            compat = octoprint_compat.OctoPrintCompat.__new__(
                octoprint_compat.OctoPrintCompat)
            compat.server = bench.server
            compat.klippy_apis = bench.apis
            await compat._post_command(WebRequest(
                "/api/printer/command", {"commands": ["G28", "M112"]}))
            assert bench.sent == ["M112"]
        else:  # paneldue.py asks for the endpoint itself
            await bench.apis.emergency_stop()
            assert bench.sent == ["emergency_stop"]

    run(test)


WHILE_HELD = json.loads((
    pathlib.Path(__file__).parent / "assets/muon_stops_while_held.json"
).read_text())


@pytest.mark.parametrize("caller", [LAN, GATEWAY, BLUETOOTH], ids=str)
def test_every_stop_muon_link_forwards_reaches_klipper_while_it_is_held(caller):
    """muon-link has the same file, and sends these while an address is full
    (its test a_held_printer_and_a_full_address_lose_no_stop). Here they take
    the way of a client's request, with every query slot taken."""
    async def test(bench: Bench) -> None:
        by_name: Dict[str, APIDefinition] = {}
        for endpoint in ("emergency_stop", "gcode/script"):
            APIDefinition.pop_cached_def(endpoint)
            definition = APIDefinition.create(
                endpoint, RequestType.GET | RequestType.POST,
                bench.klippy.request, is_remote=True)
            APIDefinition.pop_cached_def(endpoint)
            for name in (f"POST {definition.http_path}", *definition.rpc_methods):
                by_name[name] = definition

        async def ask(asked: Dict[str, Any]) -> None:
            if "rpc" in asked:
                name, params = asked["rpc"], dict(asked["params"])
            else:
                name, _, query = asked["http"].partition("?")
                params = dict(urllib.parse.parse_qsl(query))
            who = None if caller == LAN else user(
                access_level="admin", access_role="operator")
            await by_name[name].request(
                params, RequestType.POST, ip_addr=caller, user=who)

        await bench.hold()
        for method in klippy_connection.KLIPPY_READS:
            bench.klippy._waiting[method] = klippy_connection.MAX_WAITING_QUERIES
        for asked in WHILE_HELD["refused"]:
            with pytest.raises(ServerError) as err:
                await ask(asked)
            assert err.value.status_code == 503, asked
        assert bench.sent == []
        for count, asked in enumerate(WHILE_HELD["stops"], 1):
            await ask(asked)
            assert len(bench.sent) == count, asked
        assert set(bench.sent) == {"emergency_stop", "M112"}
async def _stop_at_the_endpoint(bench: Bench) -> None:
    await bench.apis.emergency_stop()


async def _stop_as_gcode(bench: Bench) -> None:
    await bench.apis.run_gcode("G28\nM112")


async def _stop_on_the_raw_socket(bench: Bench) -> None:
    socket = websockets.BridgeSocket.__new__(websockets.BridgeSocket)
    socket.server = bench.server
    for request in ({"id": 1, "method": "emergency_stop"},
                    {"id": 2, "method": "gcode/script",
                     "params": {"script": "M112"}}):
        assert await socket._while_held(json.dumps(request).encode())


async def _klipper_stops_by_itself(_bench: Bench) -> None:
    pass


@pytest.mark.parametrize("stop", [
    _stop_at_the_endpoint, _stop_as_gcode, _stop_on_the_raw_socket,
    _klipper_stops_by_itself], ids=lambda stop: stop.__name__)
@pytest.mark.parametrize("klipper", ["shutdown", "ready"])
def test_a_stop_calls_the_restart_off(stop, klipper):
    """In the two seconds between the yes and the restart. `ready`: Klipper has
    not got round to it yet."""
    if stop is _klipper_stops_by_itself and klipper == "ready":
        return

    async def test(bench: Bench) -> None:
        await bench.hold()
        await stop(bench)
        bench.state = klipper
        assert await bench.refused() == "stopped"
        assert bench.klippy.restart_hold is False
        # It is a new restart that is asked for afterwards.
        bench.state = "shutdown"
        assert (await bench.hold())["klipper_stopped"] is True
        assert (await bench.hold())["held"] is True, "and its last look"

    run(test)


def test_pause_and_heaters_off_call_nothing_off():
    async def test(bench: Bench) -> None:
        await bench.hold()
        await bench.apis.pause_print()
        await bench.apis.run_gcode("TURN_OFF_HEATERS")
        assert (await bench.hold())["held"] is True

    run(test)


def test_a_held_printer_refuses_and_stops_without_waiting_for_a_slot():
    """However many queries wait on Klipper, neither answer queues behind them."""
    async def test(bench: Bench) -> None:
        await bench.hold()
        for method in klippy_connection.KLIPPY_READS:
            bench.klippy._waiting[method] = klippy_connection.MAX_WAITING_QUERIES
        with pytest.raises(ServerError) as err:
            await bench.apis.run_gcode("G28")
        assert str(err.value) == klippy_connection.HELD_MESSAGE
        await bench.apis.run_gcode("G28\nM112")
        await bench.apis.emergency_stop()
        assert bench.sent == ["M112", "emergency_stop"]
        # And a printer whose questions cannot be asked is not at rest.
        assert await bench.refused() == "unknown"

    run(test)


def test_a_pause_that_klipper_still_works_on_calls_the_restart_off():
    async def test(bench: Bench) -> None:
        async def slow(_request: Any) -> None:
            pass

        await bench.hold()
        answering = bench.klippy._write_request
        bench.klippy._write_request = slow  # type: ignore
        waiting = asyncio.ensure_future(bench.apis.pause_print())
        await asyncio.sleep(0)
        bench.klippy._write_request = answering  # type: ignore
        assert await bench.refused() == "moving"
        waiting.cancel()
        await asyncio.gather(waiting, return_exceptions=True)

    run(test)


def test_a_print_that_slips_in_before_the_last_question_is_seen():
    """The hold is on before the first question, and the answer that counts
    is the last one."""
    async def test(bench: Bench) -> None:
        # Two questions for the look before the hold, two for the one after.
        def question(number: int) -> None:
            assert bench.klippy.restart_hold is (number > 2)
            if number == 4:
                bench.status["print_stats"]["state"] = "printing"

        bench.on_question = question
        assert await bench.refused() == "printing"
        assert bench.questions == 4

    run(test)


def test_the_second_look_can_still_say_no():
    async def test(bench: Bench) -> None:
        await bench.hold()
        bench.status["extruder"]["target"] = 200.
        assert await bench.refused() == "heating"

    run(test)


def test_a_command_klipper_has_not_finished_is_a_no():
    async def test(bench: Bench) -> None:
        async def slow(request: Any) -> None:
            pass

        answering = bench.klippy._write_request
        bench.klippy._write_request = slow  # type: ignore
        waiting = asyncio.ensure_future(bench.apis.run_gcode("G28"))
        await asyncio.sleep(0)
        bench.klippy._write_request = answering  # type: ignore
        assert await bench.refused() == "moving"
        waiting.cancel()
        await asyncio.gather(waiting, return_exceptions=True)
        await bench.hold()

    run(test)


def test_a_hold_that_is_forgotten_ends_by_itself(monkeypatch):
    monkeypatch.setattr(muon_restart, "HOLD_SECONDS", .05)

    async def test(bench: Bench) -> None:
        await bench.hold()
        await asyncio.sleep(.2)
        assert bench.klippy.restart_hold is False
        await bench.apis.run_gcode("G28")
        assert bench.sent == ["G28"]

    run(test)


@pytest.mark.parametrize("at", [1, 2, 3, 4])
def test_a_call_off_during_the_look_leaves_nothing_held(at):
    """The Aux API stopped waiting: what it asked for must not begin later."""
    async def test(bench: Bench) -> None:
        def question(number: int) -> None:
            if number == at:
                asyncio.ensure_future(bench.hold(action="DELETE"))

        answering = bench.klippy._write_request

        async def a_little_later(request: Any) -> None:
            await answering(request)

        bench.on_question = question
        bench.klippy._write_request = a_little_later  # type: ignore
        assert await bench.refused() == "unknown"

    run(test)


def test_only_the_machine_itself_may_hold_or_lift():
    async def test(bench: Bench) -> None:
        for ip in (LAN, ipaddress.ip_address("192.0.2.1"), None):
            for action in ("POST", "DELETE"):
                with pytest.raises(ServerError) as err:
                    await bench.hold(ip, action)
                assert err.value.status_code == 403
        assert bench.klippy.restart_hold is False
        await bench.hold()
        with pytest.raises(ServerError):
            await bench.hold(LAN, "DELETE")
        assert bench.klippy.restart_hold is True

    run(test)


def test_the_raw_klipper_socket_follows_the_same_rule():
    async def test(bench: Bench) -> None:
        written: List[bytes] = []
        answers: List[Dict[str, Any]] = []

        class Writer:
            def write(self, data: bytes) -> None:
                written.append(data)

            async def drain(self) -> None:
                pass

        socket = websockets.BridgeSocket.__new__(websockets.BridgeSocket)
        socket.server = bench.server
        socket.is_closed = False
        socket.klippy_writer = Writer()
        socket.klippy_queue_busy = True

        async def answer(data: Any) -> None:
            answers.append(json.loads(data))

        socket.write_message = answer  # type: ignore

        async def send(*messages: Any) -> List[bytes]:
            written.clear()
            socket.klippy_write_buf = [
                m if isinstance(m, bytes) else json.dumps(m).encode()
                for m in messages]
            await socket._write_klippy_messages()
            return [data[:-1] for data in written]

        move = {"id": 7, "method": "gcode/script", "params": {"script": "G28"}}
        stop = {"id": 8, "method": "emergency_stop"}
        assert len(await send(move, b"not json")) == 2, "as it was, without a hold"
        await bench.hold()
        passed = await send(move, stop, b"not json", b"[]", {"method": "info"})
        assert [json.loads(p)["method"] for p in passed] == ["emergency_stop", "info"]
        assert [a["id"] for a in answers] == [7]
        for script in STOPS:
            line = {"id": 9, "method": "gcode/script", "params": {"script": script}}
            passed = await send(line)
            assert [json.loads(p) for p in passed] == [
                {"id": 9, "method": "gcode/script", "params": {"script": "M112"}}]
        assert [a["id"] for a in answers] == [7], "no refusal beside the stop"
        assert "restart" in answers[0]["error"]["message"]
        await bench.hold(action="DELETE")
        assert await send() == [], "and it is not kept"

    run(test)


# --- nothing starts by itself after the restart ------------------------------


def test_with_klipper_stopped_nothing_old_stands_in_the_way():
    """A command it never finished, and a queued print, will not go on."""
    async def test(bench: Bench) -> None:
        async def never(_request: Any) -> None:
            pass

        answering = bench.klippy._write_request
        bench.klippy._write_request = never  # type: ignore
        waiting = asyncio.ensure_future(bench.apis.run_gcode("G28"))
        await asyncio.sleep(0)
        bench.klippy._write_request = answering  # type: ignore
        await bench.queue.queue_job("cube.gcode", check_exists=False)
        for state in ("shutdown", "error"):
            bench.state = state
            assert (await bench.hold())["klipper_stopped"] is True
            await bench.hold(action="DELETE")
        bench.state = "ready"
        assert await bench.refused() == "print_waiting"
        waiting.cancel()
        await asyncio.gather(waiting, return_exceptions=True)

    run(test)


def test_a_queued_print_is_a_no():
    async def test(bench: Bench) -> None:
        await bench.queue.queue_job("cube.gcode", check_exists=False)
        assert await bench.refused() == "print_waiting"
        await bench.queue.delete_job([], all=True)
        bench.queue.queue_state = "loading"
        assert await bench.refused() == "print_waiting"

    run(test)


def test_after_the_restart_nothing_starts_by_itself():
    """The next boot, with the queue set to start prints as eagerly as it
    can be. Before the restart everything that could start was asked for."""
    eager = {"load_on_startup": True, "automatic_transition": True}

    async def test(before: Bench) -> None:
        await before.hold()
        for command in COMMANDS.values():
            with pytest.raises(ServerError):
                await command(before)
        # A job queued now, during the hold, is the last thing to try.
        await before.queue.queue_job("cube.gcode", check_exists=False)

        after = Bench(**eager)
        await after.server.fire("server:klippy_started", KlippyState.READY)
        await after.server.fire("server:klippy_ready")
        await asyncio.sleep(1.2)  # the queue starts a stored job after 1 s
        assert after.queue.queued_jobs == {}
        assert after.sent == [], "something started by itself"
        assert after.klippy.restart_hold is False, "and it takes commands"

    run(test, **eager)


# --- /machine/reboot and /machine/shutdown -----------------------------------


def user(**fields: Any) -> GatewayUser:
    return GatewayUser(
        "gateway:ab12", "", source=muon_floor.GATEWAY_USER_SOURCE, **fields)


#: Who asks, as Moonraker tells it to the Aux API.
CALLERS = {
    "the printer's screen": (LOOPBACK, None, "screen"),
    "a browser at home": (LAN, None, "home"),
    "a browser on another network": (OUTSIDE, None, "away"),
    "a client without an address": (None, None, "away"),
    "the owner's device": (GATEWAY, dict(
        access_level="admin", access_role="operator",
        may_edit_calibration=True), "owner"),
    "the owner's device over Bluetooth": (BLUETOOTH, dict(
        access_level="admin", access_role="operator",
        may_edit_calibration=True), "owner"),
    "another device of the same level": (GATEWAY, dict(
        access_level="admin", access_role="operator"), "away"),
    "a device that is not named": (GATEWAY, {}, "away"),
    "muon-link without a word on who": (GATEWAY, None, "away"),
}


async def ask(bench: Bench, what: str, ip: Any = LAN,
              fields: Optional[Dict[str, Any]] = None, **args: Any) -> Any:
    path = f"/machine/{what}"
    who = user(**fields) if fields is not None else None
    return await bench.machine._handle_machine_request(
        WebRequest(path, args, RequestType.POST, ip_addr=ip, user=who))


@pytest.mark.parametrize("what,route", [
    ("reboot", "/system/restart"), ("shutdown", "/system/shutdown")])
@pytest.mark.parametrize("name", CALLERS)
def test_the_aux_api_is_asked_and_told_who_asks(name, what, route):
    ip, fields, kind = CALLERS[name]

    async def test(bench: Bench) -> None:
        assert await ask(bench, what, ip, fields) == "ok"
        if what == "shutdown" and kind == "screen":
            # Somebody at the printer may always switch it off.
            assert (bench.aux.asked, bench.rebooted) == ([], ["shutdown"])
            return
        assert bench.aux.asked == [f"{route}?caller={kind}"]
        assert bench.rebooted == [], "never past the check"

    run(test)


def _link(name: str, *addresses: str) -> Dict[str, Any]:
    """An interface as `ip -json address` lists it."""
    found = [ipaddress.ip_interface(address) for address in addresses]
    return {"ifname": name, "addr_info": [
        {"family": "inet" if a.version == 4 else "inet6",
         "local": str(a.ip), "prefixlen": a.network.prefixlen} for a in found]}


WIFI = _link("wlan0", "192.168.1.40/24", "fd12:3456:789a:1::40/64",
             "2001:db8:1:2::40/64", "fe80::40/64")
IPV6_ONLY = _link("wlan0", "2001:db8:1:2::40/128", "fe80::40/64")
WIRED = _link("eth0", "10.20.0.7/16")
SMALL = _link("wlan0", "192.168.1.40/25")

#: The printer's interfaces, who asks, and where that person is.
NETWORKS = {
    "IPv4": ([WIFI], "192.168.1.50", "home"),
    "IPv4 written as IPv6": ([WIFI], "::ffff:192.168.1.50", "home"),
    "the home network's own IPv6": ([WIFI], "fd12:3456:789a:1::50", "home"),
    "a public IPv6 address of the same network": (
        [WIFI], "2001:db8:1:2:a1b2:c3d4:e5f6:1", "home"),
    "an IPv6 address of the link": ([WIFI], "fe80::50", "home"),
    "the same with its interface": ([WIFI], "fe80::50%wlan0", "home"),
    "no IPv4 at all": ([IPV6_ONLY], "2001:db8:1:2::50", "home"),
    "no IPv4 at all, by the link": ([IPV6_ONLY], "fe80::50%wlan0", "home"),
    "the first of two networks": ([WIFI, WIRED], "192.168.1.50", "home"),
    "the second of two networks": ([WIFI, WIRED], "10.20.200.9", "home"),
    "the printer's hotspot": ([WIFI], "10.42.0.50", "home"),
    "the hotspot, with no other network": ([], "10.42.0.50", "home"),
    # Routed, not on one of the printer's networks: the rule for `away`
    "a VPN": ([WIFI], "10.8.0.2", "away"),
    "another part of a divided network": ([SMALL], "192.168.1.200", "away"),
    "a network next to it": ([WIFI], "192.168.2.50", "away"),
    "IPv6 from elsewhere": ([WIFI], "2001:db8:1:3::50", "away"),
}


@pytest.mark.parametrize("name", NETWORKS)
def test_home_is_every_network_the_printer_is_on(name):
    interfaces, address, kind = NETWORKS[name]

    async def test(bench: Bench) -> None:
        bench.interfaces = interfaces
        await ask(bench, "reboot", ipaddress.ip_address(address))
        assert bench.aux.asked == [f"/system/restart?caller={kind}"]

    run(test)


def test_a_new_network_counts_at_once():
    async def test(bench: Bench) -> None:
        address = ipaddress.ip_address("10.20.0.9")
        await ask(bench, "reboot", address)
        bench.interfaces = [WIFI, WIRED]
        await ask(bench, "reboot", address)
        assert bench.aux.asked == [
            "/system/restart?caller=away", "/system/restart?caller=home"]

    run(test)


def test_nobody_is_at_home_when_the_networks_cannot_be_read():
    async def test(bench: Bench) -> None:
        for bench.interfaces in (None, [], "?"):
            await ask(bench, "reboot")
        assert bench.aux.asked == ["/system/restart?caller=away"] * 3

    run(test)


QUESTIONS = {
    "a print runs": ({"print_stats": {"state": "printing"}}, "printing",
                     "A print is running. Switch off anyway?"),
    "a print is paused": ({"print_stats": {"state": "paused"}}, "paused",
                          "A print is paused. Switch off anyway?"),
    "is the plate empty?": (
        {"m1_machine": {"gate": {"action": "print", "state": "confirm",
                                 "confirm_id": "x"}}},
        "print_waiting", "A print is waiting to start. Switch off anyway?"),
}


@pytest.mark.parametrize("name", QUESTIONS)
def test_the_screen_can_have_a_question_before_a_print_is_cut_off(name):
    status, reason, question = QUESTIONS[name]

    async def test(bench: Bench) -> None:
        bench.status.update(status)
        with pytest.raises(BodyError) as err:
            await ask(bench, "shutdown", LOOPBACK, ask_first=True)
        assert err.value.status_code == 409
        assert err.value.body == {
            "reason": reason, "message": question, "ask": True}
        assert bench.rebooted == [], "only asked"
        assert await ask(bench, "shutdown", LOOPBACK) == "ok"
        assert bench.rebooted == ["shutdown"], "and it always may"

    run(test)


@pytest.mark.parametrize("writing,reason", [
    ({"writing": True}, "updating"), ({"writing": None}, "unknown"),
    ({}, "unknown"), (None, "unknown"), (ServerError("Not Found", 404), "unknown")])
def test_the_screen_is_asked_while_firmware_is_written_or_nobody_knows(
        writing, reason):
    async def test(bench: Bench) -> None:
        bench.state = "shutdown"  # as while its boards are flashed
        bench.aux.writing = writing
        with pytest.raises(BodyError) as err:
            await ask(bench, "shutdown", LOOPBACK, ask_first=True)
        assert (err.value.body["reason"], err.value.body["ask"]) == (reason, True)
        assert err.value.body["message"].endswith("Switch off anyway?")
        assert bench.rebooted == []

    run(test)


@pytest.mark.parametrize("name", ["at rest", "hot", "stopped", "silent", "gone"])
def test_the_screen_switches_it_off_without_a_question_otherwise(name, monkeypatch):
    monkeypatch.setattr(muon_restart, "KLIPPER_TIMEOUT", .05)

    async def test(bench: Bench) -> None:
        if name == "hot":
            bench.status["extruder"] = {"temperature": 210., "target": 210.}
        elif name == "stopped":
            bench.state = "shutdown"
        elif name == "silent":
            bench.state = None
        elif name == "gone":
            bench.klippy.writer = None
            bench.services["klipper"]["active_state"] = "failed"
        assert await ask(bench, "shutdown", LOOPBACK, ask_first=True) == "ok"
        assert bench.rebooted == ["shutdown"]

    run(test)


def test_the_question_is_for_the_screen_alone():
    async def test(bench: Bench) -> None:
        await ask(bench, "shutdown", LAN, ask_first=True)
        assert bench.aux.asked == ["/system/shutdown?caller=home"]

    run(test)


def test_a_macro_is_no_person_at_the_screen():
    async def test(bench: Bench) -> None:
        await bench.machine._reboot_machine()
        await bench.machine._shutdown_machine()
        assert bench.aux.asked == [
            "/system/restart?caller=home", "/system/shutdown?caller=home"]
        assert bench.rebooted == []

    run(test)


@pytest.mark.parametrize("what", ["reboot", "shutdown"])
def test_a_refusal_reaches_the_client_with_its_reason_and_sentence(what):
    async def test(bench: Bench) -> None:
        def no() -> None:
            err = ServerError("Still cooling, try again in a few minutes.", 409)
            setattr(err, "aux_detail", {
                "code": "cooling",
                "message": "Still cooling, try again in a few minutes."})
            raise err

        bench.aux.answer = no
        with pytest.raises(BodyError) as err:
            await ask(bench, what)
        assert err.value.status_code == 409
        assert err.value.body == {
            "reason": "cooling",
            "message": "Still cooling, try again in a few minutes."}
        assert bench.rebooted == []

    run(test)


@pytest.mark.parametrize("what", ["reboot", "shutdown"])
@pytest.mark.parametrize("error", [
    ServerError("HTTP Request Error", 500), ServerError("Not Found", 404)])
def test_with_only_this_half_it_does_not_happen(what, error):
    """An Aux API that does not answer, or one from before it had the route."""
    async def test(bench: Bench) -> None:
        def silent() -> None:
            raise error

        bench.aux.answer = silent
        with pytest.raises(BodyError) as err:
            await ask(bench, what)
        assert err.value.status_code == 503
        assert err.value.body["reason"] == "unknown"
        assert bench.rebooted == []

    run(test)


@pytest.mark.parametrize("what", ["reboot", "shutdown"])
def test_a_muon_printer_without_its_guard_refuses(what):
    async def test(bench: Bench) -> None:
        del bench.server.components["muon_restart"]
        with pytest.raises(ServerError) as err:
            await ask(bench, what)
        assert err.value.status_code == 503
        assert bench.rebooted == []

    run(test)


@pytest.mark.parametrize("what", ["reboot", "shutdown"])
def test_a_printer_without_the_aux_api_does_what_upstream_does(what):
    async def test(bench: Bench) -> None:
        del bench.server.components["aux_api_proxy"]
        del bench.server.components["muon_restart"]
        assert await ask(bench, what) == "ok"
        assert bench.rebooted == [what]

    run(test)
