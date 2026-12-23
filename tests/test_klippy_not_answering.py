"""Commands and a Klippy that does not answer (KAN-2304).

The rules: a command already sent waits, with no time limit; clients are told
first; only after REFUSE_AFTER is a command that could move or heat refused,
and then it is never sent; the emergency stop and off commands are always sent.

Plain pytest, no event-loop plugin: each test drives its own loop, and moves
the clock by hand.
"""
from __future__ import annotations
import asyncio
import json
from typing import Any, Dict, List

import pytest

from moonraker.common import WebRequest
from moonraker.components import klippy_connection as kc
from moonraker.components import klippy_apis, octoprint_compat, websockets
from moonraker.utils import ServerError


class _Loop:
    def register_callback(self, callback, *args):
        asyncio.ensure_future(callback(*args))


class _Server:
    def __init__(self):
        self.events: List[tuple] = []
        self.components: Dict[str, Any] = {}

    def get_event_loop(self):
        return _Loop()

    def is_running(self):
        return False

    def send_event(self, name, *args):
        self.events.append((name, args))
        done = asyncio.get_running_loop().create_future()
        done.set_result(None)
        return done

    def get_app_args(self):
        return {}

    def lookup_component(self, name, default=None):
        return self.components.get(name, default)

    def register_endpoint(self, *args, **kwargs):
        pass

    def register_event_handler(self, *args):
        pass

    error = ServerError


class _Config:
    def __init__(self, server):
        self.server = server

    def get_server(self):
        return self.server

    def getpath(self, name, default):
        return default


class Bench:
    """Klipper at the end of the socket, answering only when told to."""

    def __init__(self, monkeypatch):
        self.now = 1000.
        monkeypatch.setattr(kc.time, "monotonic", lambda: self.now)
        self.server = _Server()
        self.conn = kc.KlippyConnection(_Config(self.server))
        self.server.components["klippy_connection"] = self.conn
        self.conn.writer = object()
        self.conn._klippy_identified = True
        self.sent: List[Any] = []
        self.ids: List[int] = []
        self.conn._write_request = self._write  # type: ignore
        self.tasks: List[asyncio.Task] = []

    async def _write(self, request):
        if request.rpc_method != "info":
            self.sent.append(
                request.params.get("script", request.rpc_method))
            self.ids.append(request.id)

    async def silent(self, seconds):
        """A probe goes out, and this long passes with no answer."""
        self.conn.check_answering()
        self.now += seconds
        self.conn.check_answering()
        await asyncio.sleep(0)

    async def send(self, method, params=None):
        task = asyncio.ensure_future(
            self.conn.request(WebRequest(method, params or {})))
        self.tasks.append(task)
        for _ in range(3):
            await asyncio.sleep(0)
        return task

    async def script(self, script):
        return await self.send("gcode/script", {"script": script})

    def answer_probe(self):
        self.conn._process_command(
            {"id": self.conn._probe.id, "result": {"state": "ready"}})

    def said(self, start):
        return [a[0] for n, a in self.server.events
                if n == "server:gcode_response" and a[0].startswith(start)]


@pytest.fixture
def run(monkeypatch):
    def _run(test):
        async def main():
            bench = Bench(monkeypatch)
            try:
                await test(bench)
            finally:
                for task in bench.tasks:
                    task.cancel()
                await asyncio.gather(*bench.tasks, return_exceptions=True)
        asyncio.run(main())
    return _run


HEAT_OR_MOVE = [
    "G28", "G1 X10", "M104 S200", "MY_MACRO", "SDCARD_PRINT_FILE FILENAME=a",
    "TURN_OFF_HEATERS\nG28", "M84 S30",
    "SET_STEPPER_ENABLE STEPPER=stepper_x ENABLE=1"]
OFF = [
    "TURN_OFF_HEATERS", "M104 S0", "M140 S0", "M84", "M18 X Y",
    "SET_STEPPER_ENABLE STEPPER=stepper_x ENABLE=0",
    "SET_HEATER_TEMPERATURE HEATER=extruder TARGET=0",
    "PAUSE", "CANCEL_PRINT", "RESTART", "FIRMWARE_RESTART"]


@pytest.mark.parametrize("script", HEAT_OR_MOVE)
def test_after_ten_seconds_it_is_refused_and_never_sent(run, script):
    async def test(bench):
        await bench.silent(10.)
        task = await bench.script(script)
        assert task.exception().status_code == 503
        assert str(task.exception()).startswith("Not sent")
        assert len(bench.said("!! Not sent")) == 1
        bench.answer_probe()
        await bench.silent(0.)
        assert bench.sent == [], "not kept for later"

    run(test)


@pytest.mark.parametrize("method", [
    "pause_resume/resume", "m1_machine/confirm_start"])
def test_a_resume_and_a_yes_to_a_start_are_refused_too(run, method):
    async def test(bench):
        await bench.silent(10.)
        task = await bench.send(method)
        assert str(task.exception()).startswith("Not sent")
        assert bench.sent == []

    run(test)


def test_it_warns_first_and_still_sends(run):
    async def test(bench):
        await bench.silent(2.9)
        assert bench.said("//") == []
        bench.now += .2
        bench.conn.check_answering()
        warning = bench.said("//")[0]
        assert "may run later" in warning and "park the head" in warning
        assert "may not act until the printer answers" in warning
        assert "switch the printer off at its switch" in warning
        bench.now += 6.8  # 9.9 s
        task = await bench.script("G28")
        assert bench.sent == ["G28"] and not task.done()
        status = bench.conn.waiting_status()
        assert status["not_answering"] and not status["refusing"]

    run(test)


def test_a_sent_command_is_never_failed_for_being_slow(run):
    async def test(bench):
        task = await bench.script("G28")
        await bench.silent(3600.)
        assert not task.done()
        bench.conn._process_command({"id": bench.ids[0], "result": {}})
        assert await task == "ok"

    run(test)


def test_a_busy_klipper_that_answers_is_not_refused(run):
    """A long G-code command: the script waits, `info` is still answered."""
    async def test(bench):
        await bench.script("M190 S60")
        for _ in range(60):
            await bench.silent(1.)
            bench.answer_probe()
        task = await bench.script("G1 X1")
        assert not task.done()
        assert bench.said("//") == bench.said("!!") == []

    run(test)


@pytest.mark.parametrize("script", OFF)
def test_off_commands_are_never_refused(run, script):
    async def test(bench):
        await bench.silent(60.)
        task = await bench.script(script)
        assert not task.done()
        assert bench.sent == [script]

    run(test)


@pytest.mark.parametrize("silent", [0., 60.])
@pytest.mark.parametrize("script", ["M112", "G28\nM112", "N5 M112*3"])
def test_the_stop_in_a_script_goes_to_the_emergency_stop(run, silent, script):
    async def test(bench):
        await bench.silent(silent)
        await bench.script(script)
        await bench.send("emergency_stop")
        assert bench.sent == ["emergency_stop", "emergency_stop"]
        history = [a[0] for n, a in bench.server.events
                   if n == "klippy_connection:gcode_received"]
        assert history == [script]

    run(test)


def test_the_octoprint_path_stops_before_anything_else(run):
    async def test(bench):
        compat = octoprint_compat.OctoPrintCompat.__new__(
            octoprint_compat.OctoPrintCompat)
        compat.server = bench.server
        compat.klippy_apis = klippy_apis.KlippyAPI(_Config(bench.server))
        task = asyncio.ensure_future(compat._post_command(WebRequest(
            "/api/printer/command", {"commands": ["G28", "M112"]})))
        bench.tasks.append(task)
        for _ in range(3):
            await asyncio.sleep(0)
        assert bench.sent == ["emergency_stop"]

    run(test)


def test_waiting_commands_are_listed_by_word_only(run):
    """For any client, also one that has just reloaded."""
    async def test(bench):
        await bench.script("SDCARD_PRINT_FILE FILENAME=private.gcode")
        await bench.silent(4.)
        status = await bench.conn.handle_waiting_request(
            WebRequest("/server/muon/klippy_waiting", {}))
        assert status["waiting"] == [{
            "command": "SDCARD_PRINT_FILE", "sender": "http",
            "waiting_for": 4.}]
        events = [n for n, _ in bench.server.events]
        assert "klippy_connection:waiting_changed" in events

    run(test)


def test_recovery_says_what_may_run_now(run):
    async def test(bench):
        await bench.script("G28")
        await bench.silent(20.)
        bench.answer_probe()
        bench.conn.check_answering()
        assert "may run now: G28" in bench.said("// The printer is answering")[0]
        assert not bench.conn.waiting_status()["refusing"]

    run(test)


def test_a_disconnect_says_it_may_have_run(run):
    async def test(bench):
        task = await bench.script("G28")
        await bench.silent(20.)
        await bench.conn._on_connection_closed()
        with pytest.raises(ServerError, match="may or may not have run"):
            await task
        assert "G28" in bench.said("!! The printer disconnected")[0]
        assert bench.conn.waiting_status()["waiting"] == []
        assert bench.conn.silent_for() == 0.

    run(test)


def test_a_restart_still_reads_its_disconnect_as_done(run):
    async def test(bench):
        apis = klippy_apis.KlippyAPI(_Config(bench.server))
        task = asyncio.ensure_future(apis.do_restart("RESTART"))
        for _ in range(3):
            await asyncio.sleep(0)
        await bench.conn._on_connection_closed()
        assert await task == "ok"

    run(test)


def test_the_raw_socket_follows_the_same_rules(run):
    async def test(bench):
        written, answers = [], []

        class Writer:
            def write(self, data):
                written.append(json.loads(data[:-1]))

            async def drain(self):
                pass

        async def answer(data):
            answers.append(json.loads(data))

        socket = websockets.BridgeSocket.__new__(websockets.BridgeSocket)
        socket.server = bench.server
        socket.is_closed = False
        socket.klippy_writer = Writer()
        socket.klippy_queue_busy = True
        socket.write_message = answer
        await bench.silent(10.)
        socket.klippy_write_buf = [
            json.dumps({"id": i, "method": "gcode/script",
                        "params": {"script": script}}).encode()
            for i, script in enumerate(["G28", "TURN_OFF_HEATERS", "M112"])]
        await socket._write_klippy_messages()
        assert [w["method"] for w in written] == [
            "gcode/script", "emergency_stop"]
        assert written[0]["id"] == 1
        assert [a["id"] for a in answers] == [0]
        assert answers[0]["error"]["message"].startswith("Not sent")

    run(test)
