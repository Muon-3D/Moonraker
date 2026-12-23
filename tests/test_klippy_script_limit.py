"""G-code scripts sent to a Klippy that does not answer are bounded (KAN-2304).

Klippy runs scripts one at a time. While it is busy or frozen every script sent
waits there and runs when its turn comes, however late. Once so many sent
scripts are unanswered, the next is refused before it is sent. A sent script is
never timed out, and a script that only stops the printer is never refused.

Plain pytest, no event-loop plugin: each test drives its own loop.
"""
from __future__ import annotations
import asyncio
import logging

import pytest

from moonraker.components import klippy_connection as kc
from moonraker.utils import ServerError

LIMIT = 3


class _Loop:
    def register_callback(self, callback, *args):
        asyncio.ensure_future(callback(*args))


class _Server:
    def __init__(self):
        self.events = []

    def get_event_loop(self):
        return _Loop()

    def is_running(self):
        return False

    def send_event(self, *args):
        # Moonraker's send_event returns an awaitable; some callers await it.
        self.events.append(args)
        done = asyncio.get_running_loop().create_future()
        done.set_result(None)
        return done


class _Config:
    def __init__(self):
        self.server = _Server()

    def get_server(self):
        return self.server

    def getpath(self, name, default):
        return default


class _SilentKlippy:
    """A connected socket that takes every request and answers none."""

    def __init__(self):
        self.scripts = []

    def write(self, data):
        self.scripts.append(data)

    async def drain(self):
        pass


class _Script:
    def __init__(self, script, client=None):
        self.script = script
        self.client = client

    def get_endpoint(self):
        return "gcode/script"

    def get_args(self):
        return {"script": self.script}

    def get_str(self, key, default):
        return self.script if key == "script" else default

    def get_subscribable(self):
        return object()

    def get_client_connection(self):
        return self.client

    def get_ip_address(self):
        return None


@pytest.fixture(autouse=True)
def small_limit(monkeypatch):
    monkeypatch.setattr(kc, "MAX_WAITING_SCRIPTS", LIMIT, raising=False)


def hung_connection():
    conn = kc.KlippyConnection(_Config())
    conn.writer = _SilentKlippy()
    return conn


def send(conn, script, client=None):
    return asyncio.ensure_future(conn.request(_Script(script, client)))


async def settle():
    for _ in range(5):
        await asyncio.sleep(0)


async def stop_all(tasks):
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


def test_the_script_past_the_limit_is_refused_before_it_is_sent(caplog):
    caplog.set_level(logging.INFO)

    async def run():
        conn = hung_connection()
        waiting = [send(conn, "G1 X%d" % i) for i in range(LIMIT)]
        await settle()
        assert len(conn.writer.scripts) == LIMIT
        refused = [send(conn, "G1 Y1") for _ in range(4)]
        await settle()
        for task in refused:
            assert task.done()
            err = task.exception()
            assert isinstance(err, ServerError)
            assert err.status_code == 503
            assert str(err).startswith("Not sent")
        # Nothing more reached Klippy, and nothing was kept to send later.
        assert len(conn.writer.scripts) == LIMIT
        # A refused script is not reported as received.
        received = [e for e in conn.server.events
                    if e[0] == "klippy_connection:gcode_received"]
        assert [e[1] for e in received] == ["G1 X%d" % i for i in range(LIMIT)]
        # The sent ones still wait: they are never timed out.
        await asyncio.sleep(.3)
        assert not any(task.done() for task in waiting)
        await stop_all(waiting)

    asyncio.run(run())
    refusals = [m for m in caplog.messages if "still running" in m]
    assert len(refusals) == 1, refusals


def test_an_answer_gives_the_place_back():
    async def run():
        conn = hung_connection()
        waiting = [send(conn, "G1 X%d" % i) for i in range(LIMIT)]
        await settle()
        first_id = min(conn.pending_requests)
        conn._process_command({"id": first_id, "result": {}})
        await settle()
        assert sum(task.done() for task in waiting) == 1
        assert conn._waiting_scripts == {"moonraker": LIMIT - 1}
        nxt = send(conn, "G1 Y1")
        await settle()
        assert not nxt.done()
        assert len(conn.writer.scripts) == LIMIT + 1
        await stop_all(waiting + [nxt])
        assert conn._waiting_scripts == {}

    asyncio.run(run())


def test_a_lost_connection_gives_every_place_back():
    async def run():
        conn = hung_connection()
        waiting = [send(conn, "G28") for _ in range(LIMIT)]
        await settle()
        await conn._on_connection_closed()
        results = await asyncio.gather(*waiting, return_exceptions=True)
        assert all(isinstance(r, ServerError) for r in results)
        assert conn._waiting_scripts == {}

    asyncio.run(run())


# Written out, not built from the module, so dropping one fails a test.
STOPS = [
    "M112",
    "m112",
    "CANCEL_PRINT",
    "TURN_OFF_HEATERS",
    "M84",
    "M18",
    "RESTART",
    "FIRMWARE_RESTART",
    "M104 S0",
    # Klipper reads no S here (the word is "SABC"), so the target is 0
    "M104 Sabc",
    "M104",
    "M140 S0",
    "M104 T0 S0.0",
    "SET_HEATER_TEMPERATURE HEATER=extruder TARGET=0",
    "SET_HEATER_TEMPERATURE HEATER=heater_bed",
    "TURN_OFF_HEATERS\nM84",
    "CANCEL_PRINT ; stop now",
    "G1 X10\nM112",
    "M112\nG28",
    # Klipper reads these as an emergency stop ("M 112" it rejects; read as
    # a stop anyway, it is only ever sent, never refused).
    "N10 M112",
    "M112*33",
    "N10 M112*33",
    "M 112",
    "  m112  ; now",
    # The M1's own cancel button and the wipe stop.
    "CANCEL_AND_CLOSE",
    "NOZZLE_WIPE_SMART_STOP",
    "N5 TURN_OFF_HEATERS*12",
]


@pytest.mark.parametrize("script", STOPS)
def test_a_stop_is_sent_however_many_wait(script):
    async def run():
        conn = hung_connection()
        waiting = [send(conn, "G1 X%d" % i) for i in range(LIMIT)]
        await settle()
        stops = [send(conn, script) for _ in range(5)]
        await settle()
        assert not any(task.done() for task in stops)
        assert len(conn.writer.scripts) == LIMIT + 5
        # Stops do not take a place either.
        assert conn._waiting_scripts == {"moonraker": LIMIT}
        await stop_all(waiting + stops)

    asyncio.run(run())


NOT_STOPS = [
    "G1 X10",
    "G28",
    "M104 S200",
    "M140 S60",
    "M109 S0",
    "SET_HEATER_TEMPERATURE HEATER=extruder TARGET=210",
    "TURN_OFF_HEATERS\nG28",
    "PAUSE",
    "RESUME",
    "",
    "; only a comment",
    "G1 X10 ; M112",
    "M1120",
    "M104 S0 S200",
    "SET_HEATER_TEMPERATURE HEATER=extruder TARGET=0 'TARGET=200'",
    'M104 S0 "S200"',
    "_CANCEL_M600",
    "FILAMENT_INSERT_CANCEL",
    # Klipper heats each of these to 200.
    "M104 S0 *S200",
    "M104 S0*S200",
    "M104 S0 #S200",
    "M104 S0 X1S200",
    "M104 S0 1S200",
    "SET_HEATER_TEMPERATURE HEATER=extruder TARGET=0 TARGET=200",
]


@pytest.mark.parametrize("script", NOT_STOPS)
def test_anything_else_is_counted(script):
    assert not kc.is_stop_script(script)


@pytest.mark.parametrize("script", STOPS)
def test_stops_are_read_as_stops(script):
    assert kc.is_stop_script(script)


def test_other_commands_are_not_limited_by_scripts():
    async def run():
        conn = hung_connection()
        waiting = [send(conn, "G1 X%d" % i) for i in range(LIMIT)]
        await settle()

        class _Endpoint(_Script):
            def __init__(self, endpoint):
                super().__init__("")
                self.endpoint = endpoint

            def get_endpoint(self):
                return self.endpoint

            def get_args(self):
                return {}

        others = [asyncio.ensure_future(conn.request(_Endpoint(ep)))
                  for ep in ("emergency_stop", "pause_resume/cancel",
                             "pause_resume/pause")]
        await settle()
        assert not any(task.done() for task in others)
        assert len(conn.writer.scripts) == LIMIT + 3
        await stop_all(waiting + others)

    asyncio.run(run())


def test_each_client_has_its_own_limit():
    async def run():
        conn = hung_connection()
        busy, other = object(), object()
        waiting = [send(conn, "G1 X%d" % i, busy) for i in range(LIMIT)]
        await settle()
        refused = send(conn, "G1 Y1", busy)
        await settle()
        assert refused.done() and refused.exception().status_code == 503
        # Another client is still served while the first is at its limit.
        theirs = [send(conn, "G1 Z%d" % i, other) for i in range(LIMIT)]
        await settle()
        assert not any(task.done() for task in theirs)
        assert len(conn.writer.scripts) == 2 * LIMIT
        await stop_all(waiting + theirs)
        assert conn._waiting_scripts == {}

    asyncio.run(run())


def test_an_http_client_is_counted_by_its_address():
    class _Http(_Script):
        def __init__(self, script, ip):
            super().__init__(script)
            self.ip = ip

        def get_ip_address(self):
            return self.ip

    assert kc.script_client(_Http("G28", "10.0.0.5")) == ("ip", "10.0.0.5")
    assert kc.script_client(_Http("G28", None)) == "moonraker"
    conn = object()
    assert kc.script_client(_Script("G28", conn)) is conn
