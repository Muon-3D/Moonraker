"""A stop is served while a G-code file is being uploaded or a print start is
still checking it, and calls that start off.  The memory used does not grow
with the size of the file.

The component objects are real; Klippy's end of the socket is a stub, and so
is the external postprocessor.
"""
from __future__ import annotations

import asyncio
import shutil
import sys
import time
import tracemalloc
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest
import tornado.web
from tornado.httpserver import HTTPServer
from tornado.testing import bind_unused_port

try:
    import inotify_simple  # noqa: F401
except ImportError:
    # Linux only; the upload path under test does not watch anything
    _flags = SimpleNamespace(**{n: 0 for n in (
        "CREATE", "DELETE", "MODIFY", "MOVED_TO", "MOVED_FROM", "ONLYDIR",
        "CLOSE_WRITE", "IGNORED", "ISDIR")})
    sys.modules["inotify_simple"] = SimpleNamespace(  # type: ignore
        INotify=None, Event=None, flags=_flags)

from moonraker.common import KlippyState, WebRequest
from moonraker.components import gcode_preprocessor, klippy_connection
from moonraker.components.application import FileUploadHandler
from moonraker.components.file_manager.file_manager import FileManager
from moonraker.components.job_queue import JobQueue
from moonraker.components.klippy_apis import KlippyAPI
from moonraker.components.klippy_connection import KlippyConnection
from moonraker.components.muon_usb import MuonUSB
from moonraker.components.octoprint_compat import OctoPrintCompat
from moonraker.utils.exceptions import ServerError

MiB = 1 << 20
BIG_SIZE = 500 * MiB
MIN_BIG_SIZE = 100 * MiB
ANSWER_LIMIT = .2
# Ten times as often as a person could press it, so every step is sampled
STOP_INTERVAL = .01
# Peak of Python's own allocations (tracemalloc), whatever the file's size
MEMORY_LIMIT = 32 * MiB


class _EventLoop:
    def __init__(self, spans: List[Any]) -> None:
        self.spans = spans

    def run_in_thread(self, callback: Any, *args: Any) -> Any:
        start = time.monotonic()
        fut = asyncio.get_running_loop().run_in_executor(None, callback, *args)
        name = getattr(callback, "__name__", "?")
        fut.add_done_callback(
            lambda _: self.spans.append((name, start, time.monotonic())))
        return fut

    def get_loop_time(self) -> float:
        return asyncio.get_running_loop().time()

    def register_callback(self, callback: Any, *args: Any) -> None:
        loop = asyncio.get_running_loop()
        loop.call_soon(lambda: loop.create_task(callback(*args)))


class _Server:
    error = ServerError

    def __init__(self) -> None:
        self.components: Dict[str, Any] = {}
        # (step, start, end) of everything handed to a worker thread
        self.spans: List[Any] = []

    def lookup_component(self, name: str, default: Any = None) -> Any:
        return self.components.get(name, default)

    def get_event_loop(self) -> _EventLoop:
        return _EventLoop(self.spans)

    def send_event(self, *args: Any) -> None:
        pass


class _Printer:
    """KlippyAPI, KlippyConnection and the G-code check, over a stub Klippy."""

    def __init__(self, tmp_path: Any) -> None:
        self.server = server = _Server()
        self.sent: List[str] = []
        self.print_state = "standby"
        # what Klippy answers when asked; None fails the query
        self.stats: Any = "standby"
        self.queries = 0
        self.root = tmp_path / "gcodes"
        self.root.mkdir()
        binary = tmp_path / "postprocessor"
        binary.write_bytes(b"stand-in")

        klippy = KlippyConnection.__new__(KlippyConnection)
        klippy.server = server  # type: ignore
        klippy.event_loop = server.get_event_loop()  # type: ignore
        klippy.pending_requests = {}
        klippy.stop_count = 0
        klippy._abandoned = {}
        klippy._waiting = {}
        klippy._last_limit_log = {}
        klippy.writer = object()  # type: ignore
        klippy.closing = False
        klippy._state = KlippyState.READY
        klippy._klippy_initializing = False
        klippy.subscriptions = {}
        klippy.subscription_cache = {}

        async def write(request: Any) -> None:
            if request.rpc_method == "objects/query":
                self.queries += 1
                if self.stats is None:
                    request.set_exception(ServerError("no answer", 500))
                else:
                    request.set_result(
                        {"status": {"print_stats": {"state": self.stats}}})
                return
            self.sent.append(request.params.get("script", request.rpc_method))
            request.set_result("ok")

        klippy._write_request = write  # type: ignore
        self.klippy = klippy

        guard = gcode_preprocessor.GCodePreprocessorComponent.__new__(
            gcode_preprocessor.GCodePreprocessorComponent)
        guard.server = server  # type: ignore
        guard.binary = str(binary)
        guard.timeout = 10.
        guard.key_path = str(tmp_path / "marker.key")
        guard._key = None
        guard._binary_digest = None
        self.guard = guard

        kapis = KlippyAPI.__new__(KlippyAPI)
        kapis.server = server  # type: ignore
        kapis.klippy = klippy
        self.kapis = kapis

        server.components.update(
            gcode_preprocessor=guard,
            file_manager=SimpleNamespace(
                get_directory=lambda _: str(self.root)),
            job_state=SimpleNamespace(
                get_last_stats=lambda: {"state": self.print_state}))

    def make_file(self, path: Any, size: int) -> None:
        """A G-code file with no marker, written a block at a time."""
        line = b"G1 X10 Y10 E0.1 F3000\n"
        block = line * (MiB // len(line))
        with open(path, "wb") as f:
            for _ in range(max(1, size // len(block))):
                f.write(block)

    def make_marked(self, name: str, size: int = MiB) -> None:
        self.make_file(self.root / name, size)
        self.guard._write_marker(str(self.root / name))

    async def request(self, endpoint: str, **args: Any) -> Any:
        return await self.klippy.request(
            WebRequest(endpoint, args))  # type: ignore[arg-type]


def _big_size(path: Any) -> int:
    # An upload holds two copies on disk for a moment
    return min(BIG_SIZE, shutil.disk_usage(path).free // 4)


def _shutdown(printer: _Printer) -> None:
    printer.server.send_event = lambda *_: None  # type: ignore
    printer.klippy._process_status_update(
        0., {"webhooks": {"state": "shutdown"}})


STOPS = {
    "emergency_stop": lambda p: p.request("emergency_stop"),
    "m112": lambda p: p.request("gcode/script", script="M112"),
    "m112-numbered": lambda p: p.request(
        "gcode/script", script="n5 m112*97"),
    "cancel_print": lambda p: p.request(
        "gcode/script", script="CANCEL_PRINT"),
    "pause_resume-cancel": lambda p: p.kapis.cancel_print(),
    "klippy-shutdown": _shutdown,
}


def _run_with_stop(printer: _Printer, name: str, stop: Any) -> Any:
    """Starts ``name``, stops while its file is being checked, and returns
    (start outcome, whether the check was still going at the stop)."""
    async def run() -> Any:
        checking = asyncio.Event()
        loop = asyncio.get_running_loop()
        verify = printer.guard.verify_file

        def verify_in_thread(path: str) -> bool:
            loop.call_soon_threadsafe(checking.set)
            result = verify(path)
            time.sleep(.05)  # a small file is not over before the stop
            return result

        printer.guard.verify_file = verify_in_thread  # type: ignore
        start = loop.create_task(printer.kapis.start_print(name))
        await checking.wait()
        answer = stop(printer)
        if answer is not None:
            await answer
        still_checking = not start.done()
        try:
            await start
        except ServerError as e:
            return e, still_checking
        return None, still_checking

    return asyncio.run(run())


@pytest.mark.parametrize("stop", list(STOPS))
def test_stop_during_the_check_calls_the_start_off(
    tmp_path: Any, stop: str
) -> None:
    printer = _Printer(tmp_path)
    printer.make_marked("a.gcode")
    error, still_checking = _run_with_stop(printer, "a.gcode", STOPS[stop])
    assert still_checking
    assert error is not None and error.status_code == 409
    assert not any("SDCARD_PRINT_FILE" in s for s in printer.sent)


async def _stops_while(printer: _Printer, work: Any) -> Any:
    """Runs ``work`` while a stop falls due every STOP_INTERVAL.  Returns
    (when due, seconds until answered) of each stop, the peak of memory
    allocated meanwhile, and what ``work`` raised."""
    stops: List[Any] = []
    done = False

    async def press() -> None:
        due = time.monotonic()
        while not done:
            due += STOP_INTERVAL
            await asyncio.sleep(max(0., due - time.monotonic()))
            await printer.request("emergency_stop")
            stops.append((due, time.monotonic() - due))

    tracemalloc.start()
    presser = asyncio.ensure_future(press())
    error = None
    try:
        # the first stop is pending when the work begins
        await asyncio.sleep(0)
        await work
    except ServerError as e:
        error = e
    finally:
        done = True
        await presser
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
    return stops, peak, error


def _by_step(printer: _Printer, stops: List[Any]) -> str:
    """The slowest stop that fell within each worker thread step."""
    worst: Dict[str, float] = {}
    for name, start, end in printer.server.spans:
        for due, took in stops:
            if due <= end and due + took >= start:
                worst[name] = max(took, worst.get(name, 0.))
    return ", ".join(f"{n} {t * 1000:.0f} ms" for n, t in worst.items())


# Sends an upload with "start the print" ticked, as a slicer does, from a
# process of its own so that it takes no time from the server's
CLIENT = """
import http.client, sys
port, path = int(sys.argv[1]), sys.argv[2]
edge = "muonboundary"
def field(name, value):
    return ('--%s\\r\\nContent-Disposition: form-data; name="%s"\\r\\n'
            '\\r\\n%s\\r\\n' % (edge, name, value)).encode()
head = field("print", "true") + (
    '--%s\\r\\nContent-Disposition: form-data; name="file"; '
    'filename="big.gcode"\\r\\n\\r\\n' % edge).encode()
tail = ('\\r\\n--%s--\\r\\n' % edge).encode()
import os
conn = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
conn.putrequest("POST", "/server/files/upload")
conn.putheader("Content-Type", "multipart/form-data; boundary=" + edge)
conn.putheader("Content-Length", str(len(head) + os.path.getsize(path) + len(tail)))
conn.endheaders()
conn.send(head)
with open(path, "rb") as f:
    for block in iter(lambda: f.read(1 << 20), b""):
        conn.send(block)
conn.send(tail)
print(conn.getresponse().status)
"""


async def _http_upload(printer: _Printer, path: Any) -> None:
    """The file at ``path`` through the real upload handler."""
    fm = _file_manager(printer)
    printer.server.components["file_manager"] = fm
    fm.get_directory = lambda _: str(printer.root)  # type: ignore
    app = tornado.web.Application(
        [("/server/files/upload", FileUploadHandler,
          {"max_upload_size": 1024 * MiB})],
        server=printer.server)
    sock, port = bind_unused_port()
    server = HTTPServer(app)
    server.add_sockets([sock])
    try:
        client = await asyncio.create_subprocess_exec(
            sys.executable, "-c", CLIENT, str(port), str(path),
            stdout=asyncio.subprocess.PIPE)
        out, _ = await client.communicate()
        assert out.strip() == b"201", out
    finally:
        server.stop()


def _file_manager(printer: _Printer) -> FileManager:
    """The parts of FileManager an upload of a G-code file goes through."""
    class _Lock(asyncio.Lock):
        def setup(self, *args: Any) -> None:
            pass

    done = asyncio.Event()
    done.set()
    fm = FileManager.__new__(FileManager)
    fm.server = printer.server  # type: ignore
    fm.event_loop = printer.server.get_event_loop()  # type: ignore
    fm.sync_lock = _Lock()  # type: ignore
    fm.file_paths = {"gcodes": str(printer.root)}
    fm.full_access_roots = {"gcodes"}
    fm.queue_gcodes = False
    fm.gcode_metadata = SimpleNamespace(  # type: ignore
        parse_metadata=lambda *_: done)
    fm.fs_observer = SimpleNamespace(  # type: ignore
        on_item_create=lambda *_: None)
    fm.check_reserved_path = lambda *_: True  # type: ignore
    fm._check_calibration_path = lambda *_: None  # type: ignore
    fm._handle_operation_check = lambda *_: True  # type: ignore
    fm.get_path_info = lambda *_: {}  # type: ignore
    fm._sched_changed_event = lambda *_, **__: {}  # type: ignore
    printer.server.components["klippy_apis"] = printer.kapis
    return fm


@pytest.mark.parametrize("work", ["upload", "start", "start-unmarked"])
def test_stops_are_answered_around_a_large_file(
    tmp_path: Any, work: str
) -> None:
    size = _big_size(tmp_path)
    if size < MIN_BIG_SIZE:
        pytest.skip(f"not enough free disk: {size // MiB} MiB")
    printer = _Printer(tmp_path)

    async def no_postprocessor(path: str) -> None:
        pass

    printer.guard._invoke_preprocessor = no_postprocessor  # type: ignore
    target = printer.root / "big.gcode"
    staged = tmp_path / "staged"
    if work == "upload":
        printer.make_file(staged, size)
    elif work == "start":
        printer.make_marked("big.gcode", size)
    else:
        printer.make_file(target, size)

    async def run() -> Any:
        if work == "upload":
            job = _http_upload(printer, staged)
        else:
            job = printer.kapis.start_print("big.gcode")
        return await _stops_while(printer, job)

    try:
        stops, peak, error = asyncio.run(run())
        assert printer.guard.verify_file(str(target))
    finally:
        for path in (target, staged):
            if path.exists():
                path.unlink()
    slowest = max(took for _, took in stops)
    figures = (
        f"{work}: {size // MiB} MiB, {len(stops)} stops, slowest answer "
        f"{slowest * 1000:.0f} ms, peak allocation {peak / MiB:.1f} MiB; "
        f"per step: {_by_step(printer, stops)}")
    print(figures)
    assert slowest < ANSWER_LIMIT, figures
    assert peak < MEMORY_LIMIT, figures
    assert set(printer.sent) == {"emergency_stop"}, printer.sent
    if work != "upload":
        assert error is not None and error.status_code == 409


ONLY_M112 = [
    "M112", "m112", "  M112  ", "M112\n", "M112 ; stop now",
    "; stop\n\nM112\n   \n; done", "N5 M112*97", "n5m112", "M112\r\nM112",
]
NOT_ONLY_M112 = [
    "", "; M112", "M104 S0\\nM112", "M112\\nG28", "G28", "M1120", "M112.0",
    "M117 M112",
]


@pytest.mark.parametrize("script", ONLY_M112)
def test_a_script_of_only_m112_is_the_emergency_stop(
    tmp_path: Any, script: str
) -> None:
    printer = _Printer(tmp_path)
    assert asyncio.run(
        printer.request("gcode/script", script=script)) == "ok"
    assert printer.sent == ["emergency_stop"]


@pytest.mark.parametrize("script", NOT_ONLY_M112)
def test_any_other_script_goes_to_klipper_as_it_is(
    tmp_path: Any, script: str
) -> None:
    printer = _Printer(tmp_path)
    asyncio.run(printer.request("gcode/script", script=script))
    first = ["emergency_stop"] if _has_m112(script) else []
    assert printer.sent == first + [script]


def _has_m112(script: str) -> bool:
    return "M112" in map(
        klippy_connection.klipper_command, script.split("\n"))


@pytest.mark.parametrize("stats", ["standby", "printing", "paused", None])
@pytest.mark.parametrize("script", [
    "G28\nM112", "M112\nG28", "M109 S200\n n5 m112 ; now\nG1 X1",
])
def test_the_stop_in_a_longer_script_goes_first(
    tmp_path: Any, script: str, stats: Any
) -> None:
    printer = _Printer(tmp_path)
    printer.stats = stats
    asyncio.run(printer.request("gcode/script", script=script))
    assert (printer.queries, printer.sent) == (0, ["emergency_stop", script])


def _failing_stops(
    printer: _Printer, times: int, disconnects: bool = False
) -> List[str]:
    """The first ``times`` stops get an error; returns every stop tried."""
    write = printer.klippy._write_request
    tried: List[str] = []

    async def failing(request: Any) -> None:
        if request.rpc_method == "emergency_stop":
            tried.append(request.rpc_method)
            if len(tried) <= times:
                if disconnects:
                    printer.klippy.writer = None
                request.set_exception(ServerError("no answer", 500))
                return
        await write(request)

    printer.klippy._write_request = failing  # type: ignore
    return tried


@pytest.mark.parametrize("failures,message,code", [
    (1, klippy_connection.STOP_SENT_NOT_RUN, 409),
    (2, klippy_connection.STOP_UNCONFIRMED, 503),
])
def test_a_script_is_not_sent_after_a_stop_that_failed(
    tmp_path: Any, failures: int, message: str, code: int
) -> None:
    printer = _Printer(tmp_path)
    tried = _failing_stops(printer, failures)
    with pytest.raises(ServerError) as info:
        asyncio.run(printer.request("gcode/script", script="G28\nM112"))
    assert (str(info.value), info.value.status_code) == (message, code)
    assert len(tried) == 2
    assert printer.sent == (["emergency_stop"] if failures == 1 else [])


def test_the_script_follows_when_klippy_is_gone(tmp_path: Any) -> None:
    printer = _Printer(tmp_path)
    tried = _failing_stops(printer, 1, disconnects=True)
    asyncio.run(printer.request("gcode/script", script="G28\nM112"))
    assert (len(tried), printer.sent) == (1, ["G28\nM112"])


@pytest.mark.parametrize("failures,message", [
    (1, klippy_connection.STOP_SENT_NOT_RUN),
    (2, klippy_connection.STOP_UNCONFIRMED),
])
def test_octoprint_commands_are_not_sent_after_a_stop_that_failed(
    tmp_path: Any, failures: int, message: str
) -> None:
    printer = _Printer(tmp_path)
    tried = _failing_stops(printer, failures)
    with pytest.raises(ServerError, match=message):
        _octoprint(printer, commands=["G28", "M112"])
    assert len(tried) == 2
    assert printer.sent == (["emergency_stop"] if failures == 1 else [])


def _octoprint(printer: _Printer, **args: Any) -> None:
    compat = OctoPrintCompat.__new__(OctoPrintCompat)
    compat.server = printer.server  # type: ignore
    compat.klippy_apis = printer.kapis
    asyncio.run(compat._post_command(
        WebRequest("/api/printer/command", args)))


@pytest.mark.parametrize("args", [
    {"commands": ["M112"]},
    {"commands": ["; stop", "", "m112 ; now"]},
    {"command": "M112"},
])
def test_octoprint_stop_is_the_emergency_stop(
    tmp_path: Any, args: Dict[str, Any]
) -> None:
    printer = _Printer(tmp_path)
    _octoprint(printer, **args)
    assert printer.sent == ["emergency_stop"]


@pytest.mark.parametrize("commands", [["M104 S0", "G28"], ["M117 M112"]])
def test_octoprint_other_commands_are_sent_one_by_one(
    tmp_path: Any, commands: List[str]
) -> None:
    printer = _Printer(tmp_path)
    _octoprint(printer, commands=commands)
    # M112 as a command of its own is still the stop when its turn comes
    assert printer.sent == [
        "emergency_stop" if c == "M112" else c for c in commands]


@pytest.mark.parametrize("commands", [["G28", "M112"], ["M112", "G28"]])
def test_octoprint_stop_among_other_commands_goes_first(
    tmp_path: Any, commands: List[str]
) -> None:
    printer = _Printer(tmp_path)
    _octoprint(printer, commands=commands)
    each = ["emergency_stop" if c == "M112" else c for c in commands]
    assert printer.sent == ["emergency_stop"] + each


def test_a_stop_during_an_upload_calls_off_its_print(tmp_path: Any) -> None:
    printer = _Printer(tmp_path)

    async def no_postprocessor(path: str) -> None:
        pass

    printer.guard._invoke_preprocessor = no_postprocessor  # type: ignore
    staged = tmp_path / "staged"
    printer.make_file(staged, MiB)
    write_marker = printer.guard._write_marker

    async def run() -> None:
        loop = asyncio.get_running_loop()

        def stopped_while_writing(path: str) -> str:
            asyncio.run_coroutine_threadsafe(
                printer.request("emergency_stop"), loop).result(5.)
            return write_marker(path)

        printer.guard._write_marker = stopped_while_writing  # type: ignore
        fm = _file_manager(printer)
        printer.server.components["klippy_connection"] = printer.klippy
        result = await fm.finalize_upload({
            "filename": "a.gcode", "tmp_file_path": str(staged),
            "print": "true"})
        assert result["print_started"] is False

    asyncio.run(run())
    assert printer.sent == ["emergency_stop"]
    assert (printer.root / "a.gcode").exists()


START_SCRIPTS = [
    'SDCARD_PRINT_FILE FILENAME="a.gcode"', "sdcard_print_file FILENAME=a.gcode",
    "M23 a.gcode", "N3 M23 a.gcode*12", "SDCARD_RESET_FILE",
    'G28\nSDCARD_PRINT_FILE FILENAME="a.gcode"',
    'SDCARD_PRINT_FILE FILENAME="a.gcode"\nCANCEL_PRINT',
]
PASSING_SCRIPTS = [
    "M112", "CANCEL_PRINT", "RESUME", "TURN_OFF_HEATERS", "M104 S0", "PAUSE",
    "M24", 'M117 SDCARD_PRINT_FILE',
    'CANCEL_PRINT\nSDCARD_PRINT_FILE FILENAME="a.gcode"',
    # M112 anywhere: never held up
    'SDCARD_PRINT_FILE FILENAME="a.gcode"\nM112',
]


@pytest.mark.parametrize("script", START_SCRIPTS)
def test_no_file_is_started_over_a_paused_print(
    tmp_path: Any, script: str
) -> None:
    printer = _Printer(tmp_path)
    printer.stats = "paused"
    with pytest.raises(ServerError) as err:
        asyncio.run(printer.request("gcode/script", script=script))
    assert (err.value.status_code, str(err.value)) == (
        409, "A print is paused. Resume or cancel it first.")
    assert printer.sent == []


@pytest.mark.parametrize("state", ["standby", "complete", "cancelled", "error"])
@pytest.mark.parametrize("script", START_SCRIPTS)
def test_other_states_leave_the_script_to_klipper(
    tmp_path: Any, script: str, state: str
) -> None:
    printer = _Printer(tmp_path)
    printer.stats = state
    asyncio.run(printer.request("gcode/script", script=script))
    assert printer.sent == [script]


@pytest.mark.parametrize("script", START_SCRIPTS)
def test_a_start_script_while_printing_is_refused(
    tmp_path: Any, script: str
) -> None:
    printer = _Printer(tmp_path)
    printer.stats = "printing"
    with pytest.raises(ServerError) as err:
        asyncio.run(printer.request("gcode/script", script=script))
    assert (err.value.status_code, str(err.value)) == (
        409, "A print is running.")
    assert printer.sent == []


@pytest.mark.parametrize("stats", ["paused", "printing", None])
@pytest.mark.parametrize("script", PASSING_SCRIPTS)
def test_stops_and_resume_pass_unasked(
    tmp_path: Any, script: str, stats: Any
) -> None:
    printer = _Printer(tmp_path)
    printer.stats = stats
    asyncio.run(printer.request("gcode/script", script=script))
    assert printer.queries == 0
    first = ["emergency_stop"] if _has_m112(script) else []
    assert printer.sent == (
        ["emergency_stop"] if script == "M112" else first + [script])


@pytest.mark.parametrize(
    "stats,code", [("paused", 409), ("printing", 409), (None, 503)])
def test_print_start_is_refused_before_the_file_is_read(
    tmp_path: Any, stats: Any, code: int
) -> None:
    printer = _Printer(tmp_path)
    printer.make_marked("a.gcode")
    printer.stats = stats
    printer.guard.verify_file = None  # type: ignore
    with pytest.raises(ServerError) as err:
        asyncio.run(printer.kapis.start_print("a.gcode"))
    assert err.value.status_code == code
    assert printer.sent == []
    # the stop is served all the same
    asyncio.run(printer.request("emergency_stop"))
    assert printer.sent == ["emergency_stop"]


def test_a_stop_while_the_state_is_asked_holds_the_script_back(
    tmp_path: Any
) -> None:
    printer = _Printer(tmp_path)
    real = printer.klippy.check_not_paused

    async def stopped_meanwhile() -> None:
        await real()
        await printer.request("emergency_stop")

    printer.klippy.check_not_paused = stopped_meanwhile  # type: ignore
    with pytest.raises(ServerError):
        asyncio.run(printer.request("gcode/script", script=START_SCRIPTS[0]))
    assert printer.sent == ["emergency_stop"]


@pytest.mark.parametrize("content", [
    b"", b"G28", b"G28\n", b"G28\nG1 X1\n\n", b"A" * 9000,
    b"; muon-safety-pass v1 sha256=" + b"0" * 64 + b" tag=" + b"0" * 64 + b"\n",
])
def test_marker_round_trip(tmp_path: Any, content: bytes) -> None:
    printer = _Printer(tmp_path)
    path = str(printer.root / "a.gcode")
    with open(path, "wb") as f:
        f.write(content)
    assert not printer.guard.verify_file(path)
    printer.guard._write_marker(path)
    assert printer.guard.verify_file(path)
    with open(path, "rb") as f:
        once = f.read()
    printer.guard._write_marker(path)  # markers do not stack
    with open(path, "rb") as f:
        assert f.read() == once
    body = once[:once.rindex(b"; muon-safety-pass")]
    if not content.startswith(b";"):
        assert body == content + (
            b"\n" if content and not content.endswith(b"\n") else b"")
    with open(path, "r+b") as f:
        f.write(b"X")
    assert not printer.guard.verify_file(path)


def test_start_without_a_stop_is_sent(tmp_path: Any) -> None:
    printer = _Printer(tmp_path)
    printer.make_marked("a.gcode")
    printer.server.send_event = lambda *_: None  # type: ignore
    asyncio.run(printer.kapis.start_print("a.gcode"))
    assert printer.sent == ['SDCARD_PRINT_FILE FILENAME="a.gcode"']


def test_start_while_printing_is_refused_unread(tmp_path: Any) -> None:
    printer = _Printer(tmp_path)
    printer.make_marked("a.gcode")
    printer.print_state = "printing"
    printer.guard.verify_file = None  # type: ignore
    with pytest.raises(ServerError) as err:
        asyncio.run(printer.kapis.start_print("a.gcode"))
    assert err.value.status_code == 400
    assert printer.sent == []


@pytest.mark.parametrize("space", ["\x0b", "\x0c", "\xa0", "\t ", "N5\x0c"])
@pytest.mark.parametrize("command", [
    "SDCARD_PRINT_FILE FILENAME=a.gcode", "M23 a.gcode", "SDCARD_RESET_FILE"])
def test_a_start_line_is_read_past_any_white_space(
    space: str, command: str
) -> None:
    assert klippy_connection.klipper_command(
        space + command) in klippy_connection.FILE_COMMANDS


def test_a_cancel_calls_off_a_usb_print_waiting_its_turn(tmp_path: Any) -> None:
    printer = _Printer(tmp_path)
    printer.make_marked("a.gcode")
    printer.server.components["klippy_connection"] = printer.klippy
    usb = MuonUSB.__new__(MuonUSB)
    usb.server = printer.server  # type: ignore

    async def run() -> None:
        usb._print_lock = asyncio.Lock()
        usb.check_ready = lambda: None  # type: ignore
        await usb._print_lock.acquire()  # the print before it
        waiting = asyncio.ensure_future(usb._handle_print(SimpleNamespace(
            get_str=lambda _: "usb/stick/a.gcode")))  # type: ignore
        await asyncio.sleep(0)
        await printer.request("pause_resume/cancel")
        usb._print_lock.release()
        usb.run_in_thread = _done  # type: ignore
        usb.copy_watched = _done  # type: ignore
        with pytest.raises(ServerError) as err:
            await waiting
        assert err.value.status_code == 409

    async def _done(*args: Any) -> str:
        return "a.gcode"

    asyncio.run(run())
    assert printer.sent == ["pause_resume/cancel"]


@pytest.mark.parametrize("how", ["complete", "start"])
def test_a_cancel_between_queued_jobs_calls_off_the_next(
    tmp_path: Any, how: str
) -> None:
    printer = _Printer(tmp_path)
    printer.make_marked("a.gcode")
    printer.server.components.update(
        klippy_connection=printer.klippy, klippy_apis=printer.kapis)
    scheduled: List[Any] = []
    queue = JobQueue.__new__(JobQueue)
    queue.server = printer.server  # type: ignore
    queue.automatic = True
    queue.job_delay = 1.
    queue.job_transition_gcode = ""
    queue.queue_state = "ready"
    queue.queued_jobs = {"1": "a.gcode"}  # type: ignore
    queue._set_queue_state = lambda state: setattr(  # type: ignore
        queue, "queue_state", state)
    printer.server.get_event_loop = lambda: SimpleNamespace(  # type: ignore
        delay_callback=lambda delay, func, *args: scheduled.append((func, args)))

    async def can_print() -> bool:
        return True

    queue._check_can_print = can_print  # type: ignore

    async def run() -> None:
        queue.lock = asyncio.Lock()
        if how == "complete":
            await queue._on_job_complete()
        else:
            await queue.start_queue()
        await printer.request("pause_resume/cancel")
        func, args = scheduled.pop()
        await func(*args)

    asyncio.run(run())
    assert printer.sent == ["pause_resume/cancel"]
    assert queue.queue_state == "paused" and queue.queued_jobs


@pytest.mark.parametrize("cancelled", [True, False])
def test_a_cancel_while_an_upload_arrives_calls_off_its_print(
    tmp_path: Any, cancelled: bool
) -> None:
    printer = _Printer(tmp_path)
    manager = _file_manager(printer)
    printer.make_marked("a.gcode")
    staged = tmp_path / "staged"
    (printer.root / "a.gcode").rename(staged)
    printer.server.components["klippy_connection"] = printer.klippy

    async def no_postprocessor(path: str) -> None:
        pass

    # the stand-in binary is not a program
    printer.guard._invoke_preprocessor = no_postprocessor  # type: ignore

    async def run() -> Dict[str, Any]:
        stops_before = printer.klippy.stop_count  # taken as the upload began
        if cancelled:
            await printer.request("pause_resume/cancel")
        return await manager.finalize_upload({
            "filename": "a.gcode", "tmp_file_path": str(staged),
            "print": "true", "stops_before": stops_before})

    result = asyncio.run(run())
    assert result["print_started"] is not cancelled
    assert [s for s in printer.sent if "SDCARD_PRINT_FILE" in s] == (
        [] if cancelled else ['SDCARD_PRINT_FILE FILENAME="a.gcode"'])


@pytest.mark.parametrize("stats", ["paused", "printing", None])
@pytest.mark.parametrize("script", [
    "M112\nM24",
    "SDCARD_PRINT_FILE FILENAME=x\nM112",
    "M112\nSDCARD_PRINT_FILE FILENAME=x",
    "M23 x\n  n5 m112*33 ; now",
])
def test_a_script_with_the_emergency_stop_is_never_held_up(
    tmp_path: Any, script: str, stats: Any
) -> None:
    printer = _Printer(tmp_path)
    printer.stats = stats
    asyncio.run(printer.request("gcode/script", script=script))
    assert printer.queries == 0
    assert printer.sent == ["emergency_stop", script]


@pytest.mark.parametrize("stats", ["paused", "printing"])
def test_m23_alone_is_a_start(tmp_path: Any, stats: str) -> None:
    printer = _Printer(tmp_path)
    printer.stats = stats
    with pytest.raises(ServerError) as err:
        asyncio.run(printer.request("gcode/script", script="M23 x"))
    assert err.value.status_code == 409
    assert printer.sent == []


M112_SPELLINGS = [
    "M112", "m112", "N10 M112", "N10M112", "M112*33", "N M112", "N1.5 M112",
    "N%M112", "N10#M112",
]


@pytest.mark.parametrize("stats", ["paused", "printing", None])
@pytest.mark.parametrize("spelling", M112_SPELLINGS)
def test_any_spelling_of_the_stop_lets_the_whole_script_go(
    tmp_path: Any, spelling: str, stats: Any
) -> None:
    printer = _Printer(tmp_path)
    printer.stats = stats
    script = "SDCARD_PRINT_FILE FILENAME=x\n" + spelling
    asyncio.run(printer.request("gcode/script", script=script))
    assert (printer.queries, printer.sent) == (
        0, ["emergency_stop", script])
    # and alone it is the emergency stop
    asyncio.run(printer.request("gcode/script", script=spelling))
    assert printer.sent[-1] == "emergency_stop"


@pytest.mark.parametrize("stats", ["paused", "printing"])
@pytest.mark.parametrize("script", ["N10 M23 x", "n10m23 x", "N M23 x"])
def test_any_spelling_of_a_start_is_checked(
    tmp_path: Any, script: str, stats: str
) -> None:
    printer = _Printer(tmp_path)
    printer.stats = stats
    with pytest.raises(ServerError) as err:
        asyncio.run(printer.request("gcode/script", script=script))
    assert err.value.status_code == 409
    assert printer.sent == []


@pytest.mark.parametrize("script", ["M 24", "N10 M24"])
def test_resume_is_not_a_start(tmp_path: Any, script: str) -> None:
    printer = _Printer(tmp_path)
    printer.stats = "paused"
    asyncio.run(printer.request("gcode/script", script=script))
    assert (printer.queries, printer.sent) == (0, [script])


@pytest.mark.parametrize("first", [True, False])
@pytest.mark.parametrize("line,is_m112", [
    ("N M112", True), ("N1.5 M112", True), ("N%M112", True),
    ("N10#M112", True), ("M 112", False), ("M112 # x", False),
    ("M112/x", False), ("M112.5", False),
])
def test_m112_is_read_as_the_pinned_klipper_reads_it(
    tmp_path: Any, line: str, is_m112: bool, first: bool
) -> None:
    printer = _Printer(tmp_path)
    printer.stats = "paused"
    script = "\n".join([line, "M23 x"] if first else ["M23 x", line])
    if is_m112:
        asyncio.run(printer.request("gcode/script", script=script))
        assert (printer.queries, printer.sent) == (
            0, ["emergency_stop", script])
        return
    with pytest.raises(ServerError) as err:
        asyncio.run(printer.request("gcode/script", script=script))
    assert err.value.status_code == 409
    assert printer.sent == []


@pytest.mark.parametrize("script", [
    "M23 3dbenchy.gcode", "N5 M23 3d.gcode", "M23 abc.gcode",
    "M23 3dbenchy.gcode\nM24",
])
def test_a_file_name_starting_with_a_digit_is_still_a_start(
    tmp_path: Any, script: str
) -> None:
    printer = _Printer(tmp_path)
    printer.stats = "paused"
    with pytest.raises(ServerError) as err:
        asyncio.run(printer.request("gcode/script", script=script))
    assert err.value.status_code == 409
    assert printer.sent == []


@pytest.mark.parametrize("script", [
    "M23 /3dbenchy.gcode", 'M23 "3d benchy.gcode"', "m23 3dbenchy.gcode",
    "SDCARD_PRINT_FILE FILENAME=3DBenchy.gcode",
    'SDCARD_PRINT_FILE FILENAME="3D Benchy.gcode"',
    "N5 SDCARD_PRINT_FILE FILENAME=3d.gcode",
])
def test_no_file_name_hides_a_start(tmp_path: Any, script: str) -> None:
    printer = _Printer(tmp_path)
    printer.stats = "paused"
    with pytest.raises(ServerError) as err:
        asyncio.run(printer.request("gcode/script", script=script))
    assert err.value.status_code == 409
    assert printer.sent == []


def test_m23_and_a_tab_before_a_number_is_no_command_to_klipper(
    tmp_path: Any
) -> None:
    # cmd_default looks for a space: with a tab the command is unknown
    script = "M23\t3dbenchy.gcode"
    assert klippy_connection.klipper_command(script) == "M23\t3"
    printer = _Printer(tmp_path)
    printer.stats = "paused"
    asyncio.run(printer.request("gcode/script", script=script))
    assert (printer.queries, printer.sent) == (0, [script])


@pytest.mark.parametrize("script,starts", [
    ("SDCARD_PRINT_FILE FILENAME=a", True), ("SDCARD_RESET_FILE", True),
    ("N5 M23 3d.gcode", True), ("M24", True), ("print_start BED=60", True),
    ("M107\nresume", True), ("G28", False), ("M117 RESUME", False),
    ("; M24", False), ("_RESUME_NOW", False),
])
def test_one_reading_of_what_is_a_start(script: str, starts: bool) -> None:
    lines = script.split("\n")
    assert any(map(klippy_connection.start_command, lines)) is starts


@pytest.mark.parametrize("script", ["RESUME", "M24", "PRINT_START"])
def test_a_paused_print_may_still_be_resumed(
    tmp_path: Any, script: str
) -> None:
    printer = _Printer(tmp_path)
    printer.stats = "paused"
    asyncio.run(printer.request("gcode/script", script=script))
    assert (printer.queries, printer.sent) == (0, [script])
