"""KAN-1794: a print started from a file is checked the same way however it is
started."""
from __future__ import annotations

import asyncio
import pathlib
from typing import Any, Dict, List, Optional

import pytest

from moonraker.common import WebRequest
from moonraker.components import (gcode_preprocessor, klippy_apis,
                                  klippy_connection)
from moonraker.muon_access_files import printed_files
from moonraker.utils.exceptions import ServerError

REFUSED = "This file cannot be printed: out of bounds"


class _Loop:
    async def run_in_thread(self, func: Any, *args: Any) -> Any:
        return func(*args)


class _FileManager:
    def __init__(self, root: pathlib.Path) -> None:
        self.root = str(root)

    def get_directory(self, name: str) -> str:
        return self.root


class _Guard(gcode_preprocessor.GCodePreprocessorComponent):
    """The real print-time check; only the external program is replaced."""

    def __init__(self, server: _Server) -> None:
        self.server = server  # type: ignore
        self.processed: List[str] = []
        self.marked: List[str] = []

    def verify_bytes(self, data: bytes) -> bool:
        return data.startswith(b"; marked")

    async def process_path(self, path: str) -> None:
        name = pathlib.Path(path).name
        self.processed.append(name)
        if name.lower().startswith("bad"):
            raise ServerError(REFUSED, 422)


class _Server:
    error = ServerError

    def __init__(self, root: pathlib.Path) -> None:
        self.components: Dict[str, Any] = {"file_manager": _FileManager(root)}
        self.events: List[str] = []

    def lookup_component(self, name: str, default: Any = None) -> Any:
        return self.components.get(name, default)

    def get_event_loop(self) -> _Loop:
        return _Loop()

    def send_event(self, event: str, *args: Any) -> None:
        self.events.append(event)


class _Klippy(klippy_connection.KlippyConnection):
    """The real request path, up to the socket."""

    def __init__(self, server: _Server) -> None:
        self.server = server  # type: ignore
        self.sent: List[Dict[str, Any]] = []
        self._waiting_scripts = {}
        self._last_limit_log = {}

    def is_connected(self) -> bool:
        return True

    async def _request_standard(
        self, web_request: WebRequest, timeout: Optional[float] = None
    ) -> Any:
        self.sent.append(dict(web_request.get_args()))
        return "ok"

    async def wait_started(self, timeout: float = 20.) -> bool:
        return True


class _Printer:
    def __init__(self, root: pathlib.Path) -> None:
        (root / "good.gcode").write_bytes(b"; marked\nG28\n")
        (root / "bad.gcode").write_bytes(b"G28\n")
        (root / "new.gcode").write_bytes(b"G28\n")
        (root / "bad two.gcode").write_bytes(b"G28\n")
        self.server = _Server(root)
        self.guard = _Guard(self.server)
        self.klippy = _Klippy(self.server)
        self.server.components["gcode_preprocessor"] = self.guard
        self.server.components["klippy_connection"] = self.klippy
        self.apis = klippy_apis.KlippyAPI.__new__(klippy_apis.KlippyAPI)
        self.apis.server = self.server  # type: ignore
        self.apis.klippy = self.klippy

    def script(self, script: str) -> Any:
        return asyncio.run(self.klippy.request(
            WebRequest("gcode/script", {"script": script})))

    def start(self, filename: str) -> Any:
        return asyncio.run(self.apis.start_print(filename))


@pytest.fixture
def printer(tmp_path: pathlib.Path) -> _Printer:
    return _Printer(tmp_path)


@pytest.mark.parametrize("script", [
    "SDCARD_PRINT_FILE FILENAME=bad.gcode",
    'SDCARD_PRINT_FILE FILENAME="bad two.gcode"',
    "sdcard_print_file filename='/bad.gcode' ; now",
    "N7 SDCARD_PRINT_FILE FILENAME=bad.gcode*12",
    "SDCARD_PRINT_FILE EXTRA=1 FILENAME=bad.gcode",
    "M23 bad.gcode",
    "m23 /bad.gcode",
    "M23 bad two.gcode\nM24",
    "N3 M23 bad.gcode*71",
    "G28\nSDCARD_PRINT_FILE FILENAME=bad.gcode\nM117 go",
    "SDCARD_PRINT_FILE FILENAME=good.gcode\r\nM23 bad.gcode",
    "SDCARD_PRINT_FILE FILENAME=BAD.GCODE",
])
def test_script_refused_and_not_sent(printer: _Printer, script: str) -> None:
    with pytest.raises(ServerError) as exc:
        printer.script(script)
    assert str(exc.value) == REFUSED and exc.value.status_code == 422
    assert printer.klippy.sent == []
    assert printer.server.events == []


@pytest.mark.parametrize("script", [
    "SDCARD_PRINT_FILE FILENAME=good.gcode",
    'sdcard_print_file FILENAME="/good.gcode" X=2',
    "M23 good.gcode\nM24",
    "SDCARD_PRINT_FILE FILENAME=new.gcode",
    "M23 missing.gcode",
])
def test_script_sent(printer: _Printer, script: str) -> None:
    assert printer.script(script) == "ok"
    assert [a["script"] for a in printer.klippy.sent] == [script]


def test_unmarked_file_is_processed_before_it_is_sent(
    printer: _Printer
) -> None:
    printer.script("M23 new.gcode")
    assert printer.guard.processed == ["new.gcode"]


@pytest.mark.parametrize("script", [
    "G28", "CANCEL_PRINT", "M112", "M24", "SDCARD_RESET_FILE",
    "M117 SDCARD_PRINT_FILE FILENAME=bad.gcode",
    "; SDCARD_PRINT_FILE FILENAME=bad.gcode",
    "M231 bad.gcode",
])
def test_other_scripts_unaffected(printer: _Printer, script: str) -> None:
    printer.script(script)
    assert printer.guard.processed == []
    assert [a["script"] for a in printer.klippy.sent] == [script]


def test_print_start_checks_once_and_refuses_the_same(
    printer: _Printer
) -> None:
    with pytest.raises(ServerError) as exc:
        printer.start("bad.gcode")
    assert str(exc.value) == REFUSED and printer.klippy.sent == []
    printer.start("new.gcode")
    assert printer.guard.processed == ["bad.gcode", "new.gcode"]
    assert printer.klippy.sent[0]["script"] == (
        'SDCARD_PRINT_FILE FILENAME="new.gcode"')
    # The next caller's identical script is checked for itself
    printer.script('SDCARD_PRINT_FILE FILENAME="new.gcode"')
    assert printer.guard.processed[-1] == "new.gcode"
    assert len(printer.guard.processed) == 3


def test_without_the_preprocessor_a_script_goes_through(
    printer: _Printer
) -> None:
    del printer.server.components["gcode_preprocessor"]
    printer.script("SDCARD_PRINT_FILE FILENAME=bad.gcode")
    printer.start("bad.gcode")
    assert len(printer.klippy.sent) == 2


def test_slow_check_does_not_start_late(
    printer: _Printer, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(klippy_connection, "START_TIME", -1.)
    with pytest.raises(ServerError) as exc:
        printer.script("SDCARD_PRINT_FILE FILENAME=good.gcode")
    assert str(exc.value) == klippy_connection.TOO_SLOW
    assert printer.klippy.sent == []


def test_start_time_runs_from_the_request(printer: _Printer) -> None:
    printer.script("SDCARD_PRINT_FILE FILENAME=good.gcode")
    assert "start_by" in printer.klippy.sent[0]


def test_printed_files() -> None:
    assert printed_files('SDCARD_PRINT_FILE FILENAME="a;b.gcode"') == [
        "a;b.gcode"]
    assert printed_files("M23 a.gcode\nSDCARD_PRINT_FILE FILENAME=b.gcode") == [
        "a.gcode", "b.gcode"]
    assert printed_files(None) == []


def test_a_name_in_another_case_is_found(tmp_path: pathlib.Path) -> None:
    (tmp_path / "Sub").mkdir()
    (tmp_path / "Sub" / "Part.gcode").write_bytes(b"G28\n")
    assert gcode_preprocessor._other_case(str(tmp_path), "sub/PART.GCODE") == [
        str(tmp_path / "Sub" / "Part.gcode")]


def _sent(printer: _Printer) -> List[str]:
    return [a["script"] for a in printer.klippy.sent]


@pytest.mark.parametrize("stop", [
    "CANCEL_PRINT", "M112", "TURN_OFF_HEATERS", "M84", "M18", "RESTART",
    "FIRMWARE_RESTART", "CANCEL_AND_CLOSE", "NOZZLE_WIPE_SMART_STOP",
    "M104 S0", "SET_HEATER_TEMPERATURE HEATER=extruder TARGET=0",
])
def test_stop_is_sent_and_refused_start_is_not(
    printer: _Printer, stop: str
) -> None:
    with pytest.raises(ServerError) as exc:
        printer.script(f"SDCARD_PRINT_FILE FILENAME=bad.gcode\n{stop} ; now")
    reason = "the printer was stopped" if stop == "M112" else REFUSED
    assert str(exc.value) == f"Sent: {stop}. Not sent: the print start: {reason}"
    assert _sent(printer) == [stop]


def test_stop_and_other_lines(printer: _Printer) -> None:
    with pytest.raises(ServerError) as exc:
        printer.script("G28\nCANCEL_PRINT\nM23 bad.gcode\nM24\nM84")
    assert str(exc.value) == (
        f"Sent: CANCEL_PRINT, M84. Not sent: the print start: {REFUSED}")
    assert exc.value.status_code == 422
    assert _sent(printer) == ["CANCEL_PRINT\nM84"]


def test_stop_then_good_start(printer: _Printer) -> None:
    printer.script("CANCEL_PRINT\nSDCARD_PRINT_FILE FILENAME=good.gcode")
    assert _sent(printer) == [
        "CANCEL_PRINT", "SDCARD_PRINT_FILE FILENAME=good.gcode"]
    assert "start_by" not in printer.klippy.sent[0]
    assert "start_by" in printer.klippy.sent[1]


def test_stop_goes_before_the_file_is_read(printer: _Printer) -> None:
    order: List[List[str]] = []

    async def check(filename: str) -> None:
        order.append(_sent(printer))

    printer.guard.ensure_verified = check  # type: ignore
    printer.script("M23 new.gcode\nCANCEL_PRINT")
    assert order == [["CANCEL_PRINT"]]


def test_stops_take_no_slot(printer: _Printer) -> None:
    key = "moonraker"
    full = klippy_connection.MAX_WAITING_SCRIPTS
    printer.klippy._waiting_scripts = {key: full}
    with pytest.raises(ServerError) as exc:
        printer.script("CANCEL_PRINT\nSDCARD_PRINT_FILE FILENAME=good.gcode")
    assert str(exc.value).startswith(
        "Sent: CANCEL_PRINT. Not sent: the print start: the printer is still")
    printer.script("CANCEL_PRINT")
    assert _sent(printer) == ["CANCEL_PRINT", "CANCEL_PRINT"]
    assert printer.klippy._waiting_scripts == {key: full}
    assert printer.guard.processed == []


def test_refused_start_gives_its_slot_back(printer: _Printer) -> None:
    with pytest.raises(ServerError):
        printer.script("M23 bad.gcode")
    assert printer.klippy._waiting_scripts == {}


def test_stop_line() -> None:
    assert klippy_connection.is_stop_line("N3 cancel_print*9")
    assert not klippy_connection.is_stop_line("; CANCEL_PRINT")
    assert not klippy_connection.is_stop_line("M104 S200")
